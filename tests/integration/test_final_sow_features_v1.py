import json
from pathlib import Path
import plistlib
import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.request import Request, urlopen
from click.testing import CliRunner
import pytest

from scripts.ios_entitlements_diff import compare_ipa_builds
from scripts.ios_privacy_manifest_audit import audit_ipa_privacy_manifests
from scripts.ios_recon_extractor import extract_recon
from tir_ios.cli import cli
from tir_ios.core.exceptions import ToolUnavailableError
from tir_ios.dashboard.server import create_dashboard_server
from tir_ios.modules.api.api_analyzer import APIAnalyzer
from tir_ios.modules.dast.frida_runner import FridaRuntimeAuditor
from tir_ios.modules.dast.proxy_runner import ProxyProcessManager
from tir_ios.modules.sast.macho_inspector import MachOInspector
from tir_ios.modules.sast.permissions_auditor import PermissionsPrivacyAuditor
from tir_ios.modules.sast.plist_auditor import PlistAuditor


def test_yaml_openapi_hsts_cache_control_and_aasa_fetch(tmp_path: Path):
    yaml_spec = tmp_path / "api.yaml"
    yaml_spec.write_text(
        """openapi: "3.0.3"
info:
  title: MobileBankingAPI
  version: "1.4.0"
servers:
  - url: http://api.bank.local
paths:
  /v1/login:
    post:
      responses:
        "200":
          description: ok
""",
        encoding="utf-8",
    )
    api = APIAnalyzer()
    findings = api.analyze_openapi_spec(yaml_spec)
    assert any(f.finding_id == "TIR-IOS-API-002" for f in findings)
    assert len(api.endpoints) == 1 and api.endpoints[0].path == "/v1/login"

    hdr_findings = api.inspect_http_exchange(
        "POST",
        "https://api.bank.local/v1/login",
        200,
        {"Content-Type": "application/json"},
        '{"token":"abc"}',
    )
    titles = "\n".join(f.title for f in hdr_findings)
    assert "Missing HSTS Header" in titles
    assert "Missing Cache-Control: no-store" in titles

    with pytest.raises(ToolUnavailableError):
        api.fetch_and_inspect_aasa("example.com", offline_mode=True)

    aasa_findings = api.fetch_and_inspect_aasa(
        "example.com",
        offline_mode=False,
        requester=lambda m, u, h: (404, {}, ""),
    )
    assert len(aasa_findings) == 1 and "Missing AASA" in aasa_findings[0].title


def test_privacy_manifest_rpath_queries_schemes_and_frida_push_events(tmp_path: Path, build_sample_ipa, mock_macho_factory):
    privacy_manifest = plistlib.dumps(
        {
            "NSPrivacyTracking": True,
            "NSPrivacyTrackingDomains": ["tracker.example.net"],
            "NSPrivacyCollectedDataTypes": [{"NSPrivacyCollectedDataType": "NSPrivacyCollectedDataTypeEmailAddress"}],
            "NSPrivacyAccessedAPITypes": [],
        },
        fmt=plistlib.FMT_XML,
    )
    ipa_v1 = build_sample_ipa(
        info_plist_dict={
            "CFBundleShortVersionString": "1.0.0",
            "LSApplicationQueriesSchemes": ["cydia", "whatsapp"],
        },
        extra_files={"PrivacyInfo.xcprivacy": privacy_manifest},
    )

    from tir_ios.core.ipa_extractor import IPAWorkspace

    with IPAWorkspace(ipa_v1) as ws:
        assert ws.app_dir and ws.main_binary_path
        perm_aud = PermissionsPrivacyAuditor(ws.app_dir, ws.info_plist)
        priv_findings = perm_aud.audit_privacy_manifests()
        assert {f.finding_id for f in priv_findings} == {"TIR-IOS-PRIV-001", "TIR-IOS-PRIV-002"}

        plist_aud = PlistAuditor(ws.app_dir, ws.info_plist, ws.main_binary_path)
        scheme_findings = plist_aud._audit_url_schemes()
        assert any("LSApplicationQueriesSchemes" in f.title for f in scheme_findings)

    # Mach-O host rpath leak -> TIR-IOS-SAST-036
    bin_file = tmp_path / "Bin"
    bin_file.write_bytes(b"stub")
    stub = mock_macho_factory(has_pie=True, imported_symbols=["___stack_chk_fail", "_objc_release"], crypt_id=1)
    stub.symbols = []
    bad_lib = MagicMock()
    bad_lib.name = "/Users/dev/build/libsecret.dylib"
    stub.libraries = [bad_lib]
    with patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[stub]):
        rpath_findings = MachOInspector(bin_file).run_all()
    assert any(f.finding_id == "TIR-IOS-SAST-036" for f in rpath_findings)

    # Frida push notification & network/SE events
    aud = FridaRuntimeAuditor("com.example.demo")
    aud._on_message({"type": "send", "payload": {"category": "TIR_NETWORK_EVENT", "url": "https://api.example.com/v1"}}, None)
    aud._on_message({"type": "send", "payload": {"category": "TIR_CRYPTO_TELEMETRY", "secure_enclave": True}}, None)
    aud._on_message(
        {"type": "send", "payload": {"category": "TIR_PUSH_EVENT", "location": "UNUserNotificationCenter", "evidence": "Push OTP leaked"}},
        None,
    )
    assert "https://api.example.com/v1" in aud.observed_urls
    assert aud.used_secure_enclave is True
    assert any(f.finding_id == "TIR-IOS-DAST-033" for f in aud._findings)


def test_standalone_pentester_scripts_and_proxy_manager(tmp_path: Path, build_sample_ipa, mock_macho_factory):
    ipa1 = build_sample_ipa(
        info_plist_dict={"CFBundleShortVersionString": "1.0.0", "CFBundleURLTypes": [{"CFBundleURLSchemes": ["appv1"]}]},
        extra_files={"PrivacyInfo.xcprivacy": plistlib.dumps({"NSPrivacyTracking": True}, fmt=plistlib.FMT_XML)},
    )
    ipa2_dir = tmp_path / "v2"
    ipa2_dir.mkdir()
    import zipfile

    ipa2 = ipa2_dir / "v2.ipa"
    with zipfile.ZipFile(ipa2, "w") as zf:
        zf.writestr(
            "Payload/DemoApp.app/Info.plist",
            plistlib.dumps(
                {
                    "CFBundleName": "DemoApp",
                    "CFBundleIdentifier": "com.example.demoapp",
                    "CFBundleShortVersionString": "1.1.0",
                    "CFBundleExecutable": "DemoApp",
                    "CFBundleURLTypes": [{"CFBundleURLSchemes": ["appv1", "appv2"]}],
                },
                fmt=plistlib.FMT_BINARY,
            ),
        )
        zf.writestr("Payload/DemoApp.app/DemoApp", b"\xcf\xfa\xed\xfe" + b"\x00" * 64)
        zf.writestr("Payload/DemoApp.app/config.json", b'{"api":"https://api.demo.local/v2","db":"auth.sqlite"}')

    hardened = mock_macho_factory(has_pie=True, imported_symbols=["___stack_chk_fail", "_objc_release"], crypt_id=1)
    hardened.symbols = []
    with (
        patch("tir_ios.acquisition.app_identifier.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.secrets_scan.lief.MachO.parse", return_value=[hardened]),
    ):
        diff = compare_ipa_builds(ipa1, ipa2)
        recon = extract_recon(ipa2)
        manifests = audit_ipa_privacy_manifests(ipa1)

    assert "appv2" in diff["url_schemes_added"]
    assert "https://api.demo.local/v2" in recon["urls"]
    assert "auth.sqlite" in recon["referenced_databases"]
    assert manifests[0]["tracking_enabled"] is True

    # ProxyProcessManager unavailable & mocked lifecycle
    with patch("tir_ios.modules.dast.proxy_runner.shutil.which", return_value=None):
        with pytest.raises(ToolUnavailableError):
            ProxyProcessManager().start()

    proxy_out = tmp_path / "proxy_out.json"
    proxy_out.write_text(json.dumps({"findings": [], "observed_endpoints": [{"path": "/v1/ping"}]}), encoding="utf-8")
    fake_proc = MagicMock()
    fake_proc.poll.return_value = None
    with (
        patch("tir_ios.modules.dast.proxy_runner.shutil.which", return_value="mitmdump"),
        patch("tir_ios.modules.dast.proxy_runner.subprocess.Popen", return_value=fake_proc),
    ):
        pm = ProxyProcessManager(port=8888, output_json=proxy_out)
        pm.start()
        res = pm.stop()
    assert res["observed_endpoints"][0]["path"] == "/v1/ping"


def test_dashboard_live_assessment_testcase_update_and_compare_cli(tmp_path: Path, build_sample_ipa, mock_macho_factory):
    ipa_path = build_sample_ipa(info_plist_dict={"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}})
    db_path = tmp_path / "live_dash.db"
    hardened = mock_macho_factory(has_pie=True, imported_symbols=["___stack_chk_fail", "_objc_release"], crypt_id=1)
    hardened.symbols = []

    server, port = create_dashboard_server(db_path, host="127.0.0.1", port=0)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        with (
            patch("tir_ios.acquisition.app_identifier.lief.MachO.parse", return_value=[hardened]),
            patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[hardened]),
            patch("tir_ios.modules.sast.plist_auditor.lief.MachO.parse", return_value=[hardened]),
            patch("tir_ios.modules.sast.secrets_scan.lief.MachO.parse", return_value=[hardened]),
        ):
            req = Request(
                f"{base}/api/assessments/start",
                method="POST",
                data=json.dumps(
                    {
                        "engagement_id": "ENG-LIVE-1",
                        "client_name": "LiveClient",
                        "ipa_path": str(ipa_path),
                        "profile": "quick",
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json", "X-TIRiOS-Token": server.auth_token},
            )
            with urlopen(req) as r:
                assert r.status == 202

            for _ in range(30):
                with urlopen(f"{base}/api/assessments/status/ENG-LIVE-1") as sr:
                    st = json.loads(sr.read().decode("utf-8"))
                    if st["status"] == "Completed":
                        break
                time.sleep(0.1)
            assert st["status"] == "Completed"

        # Update guided/manual test case status
        tc_req = Request(
            f"{base}/api/testcases/update",
            method="POST",
            data=json.dumps(
                {
                    "engagement_id": "ENG-LIVE-1",
                    "testcase_id": "TC-IOS-LIFE-001",
                    "status": "Passed",
                    "reason": "Manually verified logout clears tokens",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-TIRiOS-Token": server.auth_token},
        )
        with urlopen(tc_req) as r:
            assert json.loads(r.read().decode("utf-8"))["updated"] is True

        for suffix in (".csv", "_executive.html", "_evidence.html"):
            with urlopen(f"{base}/api/report/ENG-LIVE-1{suffix}") as rr:
                assert rr.status == 200 and len(rr.read()) > 20
    finally:
        server.shutdown()
        server.server_close()

    # Posture compare CLI
    r1 = tmp_path / "v1.json"
    r2 = tmp_path / "v2.json"
    r1.write_text(json.dumps({"metadata": {"bundle_id": "com.ex", "bundle_version": "1.0"}, "findings": []}), encoding="utf-8")
    r2.write_text(json.dumps({"metadata": {"bundle_id": "com.ex", "bundle_version": "1.1"}, "findings": []}), encoding="utf-8")
    res_cmp = CliRunner().invoke(cli, ["compare", "--v1", str(r1), "--v2", str(r2)])
    assert res_cmp.exit_code == 0 and '"risk_score_delta": 0.0' in res_cmp.output
