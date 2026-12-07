import datetime
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import lief

from tir_ios.acquisition.app_identifier import ApplicationIdentifier
from tir_ios.cli import cli
from tir_ios.core.models import Finding, Severity
from tir_ios.modules.api.api_analyzer import APIAnalyzer
from tir_ios.modules.dast.frida_runner import FridaRuntimeAuditor
from tir_ios.modules.dast.proxy_auditor import ProxyTrafficAuditor
from tir_ios.modules.sast.dependency_scanner import DependencyAndSBOMScanner
from tir_ios.modules.sast.macho_inspector import MachOInspector
from tir_ios.validation.correlator import FindingCorrelator


def test_macho_debug_symbols_and_recursive_dylib_pie_guard(tmp_path: Path, mock_macho_factory):
    app_dir = tmp_path / "Demo.app"
    fw_bin = app_dir / "Frameworks/Helper.framework/Helper"
    main_bin = app_dir / "Demo"
    fw_bin.parent.mkdir(parents=True)
    fw_bin.write_bytes(b"stub")
    main_bin.write_bytes(b"stub")

    # Main binary has debug STAB symbols -> TIR-IOS-SAST-031
    main_stub = mock_macho_factory(
        has_pie=True,
        imported_symbols=["___stack_chk_fail", "_objc_release"],
        crypt_id=1,
    )
    dbg_sym = MagicMock()
    dbg_sym.raw_type = 0x20  # N_STAB
    main_stub.symbols = [dbg_sym]

    # Framework dylib has no PIE (normal for MH_DYLIB) -> must NOT raise TIR-IOS-SAST-001
    dylib_stub = mock_macho_factory(
        has_pie=False,
        imported_symbols=["___stack_chk_fail", "_objc_release"],
        crypt_id=1,
    )
    dylib_stub.header.file_type = lief.MachO.Header.FILE_TYPE.DYLIB
    dylib_stub.symbols = []

    def _parse(p: str):
        return [dylib_stub] if "Helper" in p else [main_stub]

    with patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", side_effect=_parse):
        findings = MachOInspector.inspect_bundle_binaries(app_dir, main_bin)

    ids = [f.finding_id for f in findings]
    assert "TIR-IOS-SAST-031" in ids
    assert "TIR-IOS-SAST-001" not in ids


def test_x509_cert_parsing_installed_app_and_cartfile(tmp_path: Path):
    # Generate self-signed DER cert to verify _parse_provisioning_profile X.509 extraction
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Apple Development: Test User")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(123456)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    der_bytes = cert.public_bytes(serialization.Encoding.DER)

    import plistlib

    bundle = tmp_path / "Signed.app"
    bundle.mkdir()
    prov_plist = plistlib.dumps(
        {"Name": "DevProfile", "TeamIdentifier": ["TEAM999"], "DeveloperCertificates": [der_bytes]},
        fmt=plistlib.FMT_XML,
    )
    (bundle / "embedded.mobileprovision").write_bytes(b"CMSHEADER" + prov_plist + b"CMSTRAILER")

    prov = ApplicationIdentifier._parse_provisioning_profile(bundle)
    assert prov["team_id"] == "TEAM999"
    assert len(prov["certificates"]) == 1
    assert "Apple Development: Test User" in prov["certificates"][0]["subject"]

    mock_bridge = MagicMock()
    mock_bridge.list_installed_apps.return_value = [
        {"bundle_id": "com.test.installed", "app_name": "InstalledApp", "version": "3.1.0", "executable": "InstalledApp"}
    ]
    inv = ApplicationIdentifier().from_installed_app("com.test.installed", bridge=mock_bridge)
    assert inv.input_type == "installed_app" and inv.version == "3.1.0"

    (tmp_path / "Cartfile.resolved").write_text('github "Alamofire/Alamofire" "5.8.0"\n', encoding="utf-8")
    dep_findings = DependencyAndSBOMScanner(source_dir=tmp_path).run_all()
    assert any(f.finding_id == "TIR-IOS-SC-001" and "Alamofire" in f.title for f in dep_findings)


def test_frida_permission_crypto_events_and_proxy_response_bola(tmp_path: Path):
    aud = FridaRuntimeAuditor("com.example.demo")
    aud._on_message(
        {"type": "send", "payload": {"category": "TIR_PERMISSION_EVENT", "permission_id": "NSCameraUsageDescription"}},
        None,
    )
    aud._on_message(
        {"type": "send", "payload": {"category": "TIR_CRYPTO_EVENT", "location": "CCCrypt", "evidence": "weak DES"}},
        None,
    )
    assert "NSCameraUsageDescription" in aud.observed_permissions
    assert any(f.finding_id == "TIR-IOS-SAST-006" and f.validation_status == "Confirmed" for f in aud._findings)

    proxy = ProxyTrafficAuditor(output_json_path=tmp_path / "proxy.json")
    flow = SimpleNamespace(
        request=SimpleNamespace(
            method="GET",
            scheme="https",
            pretty_host="api.example.com",
            path="/v1/orders/42",
            headers={"Authorization": "Bearer abc"},
            query={},
        ),
        response=SimpleNamespace(
            status_code=302,
            headers={"Location": "http://api.example.com/fallback", "Access-Control-Allow-Origin": "*"},
            text="Traceback (most recent call last): fail",
        ),
    )
    proxy.request(flow)
    proxy.response(flow)
    proxy.done()

    exported = json.loads((tmp_path / "proxy.json").read_text(encoding="utf-8"))
    assert len(exported["observed_endpoints"]) == 1
    assert {f["finding_id"] for f in exported["findings"]} == {"TIR-IOS-DAST-021", "TIR-IOS-API-004", "TIR-IOS-API-005"}

    analyzer = APIAnalyzer()
    analyzer.ingest_observed_endpoints(exported["observed_endpoints"])
    assert len(analyzer.endpoints) == 1

    def _bola_req(method, url, headers):
        return 200, {}, '{"order": 42, "owner": "alice"}'

    bola_findings = analyzer.run_bola_check(
        base_url="https://api.example.com",
        endpoint_template="/v1/orders/{id}",
        test_record_id="42",
        owner_headers={"Authorization": "Bearer userA"},
        other_user_headers={"Authorization": "Bearer userB"},
        requester=_bola_req,
    )
    assert len(bola_findings) == 1 and bola_findings[0].validation_status == "Confirmed"


def test_correlator_suppression_assess_proxy_retest_html_and_triage(tmp_path: Path, build_sample_ipa, mock_macho_factory):
    f1 = Finding(
        finding_id="TIR-IOS-SAST-013",
        title="Custom URL Schemes",
        severity=Severity.LOW,
        cvss_score=3.5,
        masvs_category="MASVS-PLATFORM-1",
        mastg_test_id="MASTG-TEST-0075",
        phase="SAST",
        location="Payload/DemoApp.app/Info.plist -> CFBundleURLTypes",
        evidence="demoapp",
        remediation="Use Universal Links",
    )
    suppressed = FindingCorrelator().correlate(
        [f1],
        suppressions=[{"finding_id": "TIR-IOS-SAST-013", "location_regex": "CFBundleURLTypes"}],
    )
    assert suppressed[0].validation_status == "False Positive"

    ipa_path = build_sample_ipa(info_plist_dict={"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}})
    proxy_json = tmp_path / "proxy.json"
    proxy_json.write_text(
        json.dumps(
            {
                "observed_endpoints": [{"method": "GET", "path": "/v1/me", "host": "api.example.com", "auth_header_present": "true"}],
                "findings": [
                    {
                        "finding_id": "TIR-IOS-DAST-020",
                        "title": "Missing Pinning",
                        "severity": "Medium",
                        "cvss_score": 5.9,
                        "masvs_category": "MASVS-NETWORK-2",
                        "mastg_test_id": "MASTG-TEST-0067",
                        "phase": "DAST",
                        "location": "https://api.example.com",
                        "evidence": "Accepted proxy CA",
                        "remediation": "Enable pinning",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    hardened = mock_macho_factory(has_pie=True, imported_symbols=["___stack_chk_fail", "_objc_release"], crypt_id=1)
    hardened.symbols = []
    out_dir = tmp_path / "out"
    runner = CliRunner()

    with (
        patch("tir_ios.acquisition.app_identifier.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.plist_auditor.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.secrets_scan.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.core.device_bridge.IOSDeviceBridge", side_effect=RuntimeError("No device")),
    ):
        res = runner.invoke(
            cli,
            [
                "assess",
                "--ipa",
                str(ipa_path),
                "--proxy-findings",
                str(proxy_json),
                "--profile",
                "comprehensive",
                "--engagement-id",
                "ENG-PROXY-1",
                "--output",
                str(out_dir),
            ],
        )
        assert res.exit_code == 0

    rep_json = out_dir / "ENG-PROXY-1_report.json"
    data = json.loads(rep_json.read_text(encoding="utf-8"))
    assert (out_dir / "ENG-PROXY-1_checkpoint.json").is_file()
    assert any(f["finding_id"] == "TIR-IOS-DAST-020" for f in data["findings"])

    fp = data["findings"][0]["fingerprint"]
    res_triage = runner.invoke(
        cli,
        [
            "triage",
            "--engagement-id",
            "ENG-PROXY-1",
            "--db",
            str(out_dir / "tirios.db"),
            "--fingerprint",
            fp,
            "--status",
            "Fixed",
            "--notes",
            "Verified fix",
        ],
    )
    assert res_triage.exit_code == 0

    retest_html = tmp_path / "retest.html"
    res_retest = runner.invoke(
        cli,
        ["retest", "--baseline", str(rep_json), "--current", str(rep_json), "--html", str(retest_html)],
    )
    assert res_retest.exit_code == 0
    assert retest_html.is_file()
    assert "TIRiOS Remediation Verification Report" in retest_html.read_text(encoding="utf-8")
