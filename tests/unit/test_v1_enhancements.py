import json
from pathlib import Path
import plistlib
from unittest.mock import patch
import zipfile
from click.testing import CliRunner

from scripts.ios_firebase_config_audit import audit_firebase_config_ipa
from scripts.ios_flutter_audit import audit_flutter_ipa
from scripts.ios_privacy_manifest_audit import audit_ipa_privacy_coverage
from scripts.ios_rn_bundle_audit import audit_rn_bundle_ipa
from scripts.ios_sandbox_offline_audit import audit_offline_sandbox
from tir_ios.acquisition.app_identifier import ApplicationIdentifier
from tir_ios.cli import cli
from tir_ios.core.models import Finding, ScanReport, Severity
from tir_ios.database.store import AssessmentDatabase
from tir_ios.modules.dast.frida_runner import FridaRuntimeAuditor
from tir_ios.modules.dast.keychain_auditor import KeychainAndSnapshotAuditor
from tir_ios.modules.sast.permissions_auditor import PermissionsPrivacyAuditor
from tir_ios.modules.sast.plist_auditor import PlistAuditor
from tir_ios.modules.sast.source_scanner import SourceCodeScanner
from tir_ios.reporting.exporters import ReportExporter
from tir_ios.reporting.pdf_generator import PDFReportGenerator


def test_framework_detection_missing_manifests_and_flutter_firebase_rn_scripts(
    tmp_path: Path, build_sample_ipa, mock_macho_factory
):
    flutter_ipa = build_sample_ipa(
        info_plist_dict={
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["com.googleusercontent.apps.12345"]}],
            "NSAppTransportSecurity": {
                "NSAllowsLocalNetworking": True,
                "NSPinnedDomains": {
                    "api.example.com": {
                        "NSPinnedLeafIdentities": [{"SPKI-SHA256-BASE64": "abc123=="}]
                    }
                },
            },
        },
        extra_files={
            "Frameworks/Flutter.framework/Info.plist": plistlib.dumps({"CFBundleShortVersionString": "1.0"}),
            "Frameworks/Flutter.framework/Flutter": b"stub",
            "Frameworks/App.framework/Info.plist": plistlib.dumps({"CFBundleShortVersionString": "1.0"}),
            "Frameworks/App.framework/App": b"stub",
            "Frameworks/flutter_secure_storage_darwin.framework/Info.plist": plistlib.dumps({"CFBundleShortVersionString": "10.0.0"}),
            "GoogleService-Info.plist": plistlib.dumps(
                {
                    "PROJECT_ID": "creadx-demo",
                    "BUNDLE_ID": "com.example.demoapp",
                    "API_KEY": "AIzaSyDummyFirebaseKey12345678901234567",
                    "REVERSED_CLIENT_ID": "com.googleusercontent.apps.12345",
                },
                fmt=plistlib.FMT_BINARY,
            ),
            "main.jsbundle": b'AsyncStorage.setItem("auth_token", "xyz"); fetch("https://api.example.com/v1");',
            "main.jsbundle.map": b"{}",
        },
    )

    runner_bin = mock_macho_factory(has_pie=True, imported_symbols=["___stack_chk_fail", "_objc_release"], crypt_id=1)
    dart_bin = mock_macho_factory(cstrings=["package:creadxmoney/services/api.dart", "https://api.example.com/v2/auth"])

    def _parse(p: str):
        return [dart_bin] if p.endswith("App.framework/App") else [runner_bin]

    with patch("tir_ios.modules.sast.secrets_scan.lief.MachO.parse", side_effect=_parse):
        inv = ApplicationIdentifier().from_ipa(flutter_ipa)
        assert "Flutter" in inv.detected_frameworks
        assert "Firebase" in inv.detected_frameworks
        assert "React Native" in inv.detected_frameworks
        assert "Flutter" in inv.missing_privacy_manifests

        flutter_res = audit_flutter_ipa(flutter_ipa)
        assert flutter_res["is_flutter"] is True
        assert flutter_res["dart_obfuscation_likely"] is False
        assert any("api.dart" in p for p in flutter_res["exposed_dart_package_paths_sample"])

        rn_res = audit_rn_bundle_ipa(flutter_ipa)
        assert rn_res["is_hybrid_or_rn"] is True
        assert "main.jsbundle.map" in rn_res["exposed_source_maps"]
        assert "auth_token" in rn_res["async_storage_keys"]

        fb_res = audit_firebase_config_ipa(flutter_ipa)
        assert fb_res["firebase_config_found"] is True
        assert fb_res["configs"][0]["reversed_client_scheme_registered"] is True
        assert "AIzaSyDummy" not in json.dumps(fb_res)

        priv_cov = audit_ipa_privacy_coverage(flutter_ipa)
        assert "Flutter.framework" in priv_cov["missing_manifest_frameworks"]


def test_plist_source_frida_and_keychain_enhancements(tmp_path: Path, build_sample_ipa, mock_macho_factory):
    ipa = build_sample_ipa(
        info_plist_dict={
            "NSAppTransportSecurity": {
                "NSAllowsLocalNetworking": True,
                "NSPinnedDomains": {
                    "api.example.com": {"NSPinnedLeafIdentities": [{"SPKI-SHA256-BASE64": "onlyone=="}]}
                },
            }
        }
    )
    stub = mock_macho_factory(
        has_code_signature=True,
        code_sig_bytes=plistlib.dumps({"com.apple.developer.default-data-protection": "NSFileProtectionNone"}),
    )
    from tir_ios.core.ipa_extractor import IPAWorkspace

    with patch("tir_ios.modules.sast.plist_auditor.lief.MachO.parse", return_value=[stub]):
        with IPAWorkspace(ipa) as ws:
            assert ws.app_dir and ws.main_binary_path
            plist_findings = PlistAuditor(ws.app_dir, ws.info_plist, ws.main_binary_path).run_all()
            assert any("NSAllowsLocalNetworking" in f.title for f in plist_findings)
            assert any("Single/Missing Backup Pin" in f.title for f in plist_findings)
            assert any("NSFileProtectionNone" in f.evidence for f in plist_findings)

    src = tmp_path / "cross_src"
    src.mkdir()
    (src / "NetClient.dart").write_text(
        'client.badCertificateCallback = (cert, host, port) => true;\n'
        'prefs.setString("auth_token", token);\n',
        encoding="utf-8",
    )
    (src / "Login.tsx").write_text(
        'const FIREBASE_API_KEY = "AIzaHardcodedRNExample12345";\n'
        'AsyncStorage.setItem("session_token", tok);\n',
        encoding="utf-8",
    )
    src_findings = SourceCodeScanner(src).run_all()
    src_titles = "\n".join(f.title for f in src_findings)
    assert "badCertificateCallback" in src_titles
    assert "Cleartext Token or PII Storage" in src_titles
    assert "Hardcoded React Native" in src_titles

    frida = FridaRuntimeAuditor("com.example.demo")
    frida._on_message({"type": "send", "payload": {"category": "TIR_TRUST_EVENT", "tls_stack": "BoringSSL"}}, None)
    assert "BoringSSL" in frida.tls_stacks_observed

    kc = KeychainAndSnapshotAuditor()
    kc_findings = kc.audit_keychain_dump([{"svce": "Auth", "acct": "user1", "pdmn": "ak", "sync": True}])
    assert any("iCloud Keychain sync" in f.evidence for f in kc_findings)


def test_sandbox_script_sarif_suppressions_matrix_screenshots_and_cli_gate(tmp_path: Path, build_sample_ipa, mock_macho_factory):
    # Offline sandbox script
    sb = tmp_path / "sandbox"
    (sb / "Documents").mkdir(parents=True)
    (sb / "Documents" / "session.json").write_text('{"access_token": "tok_offline_123456"}', encoding="utf-8")
    sb_res = audit_offline_sandbox(sb)
    assert sb_res["total_weaknesses_confirmed"] >= 1

    # Screenshot evidence + SARIF + MASVS matrix + Suppressions export
    png_path = tmp_path / "shot.png"
    png_path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
    f_high = Finding(
        finding_id="TIR-IOS-SAST-010",
        title="ATS Disabled",
        severity=Severity.HIGH,
        cvss_score=7.6,
        cvss_vector="CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        masvs_category="MASVS-NETWORK-1",
        mastg_test_id="MASTG-TEST-0065",
        phase="SAST",
        location="Info.plist",
        evidence="NSAllowsArbitraryLoads=true",
        remediation="Disable ATS exception",
    )
    f_fp = Finding(
        finding_id="TIR-IOS-SAST-013",
        title="Custom URL Scheme",
        severity=Severity.LOW,
        cvss_score=1.8,
        masvs_category="MASVS-PLATFORM-1",
        mastg_test_id="MASTG-TEST-0075",
        phase="SAST",
        location="Info.plist",
        evidence="demo://",
        remediation="Use Universal Links",
        validation_status="False Positive",
        lifecycle_status="False positive",
    )
    rep = ScanReport(
        app_name="Demo",
        bundle_id="com.demo.app",
        bundle_version="1.0.0",
        min_os_version="14.0",
        engagement_id="ENG-SARIF-1",
        inventory={"detected_frameworks": ["Flutter"], "missing_privacy_manifests": ["Flutter"]},
        findings=[f_high, f_fp],
        evidence_items=[
            {
                "evidence_id": "EV-SHOT-1",
                "finding_id": "TIR-IOS-SAST-010",
                "testcase_id": "TC-IOS-NET-001",
                "artifact_type": "screenshot",
                "timestamp": "2026-12-09T10:00:00Z",
                "sha256": "a" * 64,
                "file_path": str(png_path),
                "description": "Runtime screenshot",
                "content_preview": "[binary]",
            }
        ],
    )

    sarif_path = tmp_path / "out.sarif"
    ReportExporter.export_sarif(rep, sarif_path)
    sarif_data = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
    assert len(sarif_data["runs"][0]["results"]) == 2
    assert sarif_data["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["cvss_version"] == "4.0"

    html_out = tmp_path / "rep.html"
    PDFReportGenerator().generate_html(rep, html_out)
    html_txt = html_out.read_text(encoding="utf-8")
    assert "OWASP MASVS v2.0 Domain Coverage" in html_txt
    assert "data:image/png;base64," in html_txt
    assert "Detected Runtime Stack" in html_txt

    db_path = tmp_path / "tirios.db"
    AssessmentDatabase(db_path).save_assessment(rep)
    sup_path = tmp_path / "suppressions.json"
    res_sup = CliRunner().invoke(
        cli,
        ["suppressions", "export", "--engagement-id", "ENG-SARIF-1", "--db", str(db_path), "-o", str(sup_path)],
    )
    assert res_sup.exit_code == 0
    sup_data = json.loads(sup_path.read_text(encoding="utf-8"))
    assert len(sup_data["suppressions"]) == 1 and sup_data["suppressions"][0]["fingerprint"] == f_fp.fingerprint

    # CLI --sarif & --fail-on gate exits code 2
    ipa = build_sample_ipa(info_plist_dict={"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}})
    hardened = mock_macho_factory(has_pie=True, imported_symbols=["___stack_chk_fail", "_objc_release"], crypt_id=1)
    ci_out = tmp_path / "ci_out"
    with (
        patch("tir_ios.acquisition.app_identifier.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.plist_auditor.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.secrets_scan.lief.MachO.parse", return_value=[hardened]),
    ):
        res_ci = CliRunner().invoke(
            cli,
            [
                "assess",
                "--ipa",
                str(ipa),
                "--profile",
                "quick",
                "--engagement-id",
                "ENG-CI-1",
                "--output",
                str(ci_out),
                "--sarif",
                "--fail-on",
                "High",
            ],
        )
    assert res_ci.exit_code == 2
    assert (ci_out / "ENG-CI-1_report.sarif").is_file()
