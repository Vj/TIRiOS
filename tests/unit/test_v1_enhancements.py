import json
from pathlib import Path
import plistlib
from unittest.mock import patch
import zipfile
from click.testing import CliRunner

from scripts.ios_entitlements_diff import compare_ipa_builds
from scripts.ios_firebase_config_audit import audit_firebase_config_ipa
from scripts.ios_flutter_audit import audit_flutter_ipa
from scripts.ios_privacy_manifest_audit import audit_ipa_privacy_coverage
from scripts.ios_recon_extractor import extract_recon
from scripts.ios_rn_bundle_audit import audit_rn_bundle_ipa
from scripts.ios_sandbox_offline_audit import audit_offline_sandbox
from tir_ios.acquisition.app_identifier import ApplicationIdentifier
from tir_ios.cli import cli
from tir_ios.core.models import Finding, ScanReport, Severity
from tir_ios.database.store import AssessmentDatabase
from tir_ios.modules.dast.frida_runner import FridaRuntimeAuditor
from tir_ios.modules.dast.keychain_auditor import KeychainAndSnapshotAuditor
from tir_ios.modules.sast.macho_inspector import MachOInspector
from tir_ios.modules.sast.permissions_auditor import PermissionsPrivacyAuditor
from tir_ios.modules.sast.plist_auditor import PlistAuditor
from tir_ios.modules.sast.secrets_scan import SecretsScanner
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


def test_claude_gap_checks_and_upgraded_scripts(tmp_path: Path, build_sample_ipa, mock_macho_factory):
    # 1. MinimumOSVersion < 14, scheme hijacking note, Razorpay secret, Required Reason API cross-check, UIWebView, static resilience
    ipa_legacy = build_sample_ipa(
        info_plist_dict={
            "MinimumOSVersion": "13.0",
            "NSCameraUsageDescription": "Camera",
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["legacyapp"]}],
        },
        extra_files={
            "main.jsbundle": b"\xc6\x1f\xbc\x03\x00\x00https://api.example.com/v1/hermes\x00AsyncStorage.setItem('pin','1234')",
            "config.json": b'{"rzp": "rzp_live_1234567890abcdef"}',
        },
    )
    bin_legacy = mock_macho_factory(
        has_pie=True,
        imported_symbols=["___stack_chk_fail", "_objc_release", "_OBJC_CLASS_$_UIWebView", "_sysctl"],
        crypt_id=1,
        cstrings=["NSUserDefaults", "/Applications/Cydia.app"],
    )
    from tir_ios.core.ipa_extractor import IPAWorkspace

    with patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[bin_legacy]):
        with IPAWorkspace(ipa_legacy) as ws:
            assert ws.app_dir and ws.main_binary_path
            plist_f = PlistAuditor(ws.app_dir, ws.info_plist, ws.main_binary_path).run_all()
            assert any("Legacy MinimumOSVersion" in f.title for f in plist_f)
            assert any("No applinks:" in f.evidence for f in plist_f)

            insp = MachOInspector(ws.main_binary_path)
            assert any("Deprecated UIWebView" in f.title for f in insp.run_all())
            cov = insp.get_resilience_coverage()
            assert cov["overall_status"] == "Partial" and "anti_frida" in cov["coverage_gaps"]

            sec_f = SecretsScanner(ws.app_dir, ws.main_binary_path).run_all()
            assert any("Razorpay" in f.title for f in sec_f)

            perm_f = PermissionsPrivacyAuditor(ws.app_dir, ws.info_plist, main_binary_path=ws.main_binary_path).run_all()
            assert any("Vague Usage Description" in f.title for f in perm_f)
            assert any("Missing Required Reason API" in f.title for f in perm_f)

        # Upgraded existing scripts (Hermes bytecode, Required Reason APIs, Recon schemes, Permissions diff)
        rn_res = audit_rn_bundle_ipa(ipa_legacy)
        assert rn_res["hermes_bytecode_detected"] is True
        assert any("hermes" in u for u in rn_res["extracted_urls"])

        priv_res = audit_ipa_privacy_coverage(ipa_legacy)
        assert "NSPrivacyAccessedAPICategoryUserDefaults" in priv_res["missing_required_reason_categories"]

        recon_res = extract_recon(ipa_legacy)
        assert "legacyapp" in recon_res["url_schemes"]

        ipa_v2_dir = tmp_path / "v2"
        ipa_v2_dir.mkdir()
        ipa_v2 = ipa_v2_dir / "v2.ipa"
        with zipfile.ZipFile(ipa_v2, "w") as zf:
            zf.writestr(
                "Payload/DemoApp.app/Info.plist",
                plistlib.dumps(
                    {
                        "CFBundleIdentifier": "com.example.demoapp",
                        "CFBundleExecutable": "DemoApp",
                        "CFBundleShortVersionString": "2.0.0",
                        "MinimumOSVersion": "15.0",
                        "NSFaceIDUsageDescription": "Authenticate user access cleanly",
                    },
                    fmt=plistlib.FMT_BINARY,
                ),
            )
            zf.writestr("Payload/DemoApp.app/DemoApp", b"\xcf\xfa\xed\xfe" + b"\x00" * 32)
        diff_res = compare_ipa_builds(ipa_legacy, ipa_v2)
        assert "NSFaceIDUsageDescription" in diff_res["permissions_added"]
        assert diff_res["min_os_version_old"] == "13.0" and diff_res["min_os_version_new"] == "15.0"

    # 2. SourceScanner native rules + Frida UserDefaults & Keychain ACL
    src_dir = tmp_path / "swift_gap"
    src_dir.mkdir()
    (src_dir / "SecureCheck.swift").write_text(
        'UserDefaults.standard.set(authToken, forKey: "auth_token")\n'
        'webView.evaluateJavaScript("load(\\"\\(input)\\")")\n'
        'tf.isSecureTextEntry = false\n'
        'try data.write(to: fileURL, options: [])\n'
        'CCCrypt(op, alg, opts, key, len, nil, src, slen, dst, dlen, &outLen)\n',
        encoding="utf-8",
    )
    src_titles = "\n".join(f.title for f in SourceCodeScanner(src_dir).run_all())
    assert "NSUserDefaults Cleartext Secret" in src_titles
    assert "evaluateJavaScript" in src_titles
    assert "isSecureTextEntry" in src_titles
    assert "NSFileProtectionComplete" in src_titles
    assert "CCCrypt With Hardcoded / Null IV" in src_titles

    frida = FridaRuntimeAuditor("com.demo")
    frida._on_message(
        {"type": "send", "payload": {"category": "TIR_DAST_EVENT", "check_type": "USERDEFAULTS_SECRET_WRITE", "location": "NSUserDefaults", "evidence": "key=jwt_token"}},
        None,
    )
    frida._on_message(
        {"type": "send", "payload": {"category": "TIR_DAST_EVENT", "check_type": "FILE_WEAK_PROTECTION", "location": "NSFileManager /tmp/auth.plist", "evidence": "NSFileProtectionKey='unset'"}},
        None,
    )
    frida._on_message(
        {"type": "send", "payload": {"category": "TIR_DAST_EVENT", "check_type": "KEYBOARD_CACHE_EXPOSED", "location": "UITextField", "evidence": "otp field autocorrectionType=0"}},
        None,
    )
    frida._on_message(
        {"type": "send", "payload": {"category": "TIR_DAST_EVENT", "check_type": "DEEP_LINK_SINK_REACHED", "location": "DeepLink -> WKWebView", "evidence": "URL 'demo://open' reached WKWebView"}},
        None,
    )
    frida_fids = {f.finding_id for f in frida.get_findings()}
    assert {"TIR-IOS-DAST-002", "TIR-IOS-DAST-003", "TIR-IOS-DAST-005", "TIR-IOS-DAST-010"}.issubset(frida_fids)

    kc = KeychainAndSnapshotAuditor()
    kc.audit_keychain_dump([{"svce": "AuthToken", "acct": "u1", "pdmn": "aku", "acco": False}])
    assert any("kSecAttrAccessControl" in f.evidence for f in kc.get_findings())


def test_enterprise_extensions_firebase_online_fusion_plugins_and_wizard(tmp_path: Path, build_sample_ipa):
    from types import SimpleNamespace
    from tir_ios.core.configuration import AnalyzerPlugin, AssessmentConfig
    from tir_ios.core.orchestrator import AssessmentOrchestrator
    from tir_ios.reporting.merger import merge_scan_reports
    from tir_ios.validation.correlator import FindingCorrelator

    # 1. Enterprise mobileprovision, Ad-Hoc/expired check, extension ATS, .dSYM/.xcconfig, Xamarin detection
    prov_bytes = b"CMS_HDR" + plistlib.dumps({
        "TeamIdentifier": ["ENT123"],
        "ProvisionsAllDevices": True,
        "ProvisionedDevices": ["00008110-AAAA", "00008110-BBBB"],
        "ExpirationDate": "2020-01-01T00:00:00Z",
        "Entitlements": {"com.apple.security.application-groups": ["group.com.demo.shared"]},
    }) + b"CMS_FTR"
    ent_ipa = build_sample_ipa(
        extra_files={
            "embedded.mobileprovision": prov_bytes,
            "PlugIns/Widget.appex/Info.plist": plistlib.dumps({
                "CFBundleIdentifier": "com.demo.widget",
                "CFBundleExecutable": "Widget",
                "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
            }),
            "Watch/WatchApp.app/Info.plist": plistlib.dumps({"CFBundleIdentifier": "com.demo.watch"}),
            "Frameworks/Mono.framework/Info.plist": plistlib.dumps({"CFBundleShortVersionString": "6.12"}),
            "App.dSYM/Contents/Info.plist": plistlib.dumps({"CFBundleIdentifier": "com.demo.dsym"}),
            "Debug.xcconfig": b"STAGING_KEY = demo_secret_123",
            "GoogleService-Info.plist": plistlib.dumps({
                "PROJECT_ID": "demo-fb",
                "BUNDLE_ID": "com.example.demoapp",
                "API_KEY": "AIzaSyTestFirebaseKey1234567890ABCDEF",
                "DATABASE_URL": "https://demo-fb.firebaseio.com",
                "STORAGE_BUCKET": "demo-fb.appspot.com",
            }),
        },
        info_plist_dict={"CFBundleURLTypes": [{"CFBundleURLSchemes": ["demopay"]}]},
    )

    inv = ApplicationIdentifier().from_ipa(ent_ipa)
    assert "Xamarin / .NET MAUI" in inv.detected_frameworks
    assert any(ext["type"] == "watch_app" for ext in inv.app_extensions)

    with patch("tir_ios.modules.sast.plist_auditor.lief.MachO.parse", return_value=[]):
        with IPAWorkspace_ctx(ent_ipa) as ws:
            pf = PlistAuditor(ws.app_dir, ws.info_plist, ws.main_binary_path).run_all()
            pf_text = "\n".join(f"{f.title} {f.evidence} {f.location}" for f in pf)
            assert "Enterprise Distribution Profile" in pf_text
            assert "Ad-Hoc Provisioned Devices" in pf_text
            assert "Expired Provisioning Profile" in pf_text
            assert "Widget.appex/Info.plist" in pf_text
            assert "WatchApp.app" in pf_text and "Watch Companion" in pf_text

            sec_f = SecretsScanner(ws.app_dir, ws.main_binary_path).run_all()
            sec_text = "\n".join(f.title for f in sec_f)
            assert "Bundled dSYM" in sec_text
            assert "Bundled .xcconfig" in sec_text

    # 2. Firebase online probe, Deep-link fuzzer & Web target export
    def _fake_fb(url: str):
        if "firebaseio.com" in url:
            return 200, '{"users": true}'
        if "firestore.googleapis.com" in url:
            return 403, '{"error":"PERMISSION_DENIED"}'
        if "firebasestorage" in url:
            return 200, '{"items":[]}'
        if "identitytoolkit" in url:
            return 200, '{"projectId":"demo-fb"}'
        return 404, ""

    fb_online = audit_firebase_config_ipa(ent_ipa, online_mode=True, requester=_fake_fb)
    assert any(f["severity"] == "Critical" for f in fb_online["online_findings"])
    assert any(f["rule_id"] == "TIR-IOS-SAST-020" for f in fb_online["online_findings"])

    sim_cmds = []
    recon = extract_recon(
        ent_ipa,
        fuzz_simulator=True,
        simulator_runner=lambda cmd, **kw: sim_cmds.append(cmd) or SimpleNamespace(returncode=0, stderr=""),
    )
    assert len(recon["deep_link_probes"]) == 4
    assert any(p["category"] == "open_redirect" for p in recon["deep_link_probes"])
    assert "url_schemes" in recon["web_scanner_targets"]

    # 3. Static-dynamic finding fusion + Dynamically Confirmed verification_status + Cross-platform iOS/Android merger
    sast_crypto = Finding(
        finding_id="TIR-IOS-SAST-030",
        title="CommonCrypto CCCrypt With Hardcoded / Null IV",
        severity=Severity.HIGH,
        cvss_score=7.1,
        masvs_category="MASVS-CRYPTO-1",
        mastg_test_id="MASTG-TEST-0061",
        phase="SAST",
        location="Crypto.swift:12",
        evidence="CCCrypt(..., nil, ...)",
        remediation="Use random IV",
        cwe="CWE-327",
    )
    dast_crypto = Finding(
        finding_id="TIR-IOS-SAST-006",
        title="Weak Cryptographic Algorithms (Runtime CCCrypt)",
        severity=Severity.HIGH,
        cvss_score=7.5,
        masvs_category="MASVS-CRYPTO-1",
        mastg_test_id="MASTG-TEST-0061",
        phase="DAST",
        location="libcommonCrypto.dylib CCCrypt",
        evidence="Runtime CCCrypt invoked with null IV (128-bit key)",
        remediation="Use random IV",
        validation_status="Confirmed",
        confidence="High",
    )
    fused = FindingCorrelator().correlate([sast_crypto, dast_crypto], consolidate=False)
    assert len(fused) == 1
    assert fused[0].verification_status == "Dynamically Confirmed"
    assert fused[0].validation_status == "Confirmed"
    assert "Runtime Confirmation:" in fused[0].poc

    ios_rep = tmp_path / "ios_m.json"
    android_rep = tmp_path / "android_m.json"
    ios_f = Finding(
        finding_id="TIR-IOS-SAST-020",
        title="Hardcoded Razorpay Key",
        severity=Severity.HIGH,
        cvss_score=7.5,
        masvs_category="MASVS-STORAGE-1",
        mastg_test_id="MASTG-TEST-0052",
        phase="SAST",
        location="Payload/Demo.app/config.json",
        evidence="Matched Razorpay API Key: rzp_***cdef",
        remediation="Remove secret",
        cwe="CWE-798",
    )
    ios_rep.write_text(ScanReport("Demo", "com.demo", "1.0", "15.0", findings=[ios_f]).to_json(), encoding="utf-8")
    android_rep.write_text(
        json.dumps({
            "metadata": {"platform": "Android", "app_name": "DemoAndroid"},
            "findings": [{
                "finding_id": "AND-SEC-020",
                "title": "Hardcoded Razorpay Key",
                "severity": "High",
                "masvs_category": "MASVS-STORAGE-1",
                "mastg_test_id": "MASTG-TEST-0052",
                "phase": "SAST",
                "location": "res/values/strings.xml",
                "evidence": "Matched Razorpay Key: rzp_***cdef",
                "remediation": "Remove secret",
                "cwe": "CWE-798",
            }],
        }),
        encoding="utf-8",
    )
    merged_cross = merge_scan_reports([ios_rep, android_rep])
    assert len(merged_cross.findings) == 1
    assert len(merged_cross.findings[0].affected_locations) == 2

    # 4. Custom YAML rule + Semgrep + AnalyzerPlugin + Interactive 7-Script Suite CLI
    src_ext = tmp_path / "ext_src"
    src_ext.mkdir()
    (src_ext / "App.swift").write_text("#if DEBUG\nlet bypassJailbreak = true\n#endif\nCustomUnsafeCall()\n", encoding="utf-8")
    yaml_rules = tmp_path / "team_rules.yaml"
    yaml_rules.write_text(
        "rules:\n"
        "  - rule_id: TEAM-SWIFT-001\n"
        "    title: Custom Team Unsafe Call\n"
        "    severity: Medium\n"
        "    pattern: 'CustomUnsafeCall'\n",
        encoding="utf-8",
    )
    sc = SourceCodeScanner(
        src_ext,
        custom_rules_path=yaml_rules,
        enable_semgrep=True,
        semgrep_runner=lambda *a, **kw: SimpleNamespace(
            stdout=json.dumps({"results": [{"check_id": "swift.insecure-rand", "path": "App.swift", "start": {"line": 2}, "extra": {"message": "Semgrep test hit", "severity": "WARNING"}}]})
        ),
    ).run_all()
    sc_ids_titles = "\n".join(f"{f.finding_id}:{f.title}" for f in sc)
    assert "TEAM-SWIFT-001:Custom Team Unsafe Call" in sc_ids_titles
    assert "Semgrep:" in sc_ids_titles
    assert "#if DEBUG" in sc_ids_titles

    class _DemoPlugin(AnalyzerPlugin):
        name = "demo_plugin"

        def analyze(self, target_dir, inventory, registry):
            return [registry.build_finding("TIR-IOS-SAST-030", str(target_dir), "Plugin verified hit")]

    cfg = AssessmentConfig(
        engagement_id="ENG-PLUGIN-1",
        workspace_dir=tmp_path / "p_out",
        db_path=tmp_path / "p_out" / "db.sqlite",
        evidence_dir=tmp_path / "p_out" / "ev",
        plugins=[_DemoPlugin()],
    )
    plug_rep = AssessmentOrchestrator(cfg).run_assessment(bundle_id="com.example.plugin")
    assert any("Plugin verified hit" in f.evidence for f in plug_rep.findings)

    out_wizard = tmp_path / "wiz_out"
    res = CliRunner().invoke(
        cli,
        ["interactive"],
        input=f"2\n\"{ent_ipa}\"\n{out_wizard}\n1,3,7\ny\n",
    )
    assert res.exit_code == 0, res.output
    assert (out_wizard / "audit_suite_summary.json").is_file()
    assert (out_wizard / "flutter_audit.json").is_file()
    assert (out_wizard / "firebase_audit.json").is_file()
    assert (out_wizard / "recon_extract.json").is_file()

    # 5. Swift/Obj-C class-dump surface extraction & Resilience runtime effectiveness grading
    from unittest.mock import MagicMock
    from tir_ios.modules.dast.resilience_auditor import ResilienceRuntimeAuditor

    cls_bin = MagicMock()
    cls_bin.header.cpu_type = "ARM64"
    sec_cn = MagicMock(); sec_cn.name = "__objc_classname"; sec_cn.content = list(b"AuthBiometricManager\x00PaymentCheckoutVC\x00")
    sec_mn = MagicMock(); sec_mn.name = "__objc_methname"; sec_mn.content = list(b"verifyOTPCode:\x00isJailbrokenDebug\x00")
    sec_cs = MagicMock(); sec_cs.name = "__cstring"; sec_cs.content = list(b"ok\x00")
    sym_sw = MagicMock(); sym_sw.name = "$s7PayApp12KeychainAuthC10encryptPinyyF"
    cls_bin.sections = [sec_cn, sec_mn, sec_cs]
    cls_bin.symbols = [sym_sw]
    cls_bin.imported_symbols = []
    cls_bin.libraries = []
    with patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[cls_bin]):
        cdump = MachOInspector(tmp_path / "dummy_bin").extract_class_dump_surface()
        assert cdump["objc_classes_count"] == 2
        assert cdump["objc_methods_count"] == 2
        assert cdump["swift_symbols_count"] == 1
        assert "AuthBiometricManager" in cdump["categorized_highlights"]["auth"]
        assert "PaymentCheckoutVC" in cdump["categorized_highlights"]["payment"]

    res_aud_weak = ResilienceRuntimeAuditor("com.demo")
    res_aud_weak._script = MagicMock()
    res_aud_weak._script.exports_sync.get_telemetry_summary.return_value = {
        "sawJailbreakCheck": True,
        "sawAntiDebugCheck": False,
        "sawAppAttest": False,
        "reactionObserved": "none",
        "reactionDetails": [],
    }
    weak_f = res_aud_weak.stop()
    assert res_aud_weak.resilience_effectiveness["status"].startswith("Weak")
    assert any("Without Effective Blocking" in f.title for f in weak_f)

    res_aud_eff = ResilienceRuntimeAuditor("com.demo")
    res_aud_eff._script = MagicMock()
    res_aud_eff._script.exports_sync.get_telemetry_summary.return_value = {
        "sawJailbreakCheck": True,
        "sawAntiDebugCheck": True,
        "sawAppAttest": True,
        "reactionObserved": "terminated",
        "reactionDetails": ["terminated: exit"],
    }
    eff_f = res_aud_eff.stop()
    assert res_aud_eff.resilience_effectiveness["status"].startswith("Effective")
    assert not any("Without Effective Blocking" in f.title for f in eff_f)


def IPAWorkspace_ctx(ipa_path: Path):
    from tir_ios.core.ipa_extractor import IPAWorkspace
    return IPAWorkspace(ipa_path)


def test_tier1_tier2_bundle_xxe_plist_certs_hotpatch_trustkit_source_and_quality_gates(
    tmp_path: Path, build_sample_ipa, mock_macho_factory
):
    import sqlite3
    from unittest.mock import MagicMock
    from tir_ios.core.ipa_extractor import IPAExtractionError, IPAWorkspace, safe_plist_loads
    from tir_ios.evidence.evidence_manager import EvidenceManager
    from tir_ios.modules.dast.resilience_auditor import ResilienceRuntimeAuditor
    from tir_ios.validation.correlator import FindingCorrelator

    # Tier 1: safe_plist_loads allows standard Apple DOCTYPE plist while blocking <!ENTITY XXE
    apple_xml = b'<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>CFBundleExecutable</key><string>Demo</string></dict></plist>'
    assert safe_plist_loads(apple_xml)["CFBundleExecutable"] == "Demo"

    xxe_xml = b'<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY lol "xxe">]><plist version="1.0"><dict/></plist>'
    try:
        safe_plist_loads(xxe_xml, "Evil.plist")
        raise AssertionError("Should reject <!ENTITY in XML plist")
    except IPAExtractionError:
        pass

    xxe_ipa = tmp_path / "xxe.ipa"
    with zipfile.ZipFile(xxe_ipa, "w") as zf:
        zf.writestr("Payload/Evil.app/Info.plist", xxe_xml)
        zf.writestr("Payload/Evil.app/Evil", b"\xcf\xfa\xed\xfe")
    try:
        with IPAWorkspace(xxe_ipa):
            raise AssertionError("IPAWorkspace should block XML <!ENTITY Info.plist")
    except IPAExtractionError:
        pass

    # Tier 1: Secret redaction for Razorpay & OTP
    ev_mgr = EvidenceManager(tmp_path / "ev", engagement_id="ENG-T1", redact=True)
    masked_item = ev_mgr.record_text_evidence(
        testcase_id="TC-SEC",
        finding_id="TIR-IOS-SAST-020",
        artifact_type="test",
        description="redact check",
        content='{"rzp":"rzp_' + 'live_1234567890abcdefg","otp":"994411"}',
    )
    saved_txt = Path(masked_item.redacted_file_path).read_text(encoding="utf-8")
    assert "rzp_" + "live_1234567890abcdefg" not in saved_txt
    assert "994411" not in saved_txt

    # Tier 2 IPA Material: bundled .p12, .mobileconfig, CodePush hot-patch, pre-populated SQLite DB, TrustKit plist
    pre_db = tmp_path / "seed.sqlite"
    with sqlite3.connect(pre_db) as conn:
        conn.execute("CREATE TABLE seed (api_key TEXT)")
        conn.execute("INSERT INTO seed VALUES (?)", ("AIzaSy" + ("1" * 33),))
    ipa = build_sample_ipa(
        info_plist_dict={
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
            "TSKConfiguration": {
                "TSKPinnedDomains": {
                    "api.bank.example": {
                        "TSKPublicKeyHashes": ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="],
                        "TSKEnforcePinning": False,
                        "TSKExpirationDate": "2020-01-01T00:00:00Z",
                    }
                }
            },
        },
        extra_files={
            "certs/client.p12": b"p12bytes",
            "config/dev.mobileconfig": b"<plist/>",
            "Frameworks/CodePush.framework/CodePush": b"binary",
            "assets/preloaded.sqlite": pre_db.read_bytes(),
        },
    )
    with IPAWorkspace(ipa) as ws:
        mock_bin = mock_macho_factory()
        with (
            patch("tir_ios.modules.sast.secrets_scan.lief.MachO.parse", return_value=[mock_bin]),
            patch("tir_ios.modules.sast.plist_auditor.lief.MachO.parse", return_value=[mock_bin]),
        ):
            sec_f = SecretsScanner(ws.app_dir, ws.main_binary_path).run_all()
            pl_f = PlistAuditor(ws.app_dir, ws.info_plist, ws.main_binary_path).run_all()

    sec_titles = "\n".join(f.title for f in sec_f)
    assert "Bundled .p12 Artifact" in sec_titles
    assert "Bundled .mobileconfig Artifact" in sec_titles
    assert "Remote Hot-Patch / Dynamic Update SDK" in sec_titles
    assert any(f.location.endswith("assets/preloaded.sqlite") for f in sec_f)

    pl_titles = "\n".join(f.title for f in pl_f)
    assert "TrustKit Missing Backup Pin" in pl_titles
    assert "TrustKit Pinning Disabled/Contradicted" in pl_titles
    assert "Expired TrustKit Pin" in pl_titles

    # Correlation: TrustKit TIR-IOS-SAST-012 + Bypassed Pinning TIR-IOS-DAST-020 -> Confirmed Fusion
    tsk_hit = next(f for f in pl_f if "TrustKit" in f.title)
    dast_pin = Finding(
        finding_id="TIR-IOS-DAST-020",
        title="Missing Certificate Pinning",
        severity=Severity.MEDIUM,
        cvss_score=5.9,
        masvs_category="MASVS-NETWORK-2",
        mastg_test_id="MASTG-TEST-0067",
        phase="DAST",
        location="https://api.bank.example/v1/login",
        evidence="MITM proxy intercepted TLS traffic for pinned host",
        remediation="Enforce TrustKit",
    )
    fused_pin = FindingCorrelator().correlate([tsk_hit, dast_pin], consolidate=False)
    assert len(fused_pin) == 2
    assert all(f.verification_status == "Dynamically Confirmed" for f in fused_pin)
    assert all("Corroboration:" in f.poc for f in fused_pin)

    # Tier 2 Source Patterns: hotpatch, OAuth WKWebView, non-HTTP ws://, client-side StoreKit trust, BFSI UIScreen
    src_dir = tmp_path / "bfsi_src"
    src_dir.mkdir()
    (src_dir / "PaymentFlow.swift").write_text(
        'JSContext().evaluateScript(remoteJS)\n'
        'let authWeb = WKWebView(); // oauth authorize?client_id=123\n'
        'let sock = "ws://stream.bank.example/feed"\n'
        'UserDefaults.standard.set(true, forKey: "isSubscribed")\n'
        'let carrier = CTTelephonyNetworkInfo()\n',
        encoding="utf-8",
    )
    src_hits = SourceCodeScanner(src_dir).run_all()
    src_titles = "\n".join(f.title for f in src_hits)
    assert "Remote Hot-Patch / Dynamic Code Loading" in src_titles
    assert "OAuth / Auth Flow Hosted in WKWebView" in src_titles
    assert "Cleartext Non-HTTP Socket Protocol" in src_titles
    assert "Client-Side Trust Logic" in src_titles
    assert "BFSI Device Binding / MPIN Client Indicators" in src_titles

    # Quality Gate 3 & 4 checks
    res_aud = ResilienceRuntimeAuditor("com.bank.demo")
    res_aud._script = MagicMock()
    res_aud._script.exports_sync.get_telemetry_summary.return_value = {
        "sawJailbreakCheck": True,
        "sawAntiDebugCheck": False,
        "sawAppAttest": False,
        "reactionObserved": "none",
        "reactionDetails": [],
    }
    weak_findings = res_aud.stop()
    assert "Observed" in res_aud.resilience_effectiveness["certainty"]
    assert "jailbreak_fs_or_dyld_probes" in res_aud.resilience_effectiveness["triggered_checks"]
    assert res_aud.resilience_effectiveness["unobserved_reactions"]
    weak_blocking = next(f for f in weak_findings if "Without Effective Blocking" in f.title)
    assert weak_blocking.validation_status == "Suspected"

    cls_bin = MagicMock()
    cls_bin.header.cpu_type = "ARM64"
    sec_cn = MagicMock(); sec_cn.name = "__objc_classname"; sec_cn.content = list(b"LoginVC\x00")
    sec_mn = MagicMock(); sec_mn.name = "__objc_methname"; sec_mn.content = list(b"submitPin:\x00")
    cls_bin.sections = [sec_cn, sec_mn]
    cls_bin.symbols = []
    with patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[cls_bin]):
        surface = MachOInspector(tmp_path / "bin").extract_class_dump_surface()
        assert "manual_testing_aid_disclaimer" in surface
        assert "not reported as an automated security finding" in surface["manual_testing_aid_disclaimer"]
