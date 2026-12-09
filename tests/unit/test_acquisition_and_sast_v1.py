import json
import plistlib
from pathlib import Path
from unittest.mock import patch

from tir_ios.acquisition.app_identifier import ApplicationIdentifier
from tir_ios.modules.sast.dependency_scanner import DependencyAndSBOMScanner
from tir_ios.modules.sast.permissions_auditor import PermissionsPrivacyAuditor
from tir_ios.modules.sast.source_scanner import SourceCodeScanner


def test_application_identifier_supports_ipa_source_api_and_manual(tmp_path: Path, build_sample_ipa, mock_macho_factory):
    fw_plist = plistlib.dumps({"CFBundleShortVersionString": "5.0.0"}, fmt=plistlib.FMT_BINARY)
    ext_plist = plistlib.dumps(
        {
            "CFBundleIdentifier": "com.example.demoapp.widget",
            "NSExtension": {"NSExtensionPointIdentifier": "com.apple.widgetkit-extension"},
        },
        fmt=plistlib.FMT_BINARY,
    )
    ipa_path = build_sample_ipa(
        info_plist_dict={"CFBundleVersion": "42", "CFBundleURLTypes": [{"CFBundleURLSchemes": ["demo"]}]},
        extra_files={
            "Frameworks/Alamofire.framework/Info.plist": fw_plist,
            "PlugIns/DemoWidget.appex/Info.plist": ext_plist,
        },
    )

    signed = mock_macho_factory(
        has_code_signature=True,
        code_sig_bytes=plistlib.dumps(
            {
                "com.apple.developer.team-identifier": "TEAM12345",
                "com.apple.developer.associated-domains": ["applinks:example.com"],
            },
            fmt=plistlib.FMT_XML,
        ),
    )

    ident = ApplicationIdentifier()
    with patch("tir_ios.acquisition.app_identifier.lief.MachO.parse", return_value=[signed]):
        inv = ident.from_ipa(ipa_path)

    assert inv.input_type == "ipa"
    assert len(inv.sha256) == 64
    assert inv.build_number == "42"
    assert inv.team_id == "TEAM12345"
    assert inv.architectures == ["ARM64"]
    assert inv.url_schemes == ["demo"]
    assert inv.associated_domains == ["applinks:example.com"]
    assert len(inv.embedded_frameworks) == 1 and inv.embedded_frameworks[0]["name"] == "Alamofire"
    assert len(inv.app_extensions) == 1 and inv.app_extensions[0]["name"] == "DemoWidget.appex"

    # Source dir acquisition
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "Auth.swift").write_text("let x = 1\n", encoding="utf-8")
    src_inv = ident.from_source_directory(src_dir)
    assert src_inv.input_type == "source_code"
    assert src_inv.source_files_count == 1

    # API spec & manual acquisition
    spec = tmp_path / "openapi.json"
    spec.write_text(json.dumps({"info": {"title": "PaymentsAPI", "version": "2.1"}}), encoding="utf-8")
    api_inv = ident.from_api_spec(spec)
    assert api_inv.app_name == "PaymentsAPI"
    manual_inv = ident.from_manual("com.manual.app", "ManualApp", "1.0")
    assert manual_inv.bundle_id == "com.manual.app"


def test_source_scanner_detects_swift_objc_issues(tmp_path: Path):
    src = tmp_path / "ios_src"
    src.mkdir()
    (src / "CryptoHelper.swift").write_text(
        'let aesKey = "HardcodedSuperSecretKey123"\n'
        'let h = Insecure.MD5.hash(data: d)\n'
        'let r = sqlite3_exec(db, "SELECT * FROM users WHERE id = \\(uid)", nil, nil, nil)\n'
        'NSLog("password=\\(pw)")\n',
        encoding="utf-8",
    )
    findings = SourceCodeScanner(src).run_all()
    titles = "\n".join(f.title for f in findings)
    assert "Hardcoded Static IV or Encryption Key" in titles
    assert "Weak Cryptographic Algorithm" in titles
    assert "Raw SQL String Interpolation" in titles
    assert "Sensitive Data Written to NSLog" in titles


def test_permissions_auditor_distinguishes_declared_vs_observed_and_trackers():
    info = {
        "NSCameraUsageDescription": "Scan QR",
        "NSMicrophoneUsageDescription": "Voice notes in support chat",
        "UIBackgroundModes": ["fetch"],
    }
    aud = PermissionsPrivacyAuditor(
        app_dir=None,
        info_plist=info,
        frameworks=[{"name": "FirebaseAnalytics", "version": "10.0.0"}],
        observed_runtime_permissions=["NSCameraUsageDescription"],
    )
    records = {r.permission_id: r for r in aud.build_inventory()}
    assert records["NSCameraUsageDescription"].declaration_status == "Declared & Runtime-Observed"
    assert "Questionable" in records["NSCameraUsageDescription"].appears_necessary
    assert "Not Observed" in records["NSMicrophoneUsageDescription"].declaration_status
    assert "UIBackgroundModes" in records

    findings = aud.run_all()
    assert {f.finding_id for f in findings} == {"TIR-IOS-PRIV-001", "TIR-IOS-PRIV-002"}


def test_dependency_scanner_advisories_and_sbom(tmp_path: Path):
    src = tmp_path / "proj"
    src.mkdir()
    (src / "Podfile.lock").write_text(
        "PODS:\n  - Alamofire (5.6.0)\n  - SDWebImage (5.20.0)\n",
        encoding="utf-8",
    )
    scanner = DependencyAndSBOMScanner(source_dir=src)
    findings = scanner.run_all()
    assert len(findings) == 1
    assert findings[0].finding_id == "TIR-IOS-SC-001"
    assert "Alamofire" in findings[0].title

    cdx = scanner.generate_sbom("DemoApp", "com.example.demo", "1.0.0", fmt="cyclonedx")
    assert cdx["bomFormat"] == "CycloneDX"
    assert len(cdx["components"]) == 2

    spdx = scanner.generate_sbom("DemoApp", "com.example.demo", "1.0.0", fmt="spdx")
    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert len(spdx["packages"]) == 2


def test_dependency_scanner_does_not_falsely_flag_google_utilities_with_modern_firebase(tmp_path: Path):
    app_dir = tmp_path / "Runner.app"
    for fw_name, ver in [("FirebaseCore", "12.9.0"), ("GoogleUtilities", "8.1.0")]:
        fw_dir = app_dir / "Frameworks" / f"{fw_name}.framework"
        fw_dir.mkdir(parents=True)
        (fw_dir / "Info.plist").write_bytes(plistlib.dumps({"CFBundleShortVersionString": ver}))

    findings = DependencyAndSBOMScanner(app_dir=app_dir).run_all()
    assert findings == []
