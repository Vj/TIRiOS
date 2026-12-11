"""Controlled Vulnerable vs Secure Reference iOS Application builders (IPA + Source + OpenAPI)."""

from __future__ import annotations

import json
from pathlib import Path
import plistlib
from typing import Dict
import zipfile

from tests.fixtures.macho_builder import build_real_macho_arm64


def build_vulnerable_reference_target(base_dir: Path) -> Dict[str, Path]:
    """Creates a synthetic vulnerable iOS app IPA, Swift/Obj-C source dir, and OpenAPI spec."""
    base_dir.mkdir(parents=True, exist_ok=True)

    plist = {
        "CFBundleName": "VulnBank",
        "CFBundleDisplayName": "VulnBank Demo",
        "CFBundleIdentifier": "com.example.vulnbank",
        "CFBundleShortVersionString": "1.0.0",
        "CFBundleVersion": "10",
        "CFBundleExecutable": "VulnBank",
        "MinimumOSVersion": "14.0",
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["vulnbank", "http"]}],
        "UIFileSharingEnabled": True,
        "LSApplicationQueriesSchemes": [
            "cydia",
            "sileo",
            "zbra",
            "filza",
            "ssh",
            "undecimus",
            "whatsapp",
            "fb",
        ],
        "NSCameraUsageDescription": "Cam",
    }
    privacy_manifest = {
        "NSPrivacyTracking": True,
        "NSPrivacyTrackingDomains": ["track.ads.example.com"],
    }
    macho_bytes = build_real_macho_arm64(
        has_pie=False,
        crypt_id=0,
        wx_segment=True,
        imported_symbols=["_strcpy", "_CC_MD5"],
        cstrings=[
            "sk_" + "live_TESTREFKEY1234567890123456",
            "http://legacy-api.vulnbank.example.com/v1/auth",
        ],
        rpath="@executable_path/Frameworks/Custom",
    )
    podfile_lock = (
        "PODS:\n"
        "  - Alamofire (5.6.0)\n"
        "DEPENDENCIES:\n"
        "  - Alamofire\n"
    ).encode("utf-8")

    ipa_path = base_dir / "VulnBank.ipa"
    with zipfile.ZipFile(ipa_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Payload/VulnBank.app/Info.plist", plistlib.dumps(plist, fmt=plistlib.FMT_BINARY))
        zf.writestr("Payload/VulnBank.app/VulnBank", macho_bytes)
        zf.writestr("Payload/VulnBank.app/PrivacyInfo.xcprivacy", plistlib.dumps(privacy_manifest, fmt=plistlib.FMT_BINARY))
        zf.writestr(
            "Payload/VulnBank.app/PlugIns/ShareExt.appex/Info.plist",
            plistlib.dumps({"CFBundleIdentifier": "com.example.vulnbank.share", "CFBundleExecutable": "ShareExt"}),
        )
        zf.writestr(
            "Payload/VulnBank.app/Frameworks/Alamofire.framework/Info.plist",
            plistlib.dumps({"CFBundleName": "Alamofire", "CFBundleIdentifier": "org.alamofire.Alamofire", "CFBundleShortVersionString": "5.6.0"}),
        )

    src_dir = base_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "Podfile.lock").write_bytes(podfile_lock)
    (src_dir / "AuthManager.swift").write_text(
        'import Foundation\n'
        'func saveSession(token: String) {\n'
        '    UserDefaults.standard.set(token, forKey: "auth_token")\n'
        '    let digest = CC_MD5(token)\n'
        '    print("DEBUG token=\\(token)")\n'
        '}\n',
        encoding="utf-8",
    )

    spec_path = base_dir / "openapi.json"
    spec_path.write_text(
        json.dumps(
            {
                "openapi": "3.0.1",
                "servers": [{"url": "http://api.vulnbank.example.com/v1"}],
                "paths": {
                    "/users/{id}": {
                        "get": {
                            "summary": "Unauthenticated user profile lookup",
                            "responses": {
                                "500": {
                                    "description": "Traceback (most recent call last) SQLiteException at line 42"
                                }
                            },
                        }
                    }
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return {"ipa": ipa_path, "source": src_dir, "api_spec": spec_path}


def build_secure_reference_target(base_dir: Path) -> Dict[str, Path]:
    """Creates a synthetic hardened secure iOS reference app IPA, Swift source dir, and OpenAPI spec."""
    base_dir.mkdir(parents=True, exist_ok=True)

    plist = {
        "CFBundleName": "SecureBank",
        "CFBundleDisplayName": "SecureBank Reference",
        "CFBundleIdentifier": "com.example.securebank",
        "CFBundleShortVersionString": "2.0.0",
        "CFBundleVersion": "20",
        "CFBundleExecutable": "SecureBank",
        "MinimumOSVersion": "16.0",
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False},
        "LSApplicationQueriesSchemes": ["tel", "mailto"],
        "NSCameraUsageDescription": "Used solely to scan paper check deposits when requested by the customer.",
    }
    privacy_manifest = {
        "NSPrivacyTracking": False,
        "NSPrivacyTrackingDomains": [],
    }
    macho_bytes = build_real_macho_arm64(
        has_pie=True,
        crypt_id=1,
        wx_segment=False,
        imported_symbols=["___stack_chk_fail", "_objc_release"],
        cstrings=["https://api.securebank.example.com/v2/health"],
        rpath="@executable_path/Frameworks",
    )
    podfile_lock = (
        "PODS:\n"
        "  - Alamofire (5.9.1)\n"
        "DEPENDENCIES:\n"
        "  - Alamofire\n"
    ).encode("utf-8")

    ipa_path = base_dir / "SecureBank.ipa"
    with zipfile.ZipFile(ipa_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Payload/SecureBank.app/Info.plist", plistlib.dumps(plist, fmt=plistlib.FMT_BINARY))
        zf.writestr("Payload/SecureBank.app/SecureBank", macho_bytes)
        zf.writestr("Payload/SecureBank.app/PrivacyInfo.xcprivacy", plistlib.dumps(privacy_manifest, fmt=plistlib.FMT_BINARY))
        zf.writestr(
            "Payload/SecureBank.app/Frameworks/Alamofire.framework/Info.plist",
            plistlib.dumps({"CFBundleName": "Alamofire", "CFBundleIdentifier": "org.alamofire.Alamofire", "CFBundleShortVersionString": "5.9.1"}),
        )

    src_dir = base_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "Podfile.lock").write_bytes(podfile_lock)
    (src_dir / "SecureStore.swift").write_text(
        'import Foundation\n'
        'import CryptoKit\n'
        'func hashItem(data: Data) -> SHA256Digest {\n'
        '    return SHA256.hash(data: data)\n'
        '}\n',
        encoding="utf-8",
    )

    spec_path = base_dir / "openapi.json"
    spec_path.write_text(
        json.dumps(
            {
                "openapi": "3.0.1",
                "servers": [{"url": "https://api.securebank.example.com/v2"}],
                "components": {
                    "securitySchemes": {
                        "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
                    }
                },
                "security": [{"bearerAuth": []}],
                "paths": {
                    "/health": {
                        "get": {
                            "summary": "Public service health status",
                            "security": [{"bearerAuth": []}],
                            "responses": {"200": {"description": "OK"}},
                        }
                    }
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return {"ipa": ipa_path, "source": src_dir, "api_spec": spec_path}


def evaluate_benchmark_precision_recall(expected_rule_ids: set[str], actual_findings) -> Dict[str, object]:
    """Computes precision, recall, and F1 against a ground-truth expected rule baseline (DVIA/iGoat/MASTG)."""
    actual_ids = {getattr(f, "finding_id", str(f)) for f in actual_findings}
    tp = sorted(expected_rule_ids & actual_ids)
    fp = sorted(actual_ids - expected_rule_ids)
    fn = sorted(expected_rule_ids - actual_ids)
    precision = len(tp) / len(actual_ids) if actual_ids else 1.0
    recall = len(tp) / len(expected_rule_ids) if expected_rule_ids else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "true_positives": tp,
        "unexpected_rules": fp,
        "missed_rules": fn,
    }


def build_multistack_corpus(base_dir: Path) -> Dict[str, Path]:
    """Builds 5 anonymized multi-stack IPAs (Swift, Obj-C, RN Hermes, Flutter, Extensions+Enterprise) for corpus regression."""
    base_dir.mkdir(parents=True, exist_ok=True)
    targets: Dict[str, Path] = {}

    def _mk_ipa(name: str, extra: Dict[str, bytes], info_extra: Dict[str, object] | None = None, macho_kwargs: Dict[str, object] | None = None) -> Path:
        p = base_dir / f"{name}.ipa"
        info = {
            "CFBundleName": name,
            "CFBundleIdentifier": f"com.corpus.{name.lower()}",
            "CFBundleShortVersionString": "1.0.0",
            "CFBundleVersion": "10",
            "CFBundleExecutable": name,
            "MinimumOSVersion": "15.0",
            **(info_extra or {}),
        }
        bin_bytes = build_real_macho_arm64(**(macho_kwargs or {"has_pie": True, "crypt_id": 1, "imported_symbols": ["___stack_chk_fail", "_objc_release"]}))
        with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(f"Payload/{name}.app/Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
            zf.writestr(f"Payload/{name}.app/{name}", bin_bytes)
            for rel, raw in extra.items():
                zf.writestr(f"Payload/{name}.app/{rel}", raw)
        targets[name] = p
        return p

    _mk_ipa("SwiftOnlyApp", {})
    _mk_ipa("ObjCLegacyApp", {}, info_extra={"MinimumOSVersion": "12.0"}, macho_kwargs={"has_pie": False, "crypt_id": 0, "imported_symbols": ["_strcpy"]})
    _mk_ipa(
        "RNHermesApp",
        {
            "Frameworks/hermes.framework/Info.plist": plistlib.dumps({"CFBundleShortVersionString": "0.73.0"}),
            "main.jsbundle": b"\xc6\x1f\xbc\x03\x00\x00https://staging.api.example.com/rn\x00AsyncStorage.setItem('auth_token','x')",
            "main.jsbundle.map": b'{"version":3,"sources":["App.tsx"]}',
        },
    )
    _mk_ipa(
        "FlutterFintechApp",
        {
            "Frameworks/Flutter.framework/Info.plist": plistlib.dumps({"CFBundleShortVersionString": "3.19.0"}),
            "Frameworks/App.framework/App": build_real_macho_arm64(has_pie=True, crypt_id=0, imported_symbols=[], cstrings=["package:fintech/auth_client.dart", "https://api.fintech.example.com/v1"]),
            "GoogleService-Info.plist": plistlib.dumps({"PROJECT_ID": "fintech-prod", "BUNDLE_ID": "com.corpus.flutterfintechapp", "API_KEY": "AIzaSyCorpusDummyKey1234567890ABCDEF", "DATABASE_URL": "https://fintech-prod.firebaseio.com"}),
        },
    )
    enterprise_prov = b"DER_HDR" + plistlib.dumps({"TeamIdentifier": ["TEAMENT1"], "ProvisionsAllDevices": True, "ExpirationDate": "2020-01-01T00:00:00Z", "Entitlements": {"com.apple.security.application-groups": ["group.com.corpus.shared"]}}) + b"DER_FTR"
    _mk_ipa(
        "EnterpriseExtApp",
        {
            "embedded.mobileprovision": enterprise_prov,
            "PlugIns/WidgetExt.appex/Info.plist": plistlib.dumps({"CFBundleIdentifier": "com.corpus.enterprise.widget", "CFBundleExecutable": "WidgetExt", "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}),
            "PlugIns/WidgetExt.appex/WidgetExt": build_real_macho_arm64(has_pie=False, crypt_id=0),
            "Watch/WatchCompanion.app/Info.plist": plistlib.dumps({"CFBundleIdentifier": "com.corpus.enterprise.watch", "CFBundleExecutable": "WatchCompanion"}),
            "Frameworks/Mono.framework/Info.plist": plistlib.dumps({"CFBundleShortVersionString": "6.12.0"}),
            "Config.xcconfig": b"STAGING_SECRET = test_secret_value_123456",
        },
    )
    return targets
