"""Controlled Vulnerable vs Secure Reference iOS Application builders (IPA + Source + OpenAPI)."""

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
