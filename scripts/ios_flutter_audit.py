"""Audit Flutter / Dart AOT .ipa packages for obfuscation, embedded endpoints, plugins, and bundled configs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import plistlib
import re
from typing import Any, Dict, List, Set

from tir_ios.core.ipa_extractor import IPAWorkspace
from tir_ios.modules.sast.secrets_scan import SECRET_PATTERNS, SecretsScanner

URL_RE = re.compile(r"(?:https?|wss?)://[A-Za-z0-9.\-_/:?=&%+#@]{4,200}")
DART_PKG_RE = re.compile(r"package:[a-zA-Z0-9_]+/[A-Za-z0-9_./\-]+\.dart")
SENSITIVE_FLUTTER_PLUGINS = (
    "flutter_secure_storage",
    "local_auth",
    "webview_flutter",
    "sqflite",
    "shared_preferences",
    "sms_autofill",
    "camera",
    "geolocator",
    "firebase",
    "dio",
    "http",
)


def audit_flutter_ipa(ipa_path: Path) -> Dict[str, Any]:
    """Inspects a Flutter iOS IPA for Dart AOT symbol exposure, URLs, assets, and security-relevant plugins."""
    with IPAWorkspace(ipa_path) as ws:
        if not ws.app_dir or not ws.main_binary_path:
            return {"ipa": ipa_path.name, "is_flutter": False}

        app_dir = ws.app_dir
        flutter_fw = app_dir / "Frameworks" / "Flutter.framework" / "Flutter"
        dart_app_bin = app_dir / "Frameworks" / "App.framework" / "App"
        flutter_assets_dir = app_dir / "Frameworks" / "App.framework" / "flutter_assets"
        is_flutter = flutter_fw.is_file() or dart_app_bin.is_file() or flutter_assets_dir.is_dir()

        scanner = SecretsScanner(app_dir, ws.main_binary_path)
        dart_strings = "\n".join(scanner.extract_macho_strings(binary_path=dart_app_bin)) if dart_app_bin.is_file() else ""
        runner_strings = "\n".join(scanner.extract_macho_strings(binary_path=ws.main_binary_path))

        dart_paths = sorted(set(DART_PKG_RE.findall(dart_strings)))
        obfuscated = bool(is_flutter and dart_app_bin.is_file() and len(dart_paths) == 0)
        flutter_fw_strings = "\n".join(scanner.extract_macho_strings(binary_path=flutter_fw)) if flutter_fw.is_file() else ""
        pinning_indicators = [
            tok
            for tok in ("SecurityContext", "badCertificateCallback", "X509Certificate", "ssl_crypto_x509_session_verify_cert_chain")
            if tok in dart_strings or tok in flutter_fw_strings or tok in runner_strings
        ]

        urls: Set[str] = set(URL_RE.findall(dart_strings)) | set(URL_RE.findall(runner_strings))
        secret_hits: List[Dict[str, str]] = []
        asset_configs: List[str] = []

        if flutter_assets_dir.is_dir():
            for asset in sorted(flutter_assets_dir.rglob("*")):
                if not asset.is_file():
                    continue
                rel = asset.relative_to(app_dir).as_posix()
                if asset.name.startswith(".env") or asset.suffix.lower() in {".env", ".yaml", ".yml", ".json", ".plist"}:
                    if "/lotties/" not in rel.lower():
                        asset_configs.append(rel)
                if asset.suffix.lower() in {".json", ".yaml", ".yml", ".env", ".config", ".js", ".plist"}:
                    text = scanner.read_asset_as_text(asset)
                    if not text:
                        continue
                    urls.update(URL_RE.findall(text))
                    for rule_name, (pattern, _sev, _rem) in SECRET_PATTERNS.items():
                        for match in pattern.finditer(text):
                            val = match.group(1) if match.lastindex else match.group(0)
                            secret_hits.append(
                                {
                                    "rule": rule_name,
                                    "location": rel,
                                    "masked_value": SecretsScanner._mask_secret(val),
                                }
                            )

        for binary_label, corpus in (("Runner", runner_strings), ("App.framework/App", dart_strings)):
            for rule_name, (pattern, _sev, _rem) in SECRET_PATTERNS.items():
                for match in pattern.finditer(corpus):
                    val = match.group(1) if match.lastindex else match.group(0)
                    secret_hits.append(
                        {
                            "rule": rule_name,
                            "location": binary_label,
                            "masked_value": SecretsScanner._mask_secret(val),
                        }
                    )

        plugins: List[Dict[str, str]] = []
        fw_dir = app_dir / "Frameworks"
        if fw_dir.is_dir():
            for fw in sorted(fw_dir.glob("*.framework")):
                if any(tok in fw.stem.lower() for tok in SENSITIVE_FLUTTER_PLUGINS):
                    ver = "Unknown"
                    ip = fw / "Info.plist"
                    if ip.is_file():
                        try:
                            pl = plistlib.loads(ip.read_bytes())
                            ver = str(pl.get("CFBundleShortVersionString") or pl.get("CFBundleVersion") or "Unknown")
                        except Exception:
                            pass
                    plugins.append({"name": fw.stem, "version": ver})

        return {
            "ipa": ipa_path.name,
            "is_flutter": is_flutter,
            "dart_aot_binary_present": dart_app_bin.is_file(),
            "dart_obfuscation_likely": obfuscated,
            "exposed_dart_package_paths_sample": dart_paths[:25],
            "exposed_dart_package_paths_count": len(dart_paths),
            "security_relevant_plugins": plugins,
            "flutter_config_assets": asset_configs[:50],
            "extracted_urls": sorted(urls)[:100],
            "secret_indicators": secret_hits,
            "dart_tls_pinning_indicators": pinning_indicators,
            "flutter_proxy_pinning_quirk": (
                "Flutter dart:io HttpClient ignores iOS system HTTP proxy/CA settings by default; verify custom SecurityContext pinning & hook BoringSSL SSL_CTX_set_custom_verify."
                if is_flutter
                else ""
            ),
            "recommendations": [
                "Build release IPAs with `flutter build ipa --obfuscate --split-debug-info=build/symbols`." if not obfuscated and is_flutter else "Dart symbol paths were not detected in App.framework/App.",
                "Audit BoringSSL TLS pinning inside Flutter.framework independently from iOS ATS/NSURLSession.",
                "Verify Keychain ACLs (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) if flutter_secure_storage is bundled.",
            ],
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit Flutter / Dart AOT artifacts inside an iOS .ipa bundle.")
    parser.add_argument("ipa_path", type=Path)
    parser.add_argument("-o", "--output", type=Path, default=None)
    args = parser.parse_args()

    result = audit_flutter_ipa(args.ipa_path)
    out = json.dumps(result, indent=2)
    if args.output:
        args.output.write_text(out, encoding="utf-8")
    else:
        print(out)


if __name__ == "__main__":
    main()
