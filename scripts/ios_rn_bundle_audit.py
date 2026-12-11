"""Audit React Native, Hermes, and Cordova/Capacitor bundles inside an iOS .ipa package."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Set

from tir_ios.core.ipa_extractor import IPAWorkspace
from tir_ios.modules.sast.secrets_scan import SECRET_PATTERNS, SecretsScanner

URL_RE = re.compile(r"(?:https?|wss?)://[A-Za-z0-9.\-_/:?=&%+#@]{4,200}")
ASYNC_STORAGE_RE = re.compile(r"AsyncStorage\.(?:setItem|multiSet)\s*\(\s*[\"']([^\"']{2,80})[\"']")


def audit_rn_bundle_ipa(ipa_path: Path) -> Dict[str, Any]:
    """Audits React Native JS bundles, Hermes bytecode, source maps, and hybrid web assets in an .ipa."""
    with IPAWorkspace(ipa_path) as ws:
        if not ws.app_dir:
            return {"ipa": ipa_path.name, "is_hybrid_or_rn": False}

        app_dir = ws.app_dir
        js_bundles: List[str] = []
        source_maps: List[str] = []
        hermes_present = (app_dir / "Frameworks" / "hermes.framework").is_dir()
        hermes_bytecode_detected = False
        cordova_or_capacitor = (app_dir / "www").is_dir() or (app_dir / "public").is_dir()

        urls: Set[str] = set()
        async_keys: Set[str] = set()
        secret_hits: List[Dict[str, str]] = []

        for file_path in sorted(app_dir.rglob("*")):
            if not file_path.is_file():
                continue
            rel = file_path.relative_to(app_dir).as_posix()
            low = file_path.name.lower()

            if low.endswith(".map") or low.endswith(".js.map"):
                source_maps.append(rel)
            if low in {"main.jsbundle", "index.ios.bundle"} or low.endswith((".jsbundle", ".hbc")):
                js_bundles.append(rel)
                raw_bytes = file_path.read_bytes()
                is_hermes_blob = low.endswith(".hbc") or raw_bytes.startswith(b"\xc6\x1f\xbc\x03") or b"\x00" in raw_bytes[:512]
                if is_hermes_blob:
                    hermes_bytecode_detected = True
                    text = "\n".join(c.decode("ascii", errors="ignore") for c in re.findall(rb"[\x20-\x7e]{6,}", raw_bytes))
                else:
                    text = raw_bytes.decode("utf-8", errors="ignore")
                if text:
                    urls.update(URL_RE.findall(text))
                    async_keys.update(ASYNC_STORAGE_RE.findall(text))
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

        return {
            "ipa": ipa_path.name,
            "is_hybrid_or_rn": bool(js_bundles or hermes_present or cordova_or_capacitor),
            "hermes_framework_present": hermes_present,
            "hermes_bytecode_detected": hermes_bytecode_detected,
            "cordova_or_capacitor_assets": cordova_or_capacitor,
            "js_bundles": js_bundles,
            "exposed_source_maps": source_maps,
            "async_storage_keys": sorted(async_keys),
            "extracted_urls": sorted(urls)[:100],
            "secret_indicators": secret_hits,
            "recommendations": [
                "Remove .map source maps from Release IPA bundles." if source_maps else "No .map source maps detected.",
                "Use react-native-keychain instead of AsyncStorage for tokens and credentials." if async_keys else "Inspect Keychain vs AsyncStorage usage at runtime.",
            ],
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit React Native / Hybrid JS bundles inside an .ipa.")
    parser.add_argument("ipa_path", type=Path)
    parser.add_argument("-o", "--output", type=Path, default=None)
    args = parser.parse_args()

    result = audit_rn_bundle_ipa(args.ipa_path)
    out = json.dumps(result, indent=2)
    if args.output:
        args.output.write_text(out, encoding="utf-8")
    else:
        print(out)


if __name__ == "__main__":
    main()
