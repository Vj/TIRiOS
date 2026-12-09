"""Read-only Firebase & GoogleService-Info.plist configuration auditor for iOS .ipa packages."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import plistlib
from typing import Any, Dict, List

from tir_ios.core.ipa_extractor import IPAWorkspace
from tir_ios.modules.sast.secrets_scan import SecretsScanner


def audit_firebase_config_ipa(ipa_path: Path) -> Dict[str, Any]:
    """Inspects GoogleService-Info.plist and URL schemes in an .ipa (read-only local analysis)."""
    with IPAWorkspace(ipa_path) as ws:
        if not ws.app_dir:
            return {"ipa": ipa_path.name, "firebase_config_found": False}

        plist_files = sorted(ws.app_dir.rglob("GoogleService-Info.plist"))
        url_schemes: List[str] = []
        for entry in ws.info_plist.get("CFBundleURLTypes", []):
            if isinstance(entry, dict) and isinstance(entry.get("CFBundleURLSchemes"), list):
                url_schemes.extend(str(s) for s in entry["CFBundleURLSchemes"] if s)

        configs: List[Dict[str, Any]] = []
        for cfg_path in plist_files:
            try:
                data = plistlib.loads(cfg_path.read_bytes())
            except Exception:
                continue

            api_key = str(data.get("API_KEY", ""))
            rev_client = str(data.get("REVERSED_CLIENT_ID", ""))
            configs.append(
                {
                    "path": cfg_path.relative_to(ws.app_dir).as_posix(),
                    "project_id": str(data.get("PROJECT_ID", "")),
                    "bundle_id": str(data.get("BUNDLE_ID", "")),
                    "app_bundle_id_matches": str(data.get("BUNDLE_ID", "")) == str(ws.info_plist.get("CFBundleIdentifier", "")),
                    "storage_bucket": str(data.get("STORAGE_BUCKET", "")),
                    "database_url": str(data.get("DATABASE_URL", "")),
                    "gcm_sender_id": str(data.get("GCM_SENDER_ID", "")),
                    "masked_api_key": SecretsScanner._mask_secret(api_key) if api_key else "",
                    "reversed_client_id": rev_client,
                    "reversed_client_scheme_registered": bool(rev_client and rev_client in url_schemes),
                    "is_analytics_enabled": bool(data.get("IS_ANALYTICS_ENABLED", False)),
                    "is_ads_enabled": bool(data.get("IS_ADS_ENABLED", False)),
                }
            )

        return {
            "ipa": ipa_path.name,
            "firebase_config_found": len(configs) > 0,
            "configs": configs,
            "owner_console_verification_checklist": [
                "Verify API_KEY in Google Cloud Console has Application Restriction = iOS apps (matching bundle_id).",
                "Confirm API restrictions allowlist only required Firebase / Maps / Identity APIs.",
                "Verify Firebase App Check (DeviceCheck / App Attest) is enforced for Firestore, RTDB, Storage, and Auth.",
                "Review Firestore / Realtime Database / Cloud Storage security rules for unauthenticated read/write exposure.",
            ],
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit GoogleService-Info.plist configuration inside an .ipa.")
    parser.add_argument("ipa_path", type=Path)
    parser.add_argument("-o", "--output", type=Path, default=None)
    args = parser.parse_args()

    result = audit_firebase_config_ipa(args.ipa_path)
    out = json.dumps(result, indent=2)
    if args.output:
        args.output.write_text(out, encoding="utf-8")
    else:
        print(out)


if __name__ == "__main__":
    main()
