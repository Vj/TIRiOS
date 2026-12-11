"""Firebase & GoogleService-Info.plist configuration auditor for iOS .ipa packages (offline + optional --online probes)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import plistlib
from typing import Any, Callable, Dict, List, Optional
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from tir_ios.core.ipa_extractor import IPAWorkspace
from tir_ios.modules.sast.secrets_scan import SecretsScanner


def _default_http_get(url: str) -> tuple[int, str]:
    req = Request(url, method="GET", headers={"User-Agent": "TIRiOS-Security-Audit/1.0"})
    try:
        with urlopen(req, timeout=4) as resp:
            return int(resp.status), resp.read(4096).decode("utf-8", errors="ignore")
    except HTTPError as err:
        return int(err.code), ""
    except Exception:
        return 0, ""


def probe_firebase_online(
    cfg: Dict[str, Any],
    requester: Optional[Callable[[str], tuple[int, str]]] = None,
) -> Dict[str, Any]:
    """Performs read-only, non-destructive unauthenticated checks against configured Firebase/GCP endpoints."""
    getter = requester or _default_http_get
    findings: List[Dict[str, str]] = []
    checks: Dict[str, Any] = {}

    db_url = str(cfg.get("database_url") or "").rstrip("/")
    project_id = str(cfg.get("project_id") or "").strip()
    bucket = str(cfg.get("storage_bucket") or "").strip()
    raw_api_key = str(cfg.get("_raw_api_key") or "").strip()

    if not db_url and project_id:
        db_url = f"https://{project_id}-default-rtdb.firebaseio.com"

    if db_url:
        rtdb_url = f"{db_url}/.json?shallow=true"
        status, body = getter(rtdb_url)
        is_open = status == 200 and "Permission denied" not in body
        checks["realtime_database"] = {"url": f"{db_url}/.json?shallow=true", "http_status": status, "public_read": is_open}
        if is_open:
            findings.append(
                {
                    "rule_id": "TIR-IOS-API-001",
                    "severity": "Critical",
                    "location": db_url,
                    "evidence": f"Firebase Realtime Database responded HTTP {status} to unauthenticated /.json?shallow=true probe.",
                }
            )

    if project_id:
        fs_url = f"https://firestore.googleapis.com/v1/projects/{project_id}/databases/(default)/documents/"
        status, _ = getter(fs_url)
        is_open = status == 200
        checks["firestore"] = {"url": fs_url, "http_status": status, "public_read": is_open}
        if is_open:
            findings.append(
                {
                    "rule_id": "TIR-IOS-API-001",
                    "severity": "High",
                    "location": fs_url,
                    "evidence": f"Cloud Firestore root collections responded HTTP {status} without authentication.",
                }
            )

    if bucket:
        st_url = f"https://firebasestorage.googleapis.com/v0/b/{bucket}/o?maxResults=1"
        status, _ = getter(st_url)
        is_open = status == 200
        checks["storage_bucket"] = {"url": st_url, "http_status": status, "public_list": is_open}
        if is_open:
            findings.append(
                {
                    "rule_id": "TIR-IOS-API-001",
                    "severity": "High",
                    "location": st_url,
                    "evidence": f"Firebase Storage bucket '{bucket}' allows unauthenticated object listing (HTTP {status}).",
                }
            )

    if raw_api_key:
        id_url = f"https://www.googleapis.com/identitytoolkit/v3/relyingparty/getProjectConfig?key={raw_api_key}"
        status, _ = getter(id_url)
        unrestricted = status == 200
        checks["api_key_ios_restriction"] = {
            "endpoint": "identitytoolkit getProjectConfig",
            "http_status": status,
            "accepts_unrestricted_non_ios_call": unrestricted,
        }
        if unrestricted:
            findings.append(
                {
                    "rule_id": "TIR-IOS-SAST-020",
                    "severity": "Medium",
                    "location": str(cfg.get("path", "GoogleService-Info.plist")),
                    "evidence": "Google/Firebase API_KEY accepted a non-iOS HTTP request without X-Ios-Bundle-Identifier restriction (HTTP 200).",
                }
            )

    return {"checks": checks, "findings": findings}


def audit_firebase_config_ipa(
    ipa_path: Path,
    online_mode: bool = False,
    requester: Optional[Callable[[str], tuple[int, str]]] = None,
) -> Dict[str, Any]:
    """Inspects GoogleService-Info.plist and URL schemes in an .ipa (read-only local + optional --online checks)."""
    with IPAWorkspace(ipa_path) as ws:
        if not ws.app_dir:
            return {"ipa": ipa_path.name, "firebase_config_found": False}

        plist_files = sorted(ws.app_dir.rglob("GoogleService-Info.plist"))
        url_schemes: List[str] = []
        for entry in ws.info_plist.get("CFBundleURLTypes", []):
            if isinstance(entry, dict) and isinstance(entry.get("CFBundleURLSchemes"), list):
                url_schemes.extend(str(s) for s in entry["CFBundleURLSchemes"] if s)

        configs: List[Dict[str, Any]] = []
        online_findings: List[Dict[str, str]] = []
        for cfg_path in plist_files:
            try:
                data = plistlib.loads(cfg_path.read_bytes())
            except Exception:
                continue

            api_key = str(data.get("API_KEY", ""))
            rev_client = str(data.get("REVERSED_CLIENT_ID", ""))
            entry_cfg: Dict[str, Any] = {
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
            if online_mode:
                probe_res = probe_firebase_online({**entry_cfg, "_raw_api_key": api_key}, requester=requester)
                entry_cfg["online_probe_results"] = probe_res["checks"]
                online_findings.extend(probe_res["findings"])
            configs.append(entry_cfg)

        return {
            "ipa": ipa_path.name,
            "firebase_config_found": len(configs) > 0,
            "online_mode": online_mode,
            "configs": configs,
            "online_findings": online_findings,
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
    parser.add_argument("--online", action="store_true", help="Perform read-only RTDB/Firestore/Storage/API-key exposure checks.")
    parser.add_argument("-o", "--output", type=Path, default=None)
    args = parser.parse_args()

    result = audit_firebase_config_ipa(args.ipa_path, online_mode=args.online)
    out = json.dumps(result, indent=2)
    if args.output:
        args.output.write_text(out, encoding="utf-8")
    else:
        print(out)


if __name__ == "__main__":
    main()
