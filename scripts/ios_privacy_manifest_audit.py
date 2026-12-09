"""Audit iOS 17+ PrivacyInfo.xcprivacy manifests and missing framework manifests across an .ipa package."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List

from tir_ios.core.ipa_extractor import IPAWorkspace
from tir_ios.modules.sast.permissions_auditor import PermissionsPrivacyAuditor


def audit_ipa_privacy_manifests(ipa_path: Path) -> List[Dict[str, Any]]:
    """Returns parsed PrivacyInfo.xcprivacy manifests across the .ipa bundle."""
    with IPAWorkspace(ipa_path) as ws:
        if not ws.app_dir:
            return []
        return PermissionsPrivacyAuditor.parse_privacy_manifests(ws.app_dir)


def audit_ipa_privacy_coverage(ipa_path: Path) -> Dict[str, Any]:
    """Audits both present PrivacyInfo.xcprivacy manifests and frameworks missing manifests."""
    with IPAWorkspace(ipa_path) as ws:
        if not ws.app_dir:
            return {"manifests_count": 0, "manifests": [], "missing_manifest_frameworks": []}
        return PermissionsPrivacyAuditor.audit_missing_privacy_manifests(ws.app_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit PrivacyInfo.xcprivacy coverage inside an .ipa bundle.")
    parser.add_argument("ipa_path", type=Path)
    parser.add_argument("--include-missing", action="store_true", help="Include frameworks missing PrivacyInfo.xcprivacy and required-reason API summary.")
    args = parser.parse_args()
    payload = audit_ipa_privacy_coverage(args.ipa_path) if args.include_missing else audit_ipa_privacy_manifests(args.ipa_path)
    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
