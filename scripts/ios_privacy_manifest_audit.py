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
    """Audits present PrivacyInfo.xcprivacy manifests, missing framework manifests, and Required Reason API coverage."""
    with IPAWorkspace(ipa_path) as ws:
        if not ws.app_dir:
            return {"manifests_count": 0, "manifests": [], "missing_manifest_frameworks": []}
        return PermissionsPrivacyAuditor.audit_missing_privacy_manifests(ws.app_dir, macho_path=ws.main_binary_path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit PrivacyInfo.xcprivacy coverage inside an .ipa bundle.")
    parser.add_argument("ipa_path", type=Path)
    parser.add_argument("--include-missing", action="store_true", help="Include frameworks missing PrivacyInfo.xcprivacy and required-reason API cross-check.")
    parser.add_argument("-o", "--output", type=Path, default=None)
    args = parser.parse_args()
    payload = audit_ipa_privacy_coverage(args.ipa_path) if args.include_missing else audit_ipa_privacy_manifests(args.ipa_path)
    out = json.dumps(payload, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(out, encoding="utf-8")
    else:
        print(out)


if __name__ == "__main__":
    main()
