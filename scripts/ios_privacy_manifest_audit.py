"""Audit iOS 17+ PrivacyInfo.xcprivacy manifests across an .ipa package."""

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List

from tir_ios.core.ipa_extractor import IPAWorkspace
from tir_ios.modules.sast.permissions_auditor import PermissionsPrivacyAuditor


def audit_ipa_privacy_manifests(ipa_path: Path) -> List[Dict[str, Any]]:
    with IPAWorkspace(ipa_path) as ws:
        if not ws.app_dir:
            return []
        return PermissionsPrivacyAuditor.parse_privacy_manifests(ws.app_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit PrivacyInfo.xcprivacy files inside an .ipa bundle.")
    parser.add_argument("ipa_path", type=Path)
    args = parser.parse_args()
    print(json.dumps(audit_ipa_privacy_manifests(args.ipa_path), indent=2))


if __name__ == "__main__":
    main()
