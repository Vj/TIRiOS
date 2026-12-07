"""Compare entitlements, permissions, ATS, URL schemes, and frameworks across two iOS .ipa builds."""

import argparse
import json
from pathlib import Path
from typing import Any, Dict

from tir_ios.acquisition.app_identifier import ApplicationIdentifier


def compare_ipa_builds(old_ipa: Path, new_ipa: Path) -> Dict[str, Any]:
    ident = ApplicationIdentifier()
    old_inv = ident.from_ipa(old_ipa)
    new_inv = ident.from_ipa(new_ipa)

    old_ent = set(old_inv.entitlements.keys())
    new_ent = set(new_inv.entitlements.keys())
    old_fw = {f["name"]: f.get("version", "Unknown") for f in old_inv.embedded_frameworks}
    new_fw = {f["name"]: f.get("version", "Unknown") for f in new_inv.embedded_frameworks}

    return {
        "old_version": f"{old_inv.version} ({old_inv.build_number})",
        "new_version": f"{new_inv.version} ({new_inv.build_number})",
        "entitlements_added": sorted(new_ent - old_ent),
        "entitlements_removed": sorted(old_ent - new_ent),
        "url_schemes_added": sorted(set(new_inv.url_schemes) - set(old_inv.url_schemes)),
        "url_schemes_removed": sorted(set(old_inv.url_schemes) - set(new_inv.url_schemes)),
        "associated_domains_added": sorted(set(new_inv.associated_domains) - set(old_inv.associated_domains)),
        "frameworks_added": sorted(set(new_fw) - set(old_fw)),
        "frameworks_removed": sorted(set(old_fw) - set(new_fw)),
        "frameworks_version_changed": {
            k: {"old": old_fw[k], "new": new_fw[k]}
            for k in sorted(set(old_fw) & set(new_fw))
            if old_fw[k] != new_fw[k]
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare entitlements and attack surface between two iOS .ipa packages.")
    parser.add_argument("old_ipa", type=Path)
    parser.add_argument("new_ipa", type=Path)
    parser.add_argument("-o", "--output", type=Path, default=None)
    args = parser.parse_args()

    diff = compare_ipa_builds(args.old_ipa, args.new_ipa)
    text = json.dumps(diff, indent=2)
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text)


if __name__ == "__main__":
    main()
