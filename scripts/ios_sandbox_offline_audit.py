"""Offline pulled iOS sandbox container and Keychain dump auditor (delegates to SandboxStorageMonitor)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from tir_ios.modules.dast.storage_monitor import SandboxStorageMonitor


def audit_offline_sandbox(
    container_dir: Path,
    keychain_dump_path: Optional[Path] = None,
    post_logout_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Audits a pulled iOS sandbox container directory and optional Keychain dump JSON."""
    keychain_entries: Optional[List[Dict[str, Any]]] = None
    if keychain_dump_path is not None and keychain_dump_path.is_file():
        keychain_entries = json.loads(keychain_dump_path.read_text(encoding="utf-8"))

    res = SandboxStorageMonitor().assess_storage_container(
        container_root=container_dir,
        keychain_entries=keychain_entries,
        post_logout_dir=post_logout_dir,
    )
    return {
        "container_dir": str(container_dir),
        "categories_covered": res["categories_covered"],
        "total_locations_inventoried": res["total_locations_inventoried"],
        "total_weaknesses_confirmed": res["total_weaknesses_confirmed"],
        "discovered_locations": res["discovered_locations"],
        "findings": [f.to_dict() for f in res["findings"]],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit a pulled iOS app sandbox container directory.")
    parser.add_argument("container_dir", type=Path)
    parser.add_argument("--keychain-dump", type=Path, default=None)
    parser.add_argument("--post-logout-dir", type=Path, default=None)
    parser.add_argument("-o", "--output", type=Path, default=None)
    args = parser.parse_args()

    result = audit_offline_sandbox(
        container_dir=args.container_dir,
        keychain_dump_path=args.keychain_dump,
        post_logout_dir=args.post_logout_dir,
    )
    out = json.dumps(result, indent=2)
    if args.output:
        args.output.write_text(out, encoding="utf-8")
    else:
        print(out)


if __name__ == "__main__":
    main()
