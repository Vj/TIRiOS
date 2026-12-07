"""Extract recon artifacts (URLs, WebSockets, cloud buckets, Firebase, DB filenames) from an .ipa."""

import argparse
import json
from pathlib import Path
import re
from typing import Any, Dict, Set

from tir_ios.core.ipa_extractor import IPAWorkspace
from tir_ios.modules.sast.secrets_scan import SecretsScanner


URL_RE = re.compile(r"(?:https?|wss?)://[A-Za-z0-9.\-_/:?=&%+#@]{4,200}")
CLOUD_BUCKET_RE = re.compile(r"[a-z0-9.\-]+\.(?:s3\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|firebaseio\.com)")
DB_FILE_RE = re.compile(r"[A-Za-z0-9._\-]+\.(?:sqlite|sqlite3|db|realm)\b")


def extract_recon(ipa_path: Path) -> Dict[str, Any]:
    urls: Set[str] = set()
    cloud_endpoints: Set[str] = set()
    db_refs: Set[str] = set()

    with IPAWorkspace(ipa_path) as ws:
        assert ws.app_dir and ws.main_binary_path
        scanner = SecretsScanner(ws.app_dir, ws.main_binary_path)
        corpus_chunks = list(scanner.extract_macho_strings())
        for p in ws.app_dir.rglob("*"):
            if p.is_file() and p.suffix.lower() in {".plist", ".json", ".js", ".strings", ".xml", ".config"}:
                txt = scanner.read_asset_as_text(p)
                if txt:
                    corpus_chunks.append(txt)

        joined = "\n".join(corpus_chunks)
        urls.update(URL_RE.findall(joined))
        cloud_endpoints.update(CLOUD_BUCKET_RE.findall(joined))
        db_refs.update(DB_FILE_RE.findall(joined))

    return {
        "ipa": ipa_path.name,
        "urls": sorted(urls),
        "cloud_storage_and_firebase": sorted(cloud_endpoints),
        "referenced_databases": sorted(db_refs),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract URLs, cloud buckets, and database references from an .ipa.")
    parser.add_argument("ipa_path", type=Path)
    parser.add_argument("-o", "--output", type=Path, default=None)
    args = parser.parse_args()

    recon = extract_recon(args.ipa_path)
    out = json.dumps(recon, indent=2)
    if args.output:
        args.output.write_text(out, encoding="utf-8")
    else:
        print(out)


if __name__ == "__main__":
    main()
