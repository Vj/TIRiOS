"""Extract recon artifacts (URLs, WebSockets, cloud buckets, Firebase, DBs, URL schemes & AASA/deep links) from an .ipa."""

import argparse
import json
from pathlib import Path
import platform
import re
import subprocess
from typing import Any, Callable, Dict, List, Optional, Set
from urllib.parse import urlparse

from tir_ios.core.ipa_extractor import IPAWorkspace
from tir_ios.modules.api.api_analyzer import APIAnalyzer
from tir_ios.modules.sast.macho_inspector import MachOInspector
from tir_ios.modules.sast.plist_auditor import PlistAuditor
from tir_ios.modules.sast.secrets_scan import SecretsScanner


URL_RE = re.compile(r"(?:https?|wss?)://[A-Za-z0-9.\-_/:?=&%+#@]{4,200}")
CLOUD_BUCKET_RE = re.compile(r"[a-z0-9.\-]+\.(?:s3\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|firebaseio\.com)")
DB_FILE_RE = re.compile(r"[A-Za-z0-9._\-]+\.(?:sqlite|sqlite3|db|realm)\b")


def extract_recon(
    ipa_path: Path,
    online_aasa: bool = False,
    probe_simulator: bool = False,
    fuzz_simulator: bool = False,
    simulator_runner: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    urls: Set[str] = set()
    cloud_endpoints: Set[str] = set()
    db_refs: Set[str] = set()
    url_schemes: List[str] = []
    associated_domains: List[str] = []
    aasa_findings: List[Dict[str, Any]] = []
    deep_link_probes: List[Dict[str, Any]] = []
    class_dump_surface: Dict[str, Any] = {}

    with IPAWorkspace(ipa_path) as ws:
        assert ws.app_dir and ws.main_binary_path
        scanner = SecretsScanner(ws.app_dir, ws.main_binary_path)
        try:
            class_dump_surface = MachOInspector(ws.main_binary_path).extract_class_dump_surface()
        except Exception:
            class_dump_surface = {}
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

        for entry in ws.info_plist.get("CFBundleURLTypes", []):
            if isinstance(entry, dict) and isinstance(entry.get("CFBundleURLSchemes"), list):
                url_schemes.extend(str(s) for s in entry["CFBundleURLSchemes"] if s)
        url_schemes = sorted(set(url_schemes))

        ent = PlistAuditor(ws.app_dir, ws.info_plist, ws.main_binary_path)._extract_entitlements_dict()
        raw_assoc = ent.get("com.apple.developer.associated-domains", [])
        if isinstance(raw_assoc, list):
            associated_domains = sorted(str(d) for d in raw_assoc if d)

    applinks_domains = [
        d.split(":", 1)[1].split("?", 1)[0]
        for d in associated_domains
        if d.lower().startswith("applinks:")
    ]
    if online_aasa and applinks_domains:
        api = APIAnalyzer()
        for domain in applinks_domains:
            try:
                for f in api.fetch_and_inspect_aasa(domain, offline_mode=False):
                    aasa_findings.append(f.to_dict())
            except Exception as exc:
                aasa_findings.append({"domain": domain, "error": str(exc)})

    runner = simulator_runner or subprocess.run
    if (probe_simulator or fuzz_simulator) and (platform.system() == "Darwin" or simulator_runner is not None):
        probe_cases: List[Dict[str, str]] = []
        if fuzz_simulator:
            payload_templates = [
                ("open_redirect", "callback?redirect=https://example.invalid/tirios-check"),
                ("path_traversal", "view?file=../../tirios-probe.txt"),
                ("token_in_url", "auth?token=TIRIOS_DUMMY_TOKEN&code=123456"),
                ("webview_scheme", "open?url=about:blank%23tirios-probe"),
            ]
            for s in url_schemes[:10]:
                for cat, q in payload_templates:
                    probe_cases.append({"category": cat, "url": f"{s}://tirios-probe/{q}"})
            for d in applinks_domains[:5]:
                for cat, q in payload_templates:
                    probe_cases.append({"category": cat, "url": f"https://{d}/tirios-probe/{q}"})
        else:
            probe_cases.extend({"category": "baseline", "url": f"{s}://tirios-probe?redirect=https://example.com"} for s in url_schemes[:10])
            probe_cases.extend({"category": "baseline", "url": f"https://{d}/tirios-probe"} for d in applinks_domains[:5])

        for case in probe_cases:
            try:
                proc = runner(
                    ["xcrun", "simctl", "openurl", "booted", case["url"]],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                deep_link_probes.append({**case, "returncode": proc.returncode, "stderr": str(getattr(proc, "stderr", "")).strip()})
            except Exception as exc:
                deep_link_probes.append({**case, "error": str(exc)})

    api_hosts = sorted({urlparse(u).netloc for u in urls if urlparse(u).netloc})
    web_scanner_targets = {
        "ipa": ipa_path.name,
        "api_hosts": api_hosts,
        "applinks_domains": applinks_domains,
        "firebase_and_cloud_endpoints": sorted(cloud_endpoints),
        "urls": sorted(urls)[:200],
        "url_schemes": url_schemes,
    }

    return {
        "ipa": ipa_path.name,
        "urls": sorted(urls),
        "cloud_storage_and_firebase": sorted(cloud_endpoints),
        "referenced_databases": sorted(db_refs),
        "url_schemes": url_schemes,
        "associated_domains": associated_domains,
        "applinks_domains": applinks_domains,
        "aasa_findings": aasa_findings,
        "deep_link_probes": deep_link_probes,
        "class_dump_surface": class_dump_surface,
        "web_scanner_targets": web_scanner_targets,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract URLs, cloud buckets, DB references, URL schemes, and AASA/deep links from an .ipa.")
    parser.add_argument("ipa_path", type=Path)
    parser.add_argument("--online-aasa", action="store_true", help="Fetch and validate .well-known/apple-app-site-association for applinks domains.")
    parser.add_argument("--probe-simulator", action="store_true", help="Safely open extracted URL schemes on booted macOS Simulator via xcrun simctl openurl.")
    parser.add_argument("--fuzz-simulator", action="store_true", help="Send non-destructive deep-link/Universal-Link fuzz verification markers on Simulator.")
    parser.add_argument("--export-web-targets", type=Path, default=None, help="Write standalone JSON target manifest for external Web VAPT / TIRtcp scanners.")
    parser.add_argument("-o", "--output", type=Path, default=None)
    args = parser.parse_args()

    recon = extract_recon(
        args.ipa_path,
        online_aasa=args.online_aasa,
        probe_simulator=args.probe_simulator,
        fuzz_simulator=args.fuzz_simulator,
    )
    out = json.dumps(recon, indent=2)
    if args.export_web_targets:
        args.export_web_targets.parent.mkdir(parents=True, exist_ok=True)
        args.export_web_targets.write_text(json.dumps(recon["web_scanner_targets"], indent=2), encoding="utf-8")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(out, encoding="utf-8")
    else:
        print(out)


if __name__ == "__main__":
    main()
