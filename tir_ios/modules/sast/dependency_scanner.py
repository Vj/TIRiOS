from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set, Tuple
import uuid

from tir_ios.core.exceptions import ToolUnavailableError
from tir_ios.core.ipa_extractor import safe_plist_loads
from tir_ios.core.models import Finding, Severity
from tir_ios.core.rule_registry import RuleRegistry


def _parse_semver(version: str) -> Optional[Tuple[int, ...]]:
    cleaned = re.sub(r"[^0-9.]", "", version.split("-")[0])
    if not cleaned:
        return None
    parts = [int(p) for p in cleaned.split(".") if p.isdigit()]
    return tuple(parts) if parts else None


def _version_lt(current: str, target: str) -> bool:
    cur_t = _parse_semver(current)
    tgt_t = _parse_semver(target)
    if not cur_t or not tgt_t:
        return False
    max_len = max(len(cur_t), len(tgt_t))
    cur_p = cur_t + (0,) * (max_len - len(cur_t))
    tgt_p = tgt_t + (0,) * (max_len - len(tgt_t))
    return cur_p < tgt_p


class DependencyAndSBOMScanner:
    """
    M13: Discovers embedded frameworks and source lockfile dependencies
    (Podfile.lock, Package.resolved, Cartfile.resolved), matches against an
    updateable offline advisory database, and generates CycloneDX / SPDX SBOMs.
    """

    def __init__(
        self,
        app_dir: Optional[Path] = None,
        source_dir: Optional[Path] = None,
        advisory_db_path: Optional[Path] = None,
        registry: RuleRegistry | None = None,
    ):
        self.app_dir = Path(app_dir) if app_dir else None
        self.source_dir = Path(source_dir) if source_dir else None
        self.registry = registry or RuleRegistry.default()
        default_adv = Path(__file__).resolve().parent.parent.parent / "rules" / "advisories.json"
        self.advisory_path = advisory_db_path or default_adv
        adv_data = json.loads(self.advisory_path.read_text(encoding="utf-8"))
        self.advisory_metadata: Dict[str, Any] = adv_data.get("metadata", {})
        self.advisories: List[Dict[str, Any]] = adv_data.get("advisories", [])
        self.components: List[Dict[str, Any]] = []
        self.transitive_edges: List[Dict[str, str]] = []
        self.evaluation_log: List[Dict[str, Any]] = []
        self.unaffected_components: List[Dict[str, Any]] = []

    def discover_components(self) -> List[Dict[str, Any]]:
        comps: Dict[str, Dict[str, Any]] = {}

        if self.app_dir and (self.app_dir / "Frameworks").is_dir():
            for item in sorted((self.app_dir / "Frameworks").iterdir()):
                if item.suffix == ".framework" and item.is_dir():
                    name = item.stem
                    version = "Unknown"
                    info_p = item / "Info.plist"
                    if info_p.is_file():
                        try:
                            pl = safe_plist_loads(info_p.read_bytes(), str(info_p.name))
                            version = str(pl.get("CFBundleShortVersionString") or pl.get("CFBundleVersion") or "Unknown")
                        except Exception:
                            pass
                    comps[f"{name}:{version}"] = {
                        "name": name,
                        "version": version,
                        "type": "framework",
                        "ecosystem": "cocoapods-or-spm",
                        "location": f"Payload/{self.app_dir.name}/Frameworks/{item.name}",
                        "has_privacy_manifest": (item / "PrivacyInfo.xcprivacy").is_file(),
                    }

        if self.source_dir and self.source_dir.is_dir():
            self.transitive_edges = []
            for lock_file in self.source_dir.rglob("Podfile.lock"):
                pod_items, edges = self._parse_podfile_lock_with_graph(lock_file)
                self.transitive_edges.extend(edges)
                for item in pod_items:
                    comps[f"{item['name']}:{item['version']}"] = {
                        "name": item["name"],
                        "version": item["version"],
                        "type": "library",
                        "ecosystem": "cocoapods",
                        "relationship": item["relationship"],
                        "location": lock_file.relative_to(self.source_dir).as_posix(),
                        "has_privacy_manifest": True,
                    }
            for resolved_file in self.source_dir.rglob("Package.resolved"):
                for name, version in self._parse_package_resolved(resolved_file):
                    comps[f"{name}:{version}"] = {
                        "name": name,
                        "version": version,
                        "type": "library",
                        "ecosystem": "swiftpm",
                        "relationship": "resolved",
                        "location": resolved_file.relative_to(self.source_dir).as_posix(),
                        "has_privacy_manifest": True,
                    }
            for cart_file in self.source_dir.rglob("Cartfile.resolved"):
                for name, version in self._parse_cartfile_resolved(cart_file):
                    comps[f"{name}:{version}"] = {
                        "name": name,
                        "version": version,
                        "type": "library",
                        "ecosystem": "carthage",
                        "relationship": "resolved",
                        "location": cart_file.relative_to(self.source_dir).as_posix(),
                        "has_privacy_manifest": True,
                    }

        self.components = list(comps.values())
        return list(self.components)

    def run_all(self, offline_mode: bool = True, query_osv: bool = False) -> List[Finding]:
        components = self.discover_components()
        findings: List[Finding] = []
        self.evaluation_log = []
        self.unaffected_components = []
        adv_source = f"{self.advisory_metadata.get('source', 'Local')} (updated {self.advisory_metadata.get('last_updated', 'Unknown')})"

        for comp in components:
            name = comp["name"]
            version = comp["version"]
            location = comp["location"]
            relationship = comp.get("relationship", "direct")

            if version == "Unknown":
                self.evaluation_log.append(
                    {"name": name, "version": version, "relationship": relationship, "status": "Unknown Version"}
                )
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-SC-002",
                        location=location,
                        evidence=f"Embedded component '{name}' lacks version metadata in Info.plist.",
                        title_suffix=f"({name})",
                        affected_component=name,
                    )
                )
                continue

            matched_vuln = False
            checked_advisories = 0
            for adv in self.advisories:
                aliases = [adv["package"].lower()] + [a.lower() for a in adv.get("aliases", [])]
                if name.lower() in aliases or f"{name.lower()}.framework" in aliases:
                    checked_advisories += 1
                    if _version_lt(version, adv["affected_below"]):
                        matched_vuln = True
                        sev = Severity(adv.get("severity", "Medium"))
                        finding = self.registry.build_finding(
                            rule_id="TIR-IOS-SC-001",
                            location=location,
                            evidence=(
                                f"{name} v{version} ({relationship}) < {adv['affected_below']} "
                                f"({adv['cve']}: {adv['title']}). Advisory DB: {adv_source}."
                            ),
                            title_suffix=f"({name} {version} - {adv['cve']})",
                            severity_override=sev,
                            affected_component=name,
                            affected_version=version,
                        )
                        finding.remediation = adv.get("remediation", finding.remediation)
                        finding.patching_recommendation = adv.get(
                            "patching_recommendation",
                            adv.get("remediation", finding.patching_recommendation),
                        )
                        findings.append(finding)
            if not matched_vuln:
                note = "Patched / outside affected version range" if checked_advisories > 0 else "No known advisory match"
                entry = {"name": name, "version": version, "relationship": relationship, "status": "Unaffected", "note": note}
                self.unaffected_components.append(entry)
                self.evaluation_log.append(entry)
            else:
                self.evaluation_log.append(
                    {"name": name, "version": version, "relationship": relationship, "status": "Vulnerable"}
                )

        if query_osv and not offline_mode and components:
            findings.extend(self.query_osv_vulnerabilities(components, offline_mode=offline_mode))

        return findings

    def query_osv_vulnerabilities(
        self,
        components: Optional[List[Dict[str, Any]]] = None,
        offline_mode: bool = True,
        requester: Any = None,
    ) -> List[Finding]:
        """Optionally queries OSV.dev batch API for known CocoaPods CVEs when offline_mode=False."""
        if offline_mode:
            raise ToolUnavailableError("OSV.dev lookup is disabled in offline mode (pass --online).")
        target_comps = [c for c in (components or self.components) if c.get("version") and c.get("version") != "Unknown"]
        if not target_comps:
            return []

        payload = {
            "queries": [
                {"package": {"name": str(c["name"]), "ecosystem": "CocoaPods"}, "version": str(c["version"])}
                for c in target_comps[:100]
            ]
        }
        try:
            if requester is not None:
                resp_data = requester(payload)
            else:
                from urllib.request import Request, urlopen

                req = Request(
                    "https://api.osv.dev/v1/querybatch",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urlopen(req, timeout=4) as resp:
                    resp_data = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8"))
        except Exception:
            return []

        findings: List[Finding] = []
        for comp, result in zip(target_comps, (resp_data or {}).get("results", [])):
            for vuln in (result or {}).get("vulns", [])[:5]:
                vid = str(vuln.get("id") or "OSV-UNKNOWN")
                summary = str(vuln.get("summary") or "Known vulnerability reported in OSV.dev.")[:200]
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-SC-001",
                        location=str(comp.get("location", comp["name"])),
                        evidence=f"{comp['name']} v{comp['version']} matched OSV advisory {vid}: {summary}",
                        title_suffix=f"({comp['name']} {comp['version']} - {vid})",
                        affected_component=str(comp["name"]),
                        affected_version=str(comp["version"]),
                    )
                )
        return findings

    def generate_sbom(
        self,
        app_name: str,
        bundle_id: str,
        app_version: str,
        fmt: str = "cyclonedx",
    ) -> Dict[str, Any]:
        components = self.components or self.discover_components()
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        if fmt.lower() == "spdx":
            return {
                "spdxVersion": "SPDX-2.3",
                "dataLicense": "CC0-1.0",
                "SPDXID": "SPDXRef-DOCUMENT",
                "name": f"{app_name}-{app_version}",
                "documentNamespace": f"https://tirios.local/spdx/{bundle_id}/{uuid.uuid4()}",
                "creationInfo": {
                    "created": timestamp,
                    "creators": ["Tool: TIRiOS-1.0.0"],
                },
                "packages": [
                    {
                        "name": c["name"],
                        "SPDXID": f"SPDXRef-Package-{idx}",
                        "versionInfo": c["version"],
                        "downloadLocation": "NOASSERTION",
                        "filesAnalyzed": False,
                        "externalRefs": [
                            {
                                "referenceCategory": "PACKAGE-MANAGER",
                                "referenceType": "purl",
                                "referenceLocator": f"pkg:generic/{c['name']}@{c['version']}",
                            }
                        ],
                    }
                    for idx, c in enumerate(components, start=1)
                ],
                "advisory_database": self.advisory_metadata,
            }

        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": timestamp,
                "tools": [{"vendor": "TIRiOS", "name": "TIRiOS", "version": "1.0.0"}],
                "component": {
                    "type": "application",
                    "name": app_name,
                    "group": bundle_id,
                    "version": app_version,
                },
                "advisory_database": self.advisory_metadata,
            },
            "components": [
                {
                    "type": c["type"],
                    "name": c["name"],
                    "version": c["version"],
                    "purl": f"pkg:generic/{c['name']}@{c['version']}",
                    "properties": [
                        {"name": "tirios:location", "value": c["location"]},
                        {"name": "tirios:ecosystem", "value": c["ecosystem"]},
                        {"name": "tirios:relationship", "value": c.get("relationship", "direct")},
                    ],
                }
                for c in components
            ],
            "dependencies": [
                {
                    "ref": f"pkg:generic/{edge['parent']}",
                    "dependsOn": [f"pkg:generic/{edge['child']}"],
                }
                for edge in self.transitive_edges
            ],
            "vulnerability_evaluation": {
                "advisory_source": self.advisory_metadata.get("source", "Local"),
                "advisory_last_updated": self.advisory_metadata.get("last_updated", "Unknown"),
                "unaffected_components": self.unaffected_components,
                "evaluation_log": self.evaluation_log,
            },
        }

    @staticmethod
    def _parse_podfile_lock_with_graph(path: Path) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
        """Parses PODS and DEPENDENCIES sections of Podfile.lock to distinguish direct vs transitive pods."""
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        pod_versions: Dict[str, str] = {}
        edges: List[Dict[str, str]] = []
        direct_pods: Set[str] = set()

        section = ""
        current_parent = ""
        for line in lines:
            stripped = line.strip()
            if stripped in {"PODS:", "DEPENDENCIES:", "SPEC CHECKSUMS:", "COCOAPODS:"}:
                section = stripped
                current_parent = ""
                continue
            if line and not line.startswith(" ") and stripped.endswith(":"):
                section = stripped
                current_parent = ""
                continue

            if section == "PODS:":
                m_top = re.match(r"^\s{2}-\s+([^\s(:]+)\s+\(([^)]+)\)", line)
                if m_top:
                    pod = m_top.group(1).split("/")[0]
                    pod_versions[pod] = m_top.group(2)
                    current_parent = pod
                    continue
                m_sub = re.match(r"^\s{4}-\s+([^\s(:]+)", line)
                if m_sub and current_parent:
                    child = m_sub.group(1).split("/")[0]
                    if child != current_parent:
                        edges.append({"parent": current_parent, "child": child})
            elif section == "DEPENDENCIES:":
                m_dep = re.match(r"^\s{2}-\s+([^\s(:]+)", line)
                if m_dep:
                    direct_pods.add(m_dep.group(1).split("/")[0])

        items = [
            {
                "name": name,
                "version": ver,
                "relationship": "direct" if (not direct_pods or name in direct_pods) else "transitive",
            }
            for name, ver in pod_versions.items()
        ]
        return items, edges

    @staticmethod
    def _parse_podfile_lock(path: Path) -> List[Tuple[str, str]]:
        items, _ = DependencyAndSBOMScanner._parse_podfile_lock_with_graph(path)
        return [(i["name"], i["version"]) for i in items]

    @staticmethod
    def _parse_package_resolved(path: Path) -> List[Tuple[str, str]]:
        results: List[Tuple[str, str]] = []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return results
        pins = data.get("pins") or data.get("object", {}).get("pins", [])
        for pin in pins:
            name = pin.get("identity") or pin.get("package") or ""
            state = pin.get("state", {})
            ver = state.get("version") or state.get("revision", "Unknown")[:8]
            if name:
                results.append((str(name), str(ver)))
        return results

    @staticmethod
    def _parse_cartfile_resolved(path: Path) -> List[Tuple[str, str]]:
        results: List[Tuple[str, str]] = []
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = re.match(r'^\s*(?:github|git|binary)\s+"([^"]+)"\s+"([^"]+)"', line)
            if m:
                pkg = m.group(1).split("/")[-1].removesuffix(".git")
                results.append((pkg, m.group(2).lstrip("v")))
        return results

    @staticmethod
    def update_advisory_database(
        source: str,
        target_path: Optional[Path] = None,
        offline_mode: bool = True,
    ) -> Dict[str, Any]:
        """Updates the offline vulnerability advisory database from a local JSON file or authorized URL."""
        dest = Path(target_path) if target_path else (Path(__file__).resolve().parent.parent.parent / "rules" / "advisories.json")
        if source.lower().startswith(("http://", "https://")):
            if offline_mode:
                raise ToolUnavailableError("Cannot fetch online advisories while offline_mode is enabled (pass --online).")
            from urllib.request import urlopen

            max_bytes = 5 * 1024 * 1024
            with urlopen(source, timeout=10) as resp:
                raw_bytes = resp.read(max_bytes + 1)
                if len(raw_bytes) > max_bytes:
                    raise ValueError("Advisory feed exceeds 5 MB maximum size limit.")
                incoming = json.loads(raw_bytes.decode("utf-8"))
        else:
            src_path = Path(source)
            if not src_path.is_file():
                raise FileNotFoundError(f"Advisory source file not found: {src_path}")
            incoming = json.loads(src_path.read_text(encoding="utf-8"))

        new_advisories = incoming.get("advisories", [])
        if not isinstance(new_advisories, list):
            raise ValueError("Invalid advisory feed: 'advisories' must be a list.")
        for adv in new_advisories:
            if not isinstance(adv, dict) or not all(isinstance(adv.get(k), str) and adv.get(k) for k in ("package", "affected_below", "cve")):
                raise ValueError("Invalid advisory entry: each advisory requires string 'package', 'affected_below', and 'cve'.")

        current = json.loads(dest.read_text(encoding="utf-8")) if dest.is_file() else {"metadata": {}, "advisories": []}
        merged: Dict[Tuple[str, str], Dict[str, Any]] = {
            (str(a.get("package", "")).lower(), str(a.get("cve", ""))): a
            for a in current.get("advisories", [])
        }
        for adv in new_advisories:
            merged[(str(adv.get("package", "")).lower(), str(adv.get("cve", "")))] = adv

        updated_payload = {
            "metadata": {
                "schema_version": "1.0.0",
                "source": incoming.get("metadata", {}).get("source", source),
                "last_updated": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            },
            "advisories": list(merged.values()),
        }
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(updated_payload, indent=2), encoding="utf-8")
        return updated_payload
