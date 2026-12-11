import json
from pathlib import Path
import re
from typing import Any, Dict, List, Set, Tuple

from tir_ios.core.models import Finding, ScanReport, Severity


def _detect_platform(meta: Dict[str, Any], item: Dict[str, Any]) -> str:
    explicit = str(item.get("platform") or meta.get("platform") or "").strip()
    if explicit:
        return explicit
    fid = str(item.get("finding_id") or item.get("id") or "").upper()
    loc = str(item.get("location") or "").lower()
    if "ANDROID" in fid or "APK" in fid or ".apk" in loc or "androidmanifest" in loc:
        return "Android"
    if "WEB" in fid or str(item.get("url") or "").startswith(("http://", "https://")) and "ios" not in fid.lower():
        return "Web/API"
    return "iOS"


def _cross_platform_key(finding: Finding, platform_label: str) -> str:
    """Computes a shared root-cause key when iOS and Android expose the same key/endpoint/weakness."""
    if finding.finding_id.startswith("TIR-IOS-SAST-020") or "hardcoded" in finding.title.lower() or "secret" in finding.title.lower():
        masked_tokens = re.findall(r"[A-Za-z0-9_]{3,6}\.\.\.[A-Za-z0-9_]{3,6}|(?:rzp|sk|pk|AIza)[A-Za-z0-9_.\-*]+", finding.evidence or "")
        if masked_tokens:
            return f"SHARED_SECRET:{finding.cwe or 'CWE-798'}:{masked_tokens[0].lower()}"
    if platform_label != "iOS" and (finding.cwe or "").startswith("CWE-"):
        title_norm = re.sub(r"[^a-z0-9]+", " ", finding.title.lower()).strip()
        return f"SHARED_CWE:{finding.cwe}:{title_norm}"
    return ""


def _coerce_finding(item: Dict[str, Any]) -> Finding:
    """Normalizes both native TIRiOS Finding dicts and external Web/API/Mobile finding exports."""
    if all(k in item for k in ("finding_id", "title", "severity", "masvs_category", "mastg_test_id", "phase", "location", "evidence", "remediation")):
        return Finding.from_dict(item)

    raw_sev = str(item.get("severity", "Medium")).strip().capitalize()
    if raw_sev not in {s.value for s in Severity}:
        raw_sev = "Medium"
    sev = Severity(raw_sev)
    default_scores = {"Critical": 9.1, "High": 7.6, "Medium": 5.5, "Low": 2.1, "Info": 0.0}
    return Finding(
        finding_id=str(item.get("finding_id") or item.get("id") or "EXT-WEB-001"),
        title=str(item.get("title") or item.get("name") or "External Security Finding"),
        severity=sev,
        cvss_score=float(item.get("cvss_score") or default_scores.get(sev.value, 5.5)),
        cvss_vector=str(item.get("cvss_vector", "")),
        masvs_category=str(item.get("masvs_category") or "MASVS-NETWORK-1"),
        mastg_test_id=str(item.get("mastg_test_id") or "MASTG-TEST-0066"),
        phase=str(item.get("phase") or "API"),
        location=str(item.get("location") or item.get("url") or "External Scope"),
        evidence=str(item.get("evidence") or item.get("description") or "Imported from external finding feed."),
        remediation=str(item.get("remediation") or "Remediate according to OWASP verification standards."),
        description=str(item.get("description", "")),
        impact=str(item.get("impact", "")),
        likelihood=str(item.get("likelihood", "")),
        cwe=str(item.get("cwe", "")),
        maswe_id=str(item.get("maswe_id", "")),
        owasp_mobile_top10=str(item.get("owasp_mobile_top10", "")),
        compliance_tags=list(item.get("compliance_tags", [])),
        references=list(item.get("references", [])),
        patching_recommendation=str(item.get("patching_recommendation") or item.get("remediation") or ""),
        poc=str(item.get("poc", "")),
    )


def merge_scan_reports(report_paths: List[Path]) -> ScanReport:
    """Merges TIRiOS JSON reports and/or external Web/API/Android exports into one deduplicated ScanReport."""
    if not report_paths:
        raise ValueError("At least one report JSON path is required.")

    raw_base = json.loads(report_paths[0].read_text(encoding="utf-8"))
    base_data = raw_base if isinstance(raw_base, dict) else {"findings": raw_base}
    meta = base_data.get("metadata") or {}

    merged = ScanReport(
        app_name=meta.get("app_name", "Unknown"),
        bundle_id=meta.get("bundle_id", "Unknown"),
        bundle_version=meta.get("bundle_version", "Unknown"),
        min_os_version=meta.get("min_os_version", "Unknown"),
        architectures=list(meta.get("architectures", [])),
        engagement_id=meta.get("engagement_id", ""),
        client_name=meta.get("client_name", ""),
        profile=meta.get("profile", "standard"),
        app_sha256=meta.get("app_sha256", ""),
        build_number=meta.get("build_number", ""),
        target_os_version=meta.get("target_os_version", ""),
        team_id=meta.get("team_id", ""),
    )

    seen: Set[Tuple[str, str, str]] = set()
    by_shared_key: Dict[str, Finding] = {}
    for path in report_paths:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        data = loaded if isinstance(loaded, dict) else {"findings": loaded}
        item_meta = data.get("metadata") or {}
        if merged.app_name == "Unknown" and item_meta.get("app_name"):
            merged.app_name = item_meta["app_name"]
        if merged.bundle_id == "Unknown" and item_meta.get("bundle_id"):
            merged.bundle_id = item_meta["bundle_id"]
        if merged.bundle_version == "Unknown" and item_meta.get("bundle_version"):
            merged.bundle_version = item_meta["bundle_version"]
        if merged.min_os_version == "Unknown" and item_meta.get("min_os_version"):
            merged.min_os_version = item_meta["min_os_version"]
        if not merged.architectures and item_meta.get("architectures"):
            merged.architectures = list(item_meta["architectures"])
        if not merged.inventory and data.get("inventory"):
            merged.inventory = dict(data["inventory"])
        if not merged.permissions and data.get("permissions"):
            merged.permissions = list(data["permissions"])
        if not merged.sbom and data.get("sbom"):
            merged.sbom = dict(data["sbom"])
        if data.get("evidence_items"):
            merged.evidence_items.extend(data["evidence_items"])

        for item in data.get("findings", []):
            platform_label = _detect_platform(item_meta, item if isinstance(item, dict) else {})
            coerced = _coerce_finding(item)
            fp = (coerced.finding_id, coerced.location, coerced.evidence)
            if fp in seen:
                continue
            seen.add(fp)

            shared_key = _cross_platform_key(coerced, platform_label)
            if shared_key and shared_key in by_shared_key:
                existing = by_shared_key[shared_key]
                tagged_loc = f"[{platform_label}] {coerced.location}"
                if existing.affected_locations and not existing.affected_locations[0].startswith("["):
                    existing.affected_locations[0] = f"[iOS] {existing.affected_locations[0]}"
                if tagged_loc not in existing.affected_locations:
                    existing.affected_locations.append(tagged_loc)
                    existing.occurrence_count = len(existing.affected_locations)
                    existing.location = f"{existing.affected_locations[0]} (+{len(existing.affected_locations) - 1} more)"
                    existing.evidence = f"{existing.evidence}\n[{platform_label} Asset @ {coerced.location}] {coerced.evidence}".strip()
                continue

            if shared_key:
                by_shared_key[shared_key] = coerced
            merged.add_finding(coerced)

    return merged