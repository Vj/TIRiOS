"""Application Security Posture Comparison across app versions (GAP 08)."""

import json
from pathlib import Path
from typing import Any, Dict, List

from tir_ios.core.models import Finding, ScanReport
from tir_ios.validation.retest import RetestComparator


def _to_report(data: Dict[str, Any]) -> ScanReport:
    m = data.get("metadata", {})
    return ScanReport(
        app_name=m.get("app_name", "Unknown"),
        bundle_id=m.get("bundle_id", "Unknown"),
        bundle_version=m.get("bundle_version", "Unknown"),
        build_number=m.get("build_number", ""),
        min_os_version=m.get("min_os_version", "Unknown"),
        app_sha256=m.get("app_sha256", ""),
        team_id=m.get("team_id", ""),
        architectures=list(m.get("architectures", [])),
        findings=[Finding.from_dict(f) for f in data.get("findings", [])],
        engagement_id=m.get("engagement_id", ""),
        inventory=data.get("inventory", {}),
        permissions=data.get("permissions", []),
        sbom=data.get("sbom", {}),
        testcase_results=data.get("testcase_results", []),
        attack_surface=data.get("attack_surface", {}),
        assessment_summary=data.get("assessment_summary", {}),
    )


def compare_application_posture(v1_path: Path, v2_path: Path) -> Dict[str, Any]:
    """
    Compares two TIRiOS JSON reports across hashes, signing, entitlements,
    permissions, frameworks, dependencies, API endpoints, URL schemes,
    app extensions, security config regressions, findings, risk scores, and test coverage.
    """
    d1 = json.loads(Path(v1_path).read_text(encoding="utf-8"))
    d2 = json.loads(Path(v2_path).read_text(encoding="utf-8"))

    r1 = _to_report(d1)
    r2 = _to_report(d2)
    # Build-to-build posture delta computes scan absence as resolved_in_v2
    retest_diff = RetestComparator().compare(r1, r2, allow_auto_resolve=True)

    score1 = round(sum((f.cvss_score for f in r1.findings), 0.0), 1)
    score2 = round(sum((f.cvss_score for f in r2.findings), 0.0), 1)

    perms1 = {p.get("permission_id") for p in r1.permissions if p.get("permission_id")}
    perms2 = {p.get("permission_id") for p in r2.permissions if p.get("permission_id")}

    inv1 = r1.inventory or {}
    inv2 = r2.inventory or {}

    fws1 = {fw.get("name"): fw.get("version", "Unknown") for fw in inv1.get("embedded_frameworks", []) if fw.get("name")}
    fws2 = {fw.get("name"): fw.get("version", "Unknown") for fw in inv2.get("embedded_frameworks", []) if fw.get("name")}

    urls1 = set(inv1.get("url_schemes", []))
    urls2 = set(inv2.get("url_schemes", []))

    ext1 = {ex.get("name") or ex.get("bundle_id") for ex in inv1.get("app_extensions", []) if (ex.get("name") or ex.get("bundle_id"))}
    ext2 = {ex.get("name") or ex.get("bundle_id") for ex in inv2.get("app_extensions", []) if (ex.get("name") or ex.get("bundle_id"))}

    ent1 = set((inv1.get("entitlements") or {}).keys())
    ent2 = set((inv2.get("entitlements") or {}).keys())

    deps1 = {
        f"{c.get('name')}": c.get("version", "Unknown")
        for c in (r1.sbom or {}).get("components", [])
        if c.get("name")
    }
    deps2 = {
        f"{c.get('name')}": c.get("version", "Unknown")
        for c in (r2.sbom or {}).get("components", [])
        if c.get("name")
    }

    eps1 = {
        f"{ep.get('method', 'GET')} {ep.get('path', '')}"
        for ep in (r1.attack_surface or {}).get("api_endpoints", [])
        if ep.get("path")
    }
    eps2 = {
        f"{ep.get('method', 'GET')} {ep.get('path', '')}"
        for ep in (r2.attack_surface or {}).get("api_endpoints", [])
        if ep.get("path")
    }

    cov1 = float((r1.assessment_summary or {}).get("completion_percentage", 0.0) or 0.0)
    cov2 = float((r2.assessment_summary or {}).get("completion_percentage", 0.0) or 0.0)

    config_rule_ids = {"TIR-IOS-SAST-001", "TIR-IOS-SAST-004", "TIR-IOS-SAST-010", "TIR-IOS-SAST-011", "TIR-IOS-SAST-015", "TIR-IOS-SAST-032", "TIR-IOS-SAST-034"}
    config_regressions = [
        f for f in retest_diff["newly_introduced"] if f.get("finding_id") in config_rule_ids
    ]

    changed_components: Dict[str, Any] = {
        "frameworks_added": sorted(set(fws2) - set(fws1)),
        "frameworks_removed": sorted(set(fws1) - set(fws2)),
        "frameworks_version_changed": {
            k: {"v1": fws1[k], "v2": fws2[k]} for k in sorted(set(fws1) & set(fws2)) if fws1[k] != fws2[k]
        },
        "dependencies_added": sorted(set(deps2) - set(deps1)),
        "dependencies_removed": sorted(set(deps1) - set(deps2)),
        "dependencies_version_changed": {
            k: {"v1": deps1[k], "v2": deps2[k]} for k in sorted(set(deps1) & set(deps2)) if deps1[k] != deps2[k]
        },
    }

    new_attack_surfaces: Dict[str, Any] = {
        "permissions_added": sorted(perms2 - perms1),
        "entitlements_added": sorted(ent2 - ent1),
        "url_schemes_added": sorted(urls2 - urls1),
        "app_extensions_added": sorted(ext2 - ext1),
        "api_endpoints_added": sorted(eps2 - eps1),
    }

    return {
        "bundle_id": r2.bundle_id,
        "v1_bundle_id": r1.bundle_id,
        "v1": r1.bundle_version,
        "v2": r2.bundle_version,
        "v1_sha256": r1.app_sha256,
        "v2_sha256": r2.app_sha256,
        "hash_changed": bool(r1.app_sha256 and r2.app_sha256 and r1.app_sha256 != r2.app_sha256),
        "signing_identity_delta": {
            "v1_team_id": r1.team_id or inv1.get("team_id", ""),
            "v2_team_id": r2.team_id or inv2.get("team_id", ""),
            "team_id_changed": (r1.team_id or inv1.get("team_id", "")) != (r2.team_id or inv2.get("team_id", "")),
        },
        "risk_score_delta": round(score2 - score1, 1),
        "test_coverage_delta": {
            "v1_completion_pct": cov1,
            "v2_completion_pct": cov2,
            "delta_pct": round(cov2 - cov1, 1),
        },
        "finding_summary": retest_diff["summary"],
        "attack_surface_delta": {
            "permissions_added": sorted(perms2 - perms1),
            "permissions_removed": sorted(perms1 - perms2),
            "frameworks_added": sorted(set(fws2) - set(fws1)),
            "frameworks_removed": sorted(set(fws1) - set(fws2)),
            "url_schemes_added": sorted(urls2 - urls1),
            "url_schemes_removed": sorted(urls1 - urls2),
            "entitlements_added": sorted(ent2 - ent1),
            "entitlements_removed": sorted(ent1 - ent2),
            "app_extensions_added": sorted(ext2 - ext1),
            "app_extensions_removed": sorted(ext1 - ext2),
            "api_endpoints_added": sorted(eps2 - eps1),
            "api_endpoints_removed": sorted(eps1 - eps2),
        },
        "changed_application_components": changed_components,
        "newly_introduced_attack_surfaces": new_attack_surfaces,
        "security_configuration_regressions": config_regressions,
        "newly_introduced_vulnerabilities": retest_diff["newly_introduced"],
        "previously_identified_vulnerabilities": retest_diff["unresolved"] + retest_diff["reopened"],
        "resolved_vulnerabilities": retest_diff["resolved"],
        "newly_introduced_findings": retest_diff["newly_introduced"],
        "resolved_findings": retest_diff["resolved"],
    }
