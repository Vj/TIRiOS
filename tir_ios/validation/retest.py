"""Retesting & Remediation Verification Engine (M20)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from tir_ios.core.models import Finding, ScanReport
from tir_ios.core.rule_registry import RuleRegistry


class RetestComparator:
    """
    Compares a baseline ScanReport against a retest ScanReport while preserving
    finding IDs/fingerprints. Enforces GAP 06: never marks a finding as Fixed merely
    because it did not appear in a subsequent scan unless explicit verification/retest
    confirmation is supplied (moves unverified absences to 'Retest pending').
    """

    @staticmethod
    def select_modules_for_retest(baseline: ScanReport, registry: RuleRegistry | None = None) -> List[str]:
        """Determines which automation modules need re-execution for open findings in baseline."""
        reg = registry or RuleRegistry.default()
        modules: List[str] = ["acquisition"]
        seen = set(modules)
        module_aliases = {
            "syslog_monitor": "dast_storage_and_logs",
            "storage_monitor": "dast_storage_and_logs",
            "keychain_auditor": "frida_runtime",
            "frida_runner": "frida_runtime",
            "resilience_auditor": "frida_runtime",
            "proxy_auditor": "api_analyzer",
            "secrets_scan": "secrets_scanner",
        }
        for f in baseline.findings:
            if f.retest_status == "Fixed" or f.lifecycle_status == "Fixed":
                continue
            rule = reg.rules.get(f.finding_id, {})
            mod = rule.get("module", "")
            mapped = module_aliases.get(mod, mod)
            if mapped and mapped not in seen:
                seen.add(mapped)
                modules.append(mapped)
        return modules

    def compare(
        self,
        baseline: ScanReport,
        current: ScanReport,
        verified_fixed_fingerprints: Optional[Set[str]] = None,
        allow_auto_resolve: bool = False,
    ) -> Dict[str, Any]:
        verified_fps = set(verified_fixed_fingerprints or set())
        base_by_fp: Dict[str, Finding] = {f.fingerprint: f for f in baseline.findings}
        curr_by_fp: Dict[str, Finding] = {f.fingerprint: f for f in current.findings}

        base_by_rule: Dict[str, List[Finding]] = {}
        for f in baseline.findings:
            base_by_rule.setdefault(f.finding_id, []).append(f)

        curr_by_rule: Dict[str, List[Finding]] = {}
        for f in current.findings:
            curr_by_rule.setdefault(f.finding_id, []).append(f)

        resolved: List[Dict[str, Any]] = []
        retest_pending: List[Dict[str, Any]] = []
        unresolved: List[Dict[str, Any]] = []
        partially_fixed: List[Dict[str, Any]] = []
        reopened: List[Dict[str, Any]] = []
        newly_introduced: List[Dict[str, Any]] = []

        for fp, bf in base_by_fp.items():
            if fp in curr_by_fp:
                cf = curr_by_fp[fp]
                if bf.retest_status == "Fixed" or bf.lifecycle_status == "Fixed":
                    cf.retest_status = "Reopened"
                    cf.lifecycle_status = "Reopened"
                    reopened.append(cf.to_dict())
                else:
                    cf.retest_status = "Open"
                    cf.lifecycle_status = "Confirmed" if cf.validation_status == "Confirmed" else "Detected"
                    unresolved.append(cf.to_dict())
            else:
                remaining_for_rule = curr_by_rule.get(bf.finding_id, [])
                is_verified = (
                    allow_auto_resolve
                    or fp in verified_fps
                    or bf.retest_status == "Fixed"
                    or bf.lifecycle_status == "Fixed"
                )
                bf_copy = Finding.from_dict(bf.to_dict())
                if remaining_for_rule and len(remaining_for_rule) < len(base_by_rule.get(bf.finding_id, [])):
                    bf_copy.retest_status = "Partially Fixed"
                    bf_copy.lifecycle_status = "Retest pending"
                    partially_fixed.append(bf_copy.to_dict())
                elif is_verified:
                    bf_copy.retest_status = "Fixed"
                    bf_copy.lifecycle_status = "Fixed"
                    resolved.append(bf_copy.to_dict())
                else:
                    # GAP 06: Do NOT auto-mark Fixed merely from scan absence without verification evidence
                    bf_copy.retest_status = "Retest pending"
                    bf_copy.lifecycle_status = "Retest pending"
                    d = bf_copy.to_dict()
                    d["verification_note"] = (
                        "Absent in retest scan; requires explicit retest evidence or assessor confirmation to mark Fixed."
                    )
                    retest_pending.append(d)

        for fp, cf in curr_by_fp.items():
            if fp not in base_by_fp:
                cf.retest_status = "Open"
                cf.lifecycle_status = "Detected"
                newly_introduced.append(cf.to_dict())

        return {
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "baseline": {
                "engagement_id": baseline.engagement_id,
                "bundle_id": baseline.bundle_id,
                "version": baseline.bundle_version,
                "total_findings": len(baseline.findings),
            },
            "current": {
                "engagement_id": current.engagement_id,
                "bundle_id": current.bundle_id,
                "version": current.bundle_version,
                "total_findings": len(current.findings),
            },
            "summary": {
                "resolved": len(resolved),
                "retest_pending": len(retest_pending),
                "unresolved": len(unresolved),
                "partially_fixed": len(partially_fixed),
                "reopened": len(reopened),
                "newly_introduced": len(newly_introduced),
            },
            "resolved": resolved,
            "retest_pending": retest_pending,
            "unresolved": unresolved,
            "partially_fixed": partially_fixed,
            "reopened": reopened,
            "newly_introduced": newly_introduced,
        }
