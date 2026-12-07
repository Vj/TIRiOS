"""Finding normalization, deduplication, suppression with expiry, and cross-module correlation engine (M18)."""

from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from tir_ios.core.models import Finding, normalize_lifecycle_status


CORRELATION_PAIRS: List[Tuple[Set[str], Set[str], str]] = [
    (
        {"TIR-IOS-SAST-010", "TIR-IOS-SAST-011", "TIR-IOS-SAST-012"},
        {"TIR-IOS-DAST-021", "TIR-IOS-API-002"},
        "Static ATS exception corroborated by runtime cleartext/insecure API traffic.",
    ),
    (
        {"TIR-IOS-SAST-006"},
        {"TIR-IOS-SAST-030"},
        "Binary weak-crypto symbol corroborated by source-code cryptographic call site.",
    ),
    (
        {"TIR-IOS-SAST-020"},
        {"TIR-IOS-DAST-001", "TIR-IOS-DAST-002"},
        "Static secret/credential indicator corroborated by runtime log or sandbox exposure.",
    ),
    (
        {"TIR-IOS-DAST-010", "TIR-IOS-DAST-011"},
        {"TIR-IOS-SAST-030"},
        "Runtime WebView vulnerability corroborated by static source WebView configuration.",
    ),
]


class FindingCorrelator:
    """
    Normalizes, deduplicates, scores confidence, applies time-bounded suppressions,
    and correlates findings across SAST, source, DAST, and API phases.
    Never automatically downgrades severity when validation is incomplete.
    """

    def correlate(
        self,
        findings: List[Finding],
        suppressions: Optional[List[Dict[str, Any]]] = None,
        exclude_suppressed: bool = False,
    ) -> List[Finding]:
        deduped: Dict[Tuple[str, str, str], Finding] = {}
        for f in findings:
            key = (f.finding_id, f.location, f.evidence)
            if key not in deduped:
                self._enrich_defaults(f)
                deduped[key] = f
            else:
                existing = deduped[key]
                for ev_id in f.evidence_ids:
                    if ev_id not in existing.evidence_ids:
                        existing.evidence_ids.append(ev_id)
                if f.validation_status == "Confirmed":
                    existing.validation_status = "Confirmed"
                    existing.lifecycle_status = "Confirmed"
                if f.confidence == "High":
                    existing.confidence = "High"
                existing.confidence_score = max(existing.confidence_score, min(0.95, f.confidence_score + 0.05))

        result = list(deduped.values())
        present_ids = {f.finding_id for f in result}

        # Apply cross-phase corroboration without ever downgrading severity
        for group_a, group_b, note in CORRELATION_PAIRS:
            if present_ids.intersection(group_a) and present_ids.intersection(group_b):
                combined = group_a | group_b
                for f in result:
                    if f.finding_id in combined:
                        f.validation_status = "Confirmed"
                        f.lifecycle_status = "Confirmed"
                        f.confidence = "High"
                        f.confidence_score = max(f.confidence_score, 0.95)
                        if note not in f.poc:
                            f.poc = f"{f.poc} | {note}".strip(" |")

        if suppressions:
            now = datetime.now(timezone.utc)
            filtered: List[Finding] = []
            for f in result:
                matched_rule = self._match_active_suppression(f, suppressions, now)
                if matched_rule is not None:
                    raw_status = str(matched_rule.get("status", "False Positive"))
                    f.validation_status = "False Positive" if "false" in raw_status.lower() else normalize_lifecycle_status(raw_status)
                    f.lifecycle_status = "Suppressed" if matched_rule.get("expires_at") else normalize_lifecycle_status(raw_status)
                    f.suppression_reason = str(matched_rule.get("reason", "Matched suppression allowlist rule."))
                    f.suppression_expires_at = str(matched_rule.get("expires_at", ""))
                    if not exclude_suppressed:
                        filtered.append(f)
                else:
                    filtered.append(f)
            return filtered

        return result

    @staticmethod
    def _is_expired(expires_at: str, now: datetime) -> bool:
        if not expires_at:
            return False
        cleaned = expires_at.strip()
        try:
            if len(cleaned) == 10:
                exp_dt = datetime.fromisoformat(f"{cleaned}T23:59:59+00:00")
            else:
                exp_dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            return exp_dt < now
        except ValueError:
            return False

    @classmethod
    def _match_active_suppression(
        cls, finding: Finding, suppressions: List[Dict[str, Any]], now: datetime
    ) -> Optional[Dict[str, Any]]:
        for rule in suppressions:
            if cls._is_expired(str(rule.get("expires_at", "")), now):
                continue
            fp = rule.get("fingerprint")
            if fp and fp == finding.fingerprint:
                return rule
            rid = rule.get("finding_id")
            if rid and rid == finding.finding_id:
                loc_pat = str(rule.get("location_regex", ".*"))
                if re.search(loc_pat, finding.location):
                    return rule
        return None

    @staticmethod
    def _enrich_defaults(f: Finding) -> None:
        if not f.evidence_status:
            f.evidence_status = "Sufficient" if f.evidence else "Missing"
        if not f.exploitability:
            if f.phase in {"DAST", "API"}:
                f.exploitability = "Directly observed during runtime or API traffic/spec analysis."
            else:
                f.exploitability = "Identified statically; runtime exploitability depends on execution reachability."
        if f.validation_status == "Confirmed":
            f.confidence_score = max(f.confidence_score, 0.85)
            if f.lifecycle_status in {"", "Detected"}:
                f.lifecycle_status = "Confirmed"
        elif f.confidence == "High":
            f.confidence_score = max(f.confidence_score, 0.85)
        elif f.confidence == "Medium":
            f.confidence_score = max(f.confidence_score, 0.60)
        else:
            f.confidence_score = max(f.confidence_score, 0.35)
        if not f.poc:
            f.poc = f"Inspect {f.location} — observed evidence: {f.evidence}"
        if not f.impact:
            f.impact = f"Impacts {f.masvs_category} ({f.severity.value} risk)."
        if not f.likelihood:
            f.likelihood = "High" if f.severity.value in {"Critical", "High"} else "Medium"
