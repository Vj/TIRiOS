"""Finding normalization, deduplication, suppression with expiry, and cross-module correlation engine (M18)."""

from datetime import datetime, timezone
from pathlib import PurePosixPath
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from tir_ios.core.cvss4 import calculate_cvss4
from tir_ios.core.models import Finding, normalize_lifecycle_status
from tir_ios.core.rule_registry import DEFAULT_SEVERITY_CVSS4_VECTORS, RuleRegistry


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
    (
        {"TIR-IOS-SAST-012"},
        {"TIR-IOS-DAST-020"},
        "Pinning/ATS configuration in Info.plist or TrustKit contradicted by runtime TLS decryption or trust delegate bypass.",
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
        consolidate: bool = True,
        upgrade_cvss4: bool = False,
    ) -> List[Finding]:
        deduped: Dict[Tuple[str, str, str], Finding] = {}
        for f in findings:
            key = (f.finding_id, f.location, f.evidence)
            if key not in deduped:
                self._enrich_defaults(f, upgrade_cvss4=upgrade_cvss4)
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
        # Apply semantic static-to-dynamic finding fusion before pair corroboration
        result = self._fuse_static_and_dynamic_findings(result)
        present_ids = {f.finding_id for f in result}

        # Apply cross-phase corroboration without ever downgrading severity
        for group_a, group_b, note in CORRELATION_PAIRS:
            if present_ids.intersection(group_a) and present_ids.intersection(group_b):
                combined = group_a | group_b
                for f in result:
                    if f.finding_id in combined:
                        f.validation_status = "Confirmed"
                        f.verification_status = "Dynamically Confirmed"
                        f.lifecycle_status = "Confirmed"
                        f.confidence = "High"
                        f.confidence_score = max(f.confidence_score, 0.95)
                        if note not in f.poc:
                            f.poc = f"{f.poc}\nCorroboration: {note}".strip()

        if suppressions:
            now = datetime.now(timezone.utc)
            filtered: List[Finding] = []
            for f in result:
                matched_rule = self._match_active_suppression(f, suppressions, now)
                if matched_rule is not None:
                    raw_status = str(matched_rule.get("status", "False Positive"))
                    f.validation_status = "False Positive" if "false" in raw_status.lower() else normalize_lifecycle_status(raw_status)
                    f.verification_status = "False Positive" if "false" in raw_status.lower() else f.verification_status
                    f.lifecycle_status = "Suppressed" if matched_rule.get("expires_at") else normalize_lifecycle_status(raw_status)
                    f.suppression_reason = str(matched_rule.get("reason", "Matched suppression allowlist rule."))
                    f.suppression_expires_at = str(matched_rule.get("expires_at", ""))
                    if not exclude_suppressed:
                        filtered.append(f)
                else:
                    filtered.append(f)
            result = filtered

        if consolidate:
            result = self.consolidate_findings(result, upgrade_cvss4=upgrade_cvss4)
        return result

    @classmethod
    def consolidate_findings(
        cls,
        findings: List[Finding],
        upgrade_cvss4: bool = False,
    ) -> List[Finding]:
        """Consolidates repeated findings sharing the same rule, title, severity, symbol, and lifecycle status."""
        grouped: Dict[Tuple[str, str, str, str, str], List[Finding]] = {}
        for f in findings:
            cls._enrich_defaults(f, upgrade_cvss4=upgrade_cvss4)
            key = (
                f.finding_id,
                f.title,
                f.severity.value,
                f.affected_symbol or "",
                f.lifecycle_status or f.validation_status or "Detected",
            )
            grouped.setdefault(key, []).append(f)

        consolidated: List[Finding] = []
        for items in grouped.values():
            if len(items) == 1:
                single = items[0]
                if not single.affected_locations and single.location:
                    single.affected_locations = [single.location]
                single.occurrence_count = max(1, int(single.occurrence_count or 1), len(single.affected_locations))
                consolidated.append(single)
                continue

            # Prefer the primary app binary / Info.plist entry first
            def _loc_rank(item: Finding) -> Tuple[int, str]:
                loc = item.location or ""
                if "/Frameworks/" not in loc and loc.endswith((".plist", "/Runner", ".app/" + PurePosixPath(loc).name)):
                    return (0, loc)
                if "/Frameworks/App.framework" in loc:
                    return (1, loc)
                return (2, loc)

            ordered = sorted(items, key=_loc_rank)
            rep = Finding.from_dict(ordered[0].to_dict())

            locations: List[str] = []
            seen_locs: Set[str] = set()
            ev_lines: List[str] = []
            seen_evs: Set[str] = set()
            evidence_ids: List[str] = []
            seen_ev_ids: Set[str] = set()
            total_occurrences = 0

            for item in ordered:
                total_occurrences += max(1, int(item.occurrence_count or 1))
                item_locs = item.affected_locations or ([item.location] if item.location else [])
                for loc in item_locs:
                    if loc and loc not in seen_locs:
                        seen_locs.add(loc)
                        locations.append(loc)
                short_loc = PurePosixPath(item.location).name if item.location else "target"
                ev_text = (item.evidence or "").strip()
                tagged_ev = f"[{short_loc}] {ev_text}" if ev_text else ""
                if tagged_ev and tagged_ev not in seen_evs:
                    seen_evs.add(tagged_ev)
                    ev_lines.append(tagged_ev)
                for ev_id in item.evidence_ids:
                    if ev_id not in seen_ev_ids:
                        seen_ev_ids.add(ev_id)
                        evidence_ids.append(ev_id)
                if item.validation_status == "Confirmed":
                    rep.validation_status = "Confirmed"
                    rep.lifecycle_status = "Confirmed"
                if item.confidence == "High":
                    rep.confidence = "High"
                rep.confidence_score = max(rep.confidence_score, item.confidence_score)

            rep.affected_locations = locations
            rep.occurrence_count = max(total_occurrences, len(locations))
            if len(locations) > 1:
                rep.location = f"{locations[0]} (+{len(locations) - 1} more)"
            elif locations:
                rep.location = locations[0]

            if len(ev_lines) > 6:
                rep.evidence = "\n".join(ev_lines[:6]) + f"\n... (+{len(ev_lines) - 6} more unique observation(s))"
            elif ev_lines:
                rep.evidence = "\n".join(ev_lines)

            rep.evidence_ids = evidence_ids
            # Refresh POC with primary location + representative evidence if template-backed
            registry = RuleRegistry.default()
            if rep.finding_id in registry.rules:
                tpl = str(registry.rules[rep.finding_id].get("poc_template", ""))
                if tpl:
                    rep.poc = registry._render_poc_template(
                        tpl,
                        location=locations[0] if locations else rep.location,
                        evidence=ordered[0].evidence,
                    )
            consolidated.append(rep)

        return consolidated

    @staticmethod
    def _classify_fusion_topic(f: Finding) -> str:
        """Maps semantically equivalent static & runtime findings onto a shared fusion topic."""
        text = f"{f.title} {f.evidence} {f.location}".lower()
        if f.finding_id in {"TIR-IOS-SAST-006"} or (
            f.finding_id == "TIR-IOS-SAST-030" and any(k in text for k in ("cccrypt", "cc_md5", "cc_sha1", "ecb", "des", "cipher"))
        ):
            return "crypto_weakness"
        if f.finding_id == "TIR-IOS-DAST-002" and "userdefaults" in text:
            return "userdefaults_secret"
        if f.finding_id == "TIR-IOS-SAST-030" and "userdefaults" in text:
            return "userdefaults_secret"
        if f.finding_id == "TIR-IOS-DAST-012" or (
            f.finding_id == "TIR-IOS-SAST-030" and "evaluatepolicy" in text
        ):
            return "biometric_boolean"
        if f.finding_id in {"TIR-IOS-DAST-010", "TIR-IOS-DAST-011"} or (
            f.finding_id == "TIR-IOS-SAST-030" and any(k in text for k in ("evaluatejavascript", "addscriptmessagehandler", "allowfileaccessfromfileurls", "loadhtmlstring"))
        ):
            return "webview_bridge_or_file"
        return ""

    @classmethod
    def _fuse_static_and_dynamic_findings(cls, findings: List[Finding]) -> List[Finding]:
        """Merges semantically matching SAST + DAST hits into one Dynamically Confirmed finding."""
        static_buckets: Dict[str, List[int]] = {}
        dynamic_buckets: Dict[str, List[int]] = {}
        for idx, f in enumerate(findings):
            topic = cls._classify_fusion_topic(f)
            if not topic:
                continue
            if (f.phase or "").upper() in {"DAST", "API"}:
                dynamic_buckets.setdefault(topic, []).append(idx)
            else:
                static_buckets.setdefault(topic, []).append(idx)

        consumed: Set[int] = set()
        for topic, dyn_indices in dynamic_buckets.items():
            stat_indices = static_buckets.get(topic, [])
            if not stat_indices:
                continue
            primary = findings[stat_indices[0]]
            primary.validation_status = "Confirmed"
            primary.verification_status = "Dynamically Confirmed"
            primary.lifecycle_status = "Confirmed"
            primary.confidence = "High"
            primary.confidence_score = max(primary.confidence_score, 0.96)
            for didx in dyn_indices:
                df = findings[didx]
                consumed.add(didx)
                for loc in (df.affected_locations or [df.location]):
                    if loc and loc not in primary.affected_locations:
                        primary.affected_locations.append(loc)
                for ev_id in df.evidence_ids:
                    if ev_id not in primary.evidence_ids:
                        primary.evidence_ids.append(ev_id)
                dyn_note = f"[Runtime Confirmed @ {df.location}] {df.evidence}"
                if dyn_note not in primary.evidence:
                    primary.evidence = f"{primary.evidence}\n{dyn_note}".strip()
                if f"Runtime Confirmation: {df.evidence}" not in primary.poc:
                    primary.poc = f"{primary.poc}\nRuntime Confirmation: {df.evidence}".strip()
            primary.occurrence_count = max(primary.occurrence_count, len(primary.affected_locations))

        return [f for idx, f in enumerate(findings) if idx not in consumed]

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
    def _enrich_defaults(f: Finding, upgrade_cvss4: bool = False) -> None:
        registry = RuleRegistry.default()
        rule = registry.rules.get(f.finding_id)

        if upgrade_cvss4 and rule:
            if not f.cvss_vector or f.cvss_vector.startswith("CVSS:3."):
                if f.severity.value == rule.get("severity"):
                    vec = str(rule.get("cvss_vector", "")).strip()
                else:
                    vec = DEFAULT_SEVERITY_CVSS4_VECTORS[f.severity]
                if vec.startswith("CVSS:4.0/"):
                    res = calculate_cvss4(vec)
                    f.cvss_vector = vec
                    f.cvss_version = "4.0"
                    f.cvss_score = res.score

        if not f.affected_locations and f.location:
            f.affected_locations = [f.location]
        f.occurrence_count = max(1, int(f.occurrence_count or 1), len(f.affected_locations))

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

        is_boilerplate_poc = f.poc.startswith("Inspect ") and " — observed evidence: " in f.poc
        if (not f.poc or is_boilerplate_poc) and rule and rule.get("poc_template"):
            f.poc = registry._render_poc_template(
                str(rule["poc_template"]),
                location=f.affected_locations[0] if f.affected_locations else f.location,
                evidence=f.evidence,
            )
        elif not f.poc:
            f.poc = f"1. Inspect `{f.location}`.\n2. Verify observed evidence: {f.evidence}"

        if rule and rule.get("patching_recommendation") and (
            not f.patching_recommendation or f.patching_recommendation == rule.get("remediation")
        ):
            f.patching_recommendation = str(rule["patching_recommendation"])
        elif not f.patching_recommendation:
            f.patching_recommendation = f.remediation

        if not f.impact:
            f.impact = (
                str(rule["impact"])
                if rule and rule.get("impact")
                else f"Impacts {f.masvs_category} ({f.severity.value} risk)."
            )
        if not f.maswe_id and rule and rule.get("maswe_id"):
            f.maswe_id = str(rule["maswe_id"])
        if f.validation_status == "False Positive" or (f.lifecycle_status or "").lower() in {"false positive", "suppressed"}:
            f.verification_status = "False Positive"
        elif f.verification_status not in {"Static-only", "Dynamically Confirmed", "Manually Verified", "False Positive"}:
            if (f.phase or "").upper() in {"DAST", "API"} and f.validation_status == "Confirmed":
                f.verification_status = "Dynamically Confirmed"
            elif f.validation_status == "Confirmed":
                f.verification_status = "Manually Verified"
            else:
                f.verification_status = "Static-only"
        if not f.likelihood:
            f.likelihood = (
                str(rule["likelihood"])
                if rule and rule.get("likelihood")
                else ("High" if f.severity.value in {"Critical", "High"} else "Medium")
            )
        if not f.owasp_mobile_top10 and rule and rule.get("owasp_mobile_top10"):
            f.owasp_mobile_top10 = str(rule["owasp_mobile_top10"])
        if not f.compliance_tags and rule and rule.get("compliance_tags"):
            f.compliance_tags = list(rule["compliance_tags"])
        if not f.references and rule and rule.get("references"):
            f.references = list(rule["references"])
