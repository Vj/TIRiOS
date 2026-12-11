import json
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple

from tir_ios.core.cvss4 import calculate_cvss4
from tir_ios.core.models import Finding, Severity


DEFAULT_SEVERITY_CVSS4_VECTORS: Dict[Severity, str] = {
    Severity.CRITICAL: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
    Severity.HIGH: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
    Severity.MEDIUM: "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
    Severity.LOW: "CVSS:4.0/AV:L/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    Severity.INFO: "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
}

DEFAULT_SEVERITY_CVSS: Dict[Severity, float] = {
    sev: calculate_cvss4(vec).score for sev, vec in DEFAULT_SEVERITY_CVSS4_VECTORS.items()
}


class RuleRegistry:
    _instance: Optional["RuleRegistry"] = None

    def __init__(self, registry_path: Optional[Path] = None):
        path = registry_path or (Path(__file__).resolve().parent.parent / "rules" / "masvs_registry.json")
        data = json.loads(path.read_text(encoding="utf-8"))
        self.metadata: Dict[str, Any] = data.get("standards", {})
        self.rules: Dict[str, Dict[str, Any]] = data.get("rules", {})
        self.custom_rules: Dict[str, Dict[str, Any]] = {}

    def register_custom_rules(self, rules_path: Path) -> int:
        """Loads team-specific YAML or JSON rules without modifying core masvs_registry.json."""
        from tir_ios.modules.api.yaml_loader import load_spec_file

        payload = load_spec_file(Path(rules_path))
        entries = payload.get("rules", payload)
        loaded = 0
        if isinstance(entries, dict):
            iterable = [{"rule_id": k, **(v or {})} for k, v in entries.items() if isinstance(v, dict)]
        elif isinstance(entries, list):
            iterable = [item for item in entries if isinstance(item, dict)]
        else:
            iterable = []
        for item in iterable:
            rid = str(item.get("rule_id") or item.get("id") or "").strip()
            if not rid or not item.get("title"):
                continue
            rule_obj = {
                "rule_id": rid,
                "phase": str(item.get("phase", "SAST")),
                "domain": str(item.get("domain", "Custom Team Rule")),
                "module": str(item.get("module", "source_scanner")),
                "title": str(item.get("title")),
                "severity": str(item.get("severity", "Medium")),
                "cvss_vector": str(item.get("cvss_vector") or ""),
                "cvss_score": float(item["cvss_score"]) if item.get("cvss_score") is not None else DEFAULT_SEVERITY_CVSS.get(Severity(str(item.get("severity", "Medium"))), 5.5),
                "masvs_category": str(item.get("masvs_category", "MASVS-CODE-4")),
                "mastg_test_id": str(item.get("mastg_test_id", "MASTG-TEST-0089")),
                "maswe_id": str(item.get("maswe_id", "")),
                "cwe": str(item.get("cwe", "")),
                "pattern": str(item.get("pattern", "")),
                "description": str(item.get("description", "")),
                "remediation": str(item.get("remediation", "Review custom rule hit.")),
                "patching_recommendation": str(item.get("patching_recommendation", "")),
                "poc_template": str(item.get("poc_template", "Inspect `{location}` for match: {evidence}")),
                "impact": str(item.get("impact", "")),
                "likelihood": str(item.get("likelihood", "Medium")),
                "owasp_mobile_top10": str(item.get("owasp_mobile_top10", "M7: Insufficient Binary Protections")),
                "compliance_tags": list(item.get("compliance_tags", ["OWASP MASVS v2.0"])),
                "references": list(item.get("references", [])),
                "license": str(item.get("license", "Internal-Proprietary")),
                "vulnerable_sample": str(item.get("vulnerable_sample", "")),
                "safe_sample": str(item.get("safe_sample", "")),
            }
            self.custom_rules[rid] = rule_obj
            self.rules[rid] = rule_obj
            loaded += 1
        return loaded

    @classmethod
    def validate_custom_rule_fixtures(cls, rules_path: Path) -> Dict[str, Any]:
        """Verifies rule-pack hygiene: regex validity and 1 vulnerable + 1 safe fixture assertion per rule."""
        import re
        from tir_ios.modules.api.yaml_loader import load_spec_file

        reg = cls()
        count = reg.register_custom_rules(Path(rules_path))
        failures: List[str] = []
        raw_payload = load_spec_file(Path(rules_path))
        for rid, rule in reg.custom_rules.items():
            pat = rule.get("pattern", "")
            vuln = rule.get("vulnerable_sample", "")
            safe = rule.get("safe_sample", "")
            if not pat:
                continue
            if not vuln or not safe:
                failures.append(f"{rid}: missing 'vulnerable_sample' or 'safe_sample' fixture")
                continue
            try:
                cre = re.compile(pat)
            except re.error as exc:
                failures.append(f"{rid}: invalid regex ({exc})")
                continue
            if not cre.search(vuln):
                failures.append(f"{rid}: pattern failed to match vulnerable_sample")
            if cre.search(safe):
                failures.append(f"{rid}: false positive — pattern matched safe_sample")
        lic = str(raw_payload.get("license") or "Unknown")
        return {"rules_loaded": count, "pack_license": lic, "valid": len(failures) == 0, "failures": failures}

    @classmethod
    def default(cls) -> "RuleRegistry":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @staticmethod
    def _render_poc_template(template: str, location: str, evidence: str) -> str:
        if not template:
            return ""
        return template.replace("{location}", location).replace("{evidence}", evidence)

    def _resolve_cvss(
        self,
        rule: Dict[str, Any],
        base_severity: Severity,
        severity: Severity,
        severity_override: Optional[Severity],
        cvss_score_override: Optional[float],
        cvss_vector_override: Optional[str],
    ) -> Tuple[float, str, str]:
        if cvss_vector_override:
            vec = cvss_vector_override.strip()
        elif severity_override is not None and severity_override != base_severity:
            vec = DEFAULT_SEVERITY_CVSS4_VECTORS[severity]
        else:
            vec = str(rule.get("cvss_vector") or "").strip() or DEFAULT_SEVERITY_CVSS4_VECTORS[severity]

        if vec.startswith("CVSS:4.0/"):
            computed = calculate_cvss4(vec)
            score = float(cvss_score_override) if cvss_score_override is not None else computed.score
            return score, vec, "4.0"

        if cvss_score_override is not None:
            score = float(cvss_score_override)
        elif severity_override is not None and severity_override != base_severity:
            score = DEFAULT_SEVERITY_CVSS[severity]
        else:
            raw_score = rule.get("cvss_score")
            score = float(raw_score) if raw_score is not None else DEFAULT_SEVERITY_CVSS[severity]
        return score, vec, ("3.1" if vec.startswith("CVSS:3.") else "4.0")

    def build_finding(
        self,
        rule_id: str,
        location: str,
        evidence: str,
        title_suffix: str = "",
        severity_override: Optional[Severity] = None,
        cvss_score_override: Optional[float] = None,
        cvss_vector_override: Optional[str] = None,
        affected_component: str = "",
        affected_version: str = "",
        affected_symbol: str = "",
        poc: str = "",
        patching_recommendation: str = "",
        validation_status: str = "Suspected",
        confidence: str = "Medium",
    ) -> Finding:
        if rule_id not in self.rules:
            raise KeyError(f"Unknown TIRiOS rule ID: {rule_id}")

        rule = self.rules[rule_id]
        title = f"{rule['title']} {title_suffix}".strip()
        base_severity = Severity(rule["severity"])
        severity = severity_override or base_severity
        cvss_score, cvss_vector, cvss_version = self._resolve_cvss(
            rule=rule,
            base_severity=base_severity,
            severity=severity,
            severity_override=severity_override,
            cvss_score_override=cvss_score_override,
            cvss_vector_override=cvss_vector_override,
        )

        resolved_poc = poc or self._render_poc_template(
            str(rule.get("poc_template", "")),
            location=location,
            evidence=evidence,
        )
        resolved_patch = patching_recommendation or str(
            rule.get("patching_recommendation", "") or rule["remediation"]
        )

        return Finding(
            finding_id=rule["rule_id"],
            title=title,
            severity=severity,
            cvss_score=cvss_score,
            masvs_category=rule["masvs_category"],
            mastg_test_id=rule["mastg_test_id"],
            phase=rule["phase"],
            location=location,
            evidence=evidence,
            remediation=rule["remediation"],
            cvss_vector=cvss_vector,
            cvss_version=cvss_version,
            description=rule.get("description", ""),
            affected_component=affected_component or location,
            affected_version=affected_version,
            affected_symbol=affected_symbol,
            poc=resolved_poc,
            patching_recommendation=resolved_patch,
            impact=str(rule.get("impact", "")),
            likelihood=str(rule.get("likelihood", "")),
            cwe=rule.get("cwe", ""),
            maswe_id=str(rule.get("maswe_id", "")),
            owasp_mobile_top10=str(rule.get("owasp_mobile_top10", "")),
            compliance_tags=list(rule.get("compliance_tags", [])),
            references=list(rule.get("references", [])),
            validation_status=validation_status,
            confidence=confidence,
        )