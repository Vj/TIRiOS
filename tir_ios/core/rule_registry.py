import json
from pathlib import Path
from typing import Dict, Any, Optional, Tuple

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
            vec = str(rule.get("cvss_vector", "")).strip()

        if vec.startswith("CVSS:4.0/"):
            computed = calculate_cvss4(vec)
            score = float(cvss_score_override) if cvss_score_override is not None else computed.score
            return score, vec, "4.0"

        if cvss_score_override is not None:
            score = float(cvss_score_override)
        elif severity_override is not None and severity_override != base_severity:
            score = DEFAULT_SEVERITY_CVSS[severity]
        else:
            score = float(rule.get("cvss_score", DEFAULT_SEVERITY_CVSS[severity]))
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
            cwe=rule.get("cwe", ""),
            validation_status=validation_status,
            confidence=confidence,
        )