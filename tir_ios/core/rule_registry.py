import json
from pathlib import Path
from typing import Dict, Any, Optional

from tir_ios.core.models import Finding, Severity


DEFAULT_SEVERITY_CVSS: Dict[Severity, float] = {
    Severity.CRITICAL: 9.1,
    Severity.HIGH: 7.5,
    Severity.MEDIUM: 5.3,
    Severity.LOW: 3.1,
    Severity.INFO: 0.0,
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

    def build_finding(
        self,
        rule_id: str,
        location: str,
        evidence: str,
        title_suffix: str = "",
        severity_override: Optional[Severity] = None,
        cvss_score_override: Optional[float] = None,
        affected_component: str = "",
        affected_version: str = "",
        affected_symbol: str = "",
        poc: str = "",
        validation_status: str = "Suspected",
        confidence: str = "Medium",
    ) -> Finding:
        if rule_id not in self.rules:
            raise KeyError(f"Unknown TIRiOS rule ID: {rule_id}")

        rule = self.rules[rule_id]
        title = f"{rule['title']} {title_suffix}".strip()
        base_severity = Severity(rule["severity"])
        severity = severity_override or base_severity
        if cvss_score_override is not None:
            cvss_score = float(cvss_score_override)
        elif severity_override is not None and severity_override != base_severity:
            cvss_score = DEFAULT_SEVERITY_CVSS[severity_override]
        else:
            cvss_score = float(rule["cvss_score"])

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
            cvss_vector=rule.get("cvss_vector", ""),
            description=rule.get("description", ""),
            affected_component=affected_component or location,
            affected_version=affected_version,
            affected_symbol=affected_symbol,
            poc=poc,
            cwe=rule.get("cwe", ""),
            validation_status=validation_status,
            confidence=confidence,
        )