from dataclasses import dataclass, field, asdict
from enum import Enum
import hashlib
from typing import List, Dict, Any
import json


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


VALID_LIFECYCLE_STATUSES = (
    "Detected",
    "Under validation",
    "Confirmed",
    "Suspected",
    "False positive",
    "Accepted risk",
    "Suppressed",
    "Reported",
    "Remediation in progress",
    "Retest pending",
    "Fixed",
    "Reopened",
)

_STATUS_NORMALIZATION_MAP: Dict[str, str] = {
    **{s.lower(): s for s in VALID_LIFECYCLE_STATUSES},
    "open": "Detected",
    "false positive": "False positive",
    "partially fixed": "Retest pending",
}

_CONFIDENCE_SCORE_DEFAULTS: Dict[str, float] = {
    "High": 0.85,
    "Medium": 0.60,
    "Low": 0.35,
}

VALID_VERIFICATION_STATUSES = (
    "Static-only",
    "Dynamically Confirmed",
    "Manually Verified",
    "False Positive",
)


def _infer_verification_status(
    phase: str, validation_status: str, lifecycle_status: str, explicit: str = ""
) -> str:
    if explicit in VALID_VERIFICATION_STATUSES:
        return explicit
    val_low = (validation_status or "").strip().lower()
    life_low = (lifecycle_status or "").strip().lower()
    if val_low == "false positive" or life_low in {"false positive", "suppressed"}:
        return "False Positive"
    if (phase or "").upper() in {"DAST", "API"} and val_low == "confirmed":
        return "Dynamically Confirmed"
    if val_low == "confirmed":
        return "Manually Verified"
    return "Static-only"


def normalize_lifecycle_status(status: str) -> str:
    """Normalizes legacy or case-variant finding status names into the 12 canonical GAP-06 statuses."""
    cleaned = status.strip()
    mapped = _STATUS_NORMALIZATION_MAP.get(cleaned.lower())
    if not mapped:
        raise ValueError(
            f"Unsupported finding status '{status}'. Allowed: {', '.join(VALID_LIFECYCLE_STATUSES)}"
        )
    return mapped


@dataclass
class Finding:
    finding_id: str
    title: str
    severity: Severity
    cvss_score: float
    masvs_category: str
    mastg_test_id: str
    phase: str  # "SAST", "DAST", "API", "SUPPLY_CHAIN", "PRIVACY", "RETEST"
    location: str
    evidence: str
    remediation: str
    cvss_vector: str = ""
    cvss_version: str = "4.0"
    description: str = ""
    affected_component: str = ""
    affected_version: str = ""
    affected_symbol: str = ""
    affected_locations: List[str] = field(default_factory=list)
    occurrence_count: int = 1
    poc: str = ""
    patching_recommendation: str = ""
    impact: str = ""
    likelihood: str = ""
    cwe: str = ""
    maswe_id: str = ""
    owasp_mobile_top10: str = ""
    compliance_tags: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    detection_status: str = "Detected"
    validation_status: str = "Suspected"  # Confirmed / Suspected / Inconclusive / False Positive
    verification_status: str = ""  # Static-only / Dynamically Confirmed / Manually Verified / False Positive
    confidence: str = "Medium"  # High / Medium / Low
    confidence_score: float = 0.0
    exploitability: str = ""
    evidence_status: str = "Sufficient"
    retest_status: str = "Open"  # Open / Fixed / Partially Fixed / Reopened / Retest pending
    lifecycle_status: str = ""
    status_history: List[Dict[str, Any]] = field(default_factory=list)
    suppression_reason: str = ""
    suppression_expires_at: str = ""
    source_mapping: Dict[str, Any] = field(default_factory=dict)
    evidence_ids: List[str] = field(default_factory=list)
    testcase_id: str = ""
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.affected_component:
            self.affected_component = self.location
        if not self.affected_locations and self.location:
            self.affected_locations = [self.location]
        self.occurrence_count = max(1, int(self.occurrence_count or 1), len(self.affected_locations))
        if self.cvss_vector.startswith("CVSS:3.") and self.cvss_version == "4.0":
            self.cvss_version = "3.1"
        elif self.cvss_vector.startswith("CVSS:4."):
            self.cvss_version = "4.0"
        if not self.fingerprint:
            raw = f"{self.finding_id}|{self.location}|{self.title}".encode("utf-8")
            self.fingerprint = hashlib.sha256(raw).hexdigest()[:16]
        if self.confidence_score <= 0.0:
            self.confidence_score = _CONFIDENCE_SCORE_DEFAULTS.get(self.confidence, 0.5)
        if not self.lifecycle_status:
            if self.retest_status in {"Fixed", "Reopened", "Retest pending"}:
                self.lifecycle_status = self.retest_status
            elif self.validation_status in {"Confirmed", "False Positive", "False positive"}:
                self.lifecycle_status = normalize_lifecycle_status(self.validation_status)
            else:
                self.lifecycle_status = self.detection_status or "Detected"
        self.verification_status = _infer_verification_status(
            self.phase,
            self.validation_status,
            self.lifecycle_status,
            explicit=self.verification_status,
        )

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        vec = data.get("cvss_vector", "")
        inferred_ver = "3.1" if vec.startswith("CVSS:3.") else "4.0"
        return cls(
            finding_id=data["finding_id"],
            title=data["title"],
            severity=Severity(data["severity"]),
            cvss_score=float(data.get("cvss_score", 0.0)),
            masvs_category=data.get("masvs_category", ""),
            mastg_test_id=data.get("mastg_test_id", ""),
            phase=data.get("phase", "SAST"),
            location=data.get("location", ""),
            evidence=data.get("evidence", ""),
            remediation=data.get("remediation", ""),
            cvss_vector=vec,
            cvss_version=data.get("cvss_version", inferred_ver),
            description=data.get("description", ""),
            affected_component=data.get("affected_component", data.get("location", "")),
            affected_version=data.get("affected_version", ""),
            affected_symbol=data.get("affected_symbol", ""),
            affected_locations=list(data.get("affected_locations", [])),
            occurrence_count=int(data.get("occurrence_count", 1) or 1),
            poc=data.get("poc", ""),
            patching_recommendation=data.get("patching_recommendation", ""),
            impact=data.get("impact", ""),
            likelihood=data.get("likelihood", ""),
            cwe=data.get("cwe", ""),
            maswe_id=data.get("maswe_id", ""),
            owasp_mobile_top10=data.get("owasp_mobile_top10", ""),
            compliance_tags=list(data.get("compliance_tags", [])),
            references=list(data.get("references", [])),
            detection_status=data.get("detection_status", "Detected"),
            validation_status=data.get("validation_status", "Suspected"),
            verification_status=data.get("verification_status", ""),
            confidence=data.get("confidence", "Medium"),
            confidence_score=float(data.get("confidence_score", 0.0)),
            exploitability=data.get("exploitability", ""),
            evidence_status=data.get("evidence_status", "Sufficient"),
            retest_status=data.get("retest_status", "Open"),
            lifecycle_status=data.get("lifecycle_status", ""),
            status_history=list(data.get("status_history", [])),
            suppression_reason=data.get("suppression_reason", ""),
            suppression_expires_at=data.get("suppression_expires_at", ""),
            source_mapping=dict(data.get("source_mapping", {})),
            evidence_ids=list(data.get("evidence_ids", [])),
            testcase_id=data.get("testcase_id", ""),
            fingerprint=data.get("fingerprint", ""),
        )


@dataclass
class ScanReport:
    app_name: str
    bundle_id: str
    bundle_version: str
    min_os_version: str
    architectures: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    engagement_id: str = ""
    client_name: str = ""
    profile: str = "standard"
    app_sha256: str = ""
    build_number: str = ""
    target_os_version: str = ""
    team_id: str = ""
    inventory: Dict[str, Any] = field(default_factory=dict)
    permissions: List[Dict[str, Any]] = field(default_factory=list)
    sbom: Dict[str, Any] = field(default_factory=dict)
    testcase_results: List[Dict[str, Any]] = field(default_factory=list)
    evidence_items: List[Dict[str, Any]] = field(default_factory=list)
    attack_surface: Dict[str, Any] = field(default_factory=dict)
    execution_log: List[str] = field(default_factory=list)
    assessment_summary: Dict[str, Any] = field(default_factory=dict)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "metadata": {
                "tool_version": "1.0.0",
                "engagement_id": self.engagement_id,
                "client_name": self.client_name,
                "profile": self.profile,
                "app_name": self.app_name,
                "bundle_id": self.bundle_id,
                "bundle_version": self.bundle_version,
                "build_number": self.build_number,
                "min_os_version": self.min_os_version,
                "target_os_version": self.target_os_version,
                "app_sha256": self.app_sha256,
                "team_id": self.team_id,
                "architectures": self.architectures,
                "total_findings": len(self.findings),
            },
            "findings": [f.to_dict() for f in self.findings],
        }
        if self.inventory:
            payload["inventory"] = self.inventory
        if self.permissions:
            payload["permissions"] = self.permissions
        if self.sbom:
            payload["sbom"] = self.sbom
        if self.testcase_results:
            payload["testcase_results"] = self.testcase_results
        if self.evidence_items:
            payload["evidence_items"] = self.evidence_items
        if self.attack_surface:
            payload["attack_surface"] = self.attack_surface
        if self.execution_log:
            payload["execution_log"] = self.execution_log
        if self.assessment_summary:
            payload["assessment_summary"] = self.assessment_summary
        return payload

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)
