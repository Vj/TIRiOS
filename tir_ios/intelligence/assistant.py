"""Intelligent Assessment Assistant & Attack Surface Mapper (M19 & Section 17)."""

import json
from typing import Any, Callable, Dict, List, Optional

from tir_ios.core.models import ScanReport
from tir_ios.evidence.evidence_manager import EvidenceManager


class IntelligentAssessmentAssistant:
    """
    M19: Deterministic offline analysis assistant (with optional external AI disabled
    by default). Never declares unverified findings as Confirmed and strictly grounds
    conclusions in observed findings and evidence.
    """

    def __init__(
        self,
        enable_external_ai: bool = False,
        provider_fn: Optional[Callable[[str], str]] = None,
    ):
        self.enable_external_ai = enable_external_ai
        self.provider_fn = provider_fn

    def analyze(self, report: ScanReport, previous_report: Optional[ScanReport] = None) -> Dict[str, Any]:
        findings = report.findings
        sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in findings:
            sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1

        attack_paths = self._derive_attack_paths(report)
        attack_surface = self.map_attack_surface(report)
        checklist = self.generate_checklist(report)

        summary_text = (
            f"Assessment of {report.app_name} ({report.bundle_id} v{report.bundle_version}) "
            f"identified {len(findings)} unique findings: "
            f"{sev_counts['Critical']} Critical, {sev_counts['High']} High, "
            f"{sev_counts['Medium']} Medium, {sev_counts['Low']} Low, and {sev_counts['Info']} Info."
        )

        posture_delta: Dict[str, Any] = {}
        if previous_report is not None:
            prev_fps = {f.fingerprint for f in previous_report.findings}
            curr_fps = {f.fingerprint for f in findings}
            posture_delta = {
                "previous_version": previous_report.bundle_version,
                "current_version": report.bundle_version,
                "resolved_count": len(prev_fps - curr_fps),
                "new_count": len(curr_fps - prev_fps),
                "persisting_count": len(prev_fps & curr_fps),
            }

        external_ai_used = False
        external_notes = ""
        if self.enable_external_ai and self.provider_fn is not None:
            sanitized_prompt = EvidenceManager.mask_sensitive(
                json.dumps(
                    {
                        "app_name": report.app_name,
                        "bundle_version": report.bundle_version,
                        "findings": [
                            {
                                "finding_id": f.finding_id,
                                "title": f.title,
                                "severity": f.severity.value,
                                "location": f.location,
                                "evidence": EvidenceManager.mask_sensitive(f.evidence),
                                "validation_status": f.validation_status,
                            }
                            for f in findings
                        ],
                    }
                )
            )
            external_notes = str(self.provider_fn(sanitized_prompt))
            external_ai_used = True

        return {
            "human_review_required": True,
            "external_ai_used": external_ai_used,
            "external_advisory_notes": external_notes,
            "executive_narrative": summary_text,
            "severity_distribution": sev_counts,
            "correlated_attack_paths": attack_paths,
            "attack_surface": attack_surface,
            "recommended_checklist": checklist,
            "posture_comparison": posture_delta,
        }

    @staticmethod
    def _derive_attack_paths(report: ScanReport) -> List[Dict[str, Any]]:
        by_id = {f.finding_id: f for f in report.findings}
        paths: List[Dict[str, Any]] = []

        if ("TIR-IOS-SAST-010" in by_id or "TIR-IOS-DAST-021" in by_id) and "TIR-IOS-DAST-020" in by_id:
            refs = [fid for fid in ("TIR-IOS-SAST-010", "TIR-IOS-DAST-021", "TIR-IOS-DAST-020") if fid in by_id]
            paths.append(
                {
                    "title": "Network Interception & Credential Exposure Chain",
                    "supporting_finding_ids": refs,
                    "validation_note": "Suspected unless runtime traffic confirmed; requires manual/proxy verification.",
                    "impact": "Relaxed ATS coupled with absent TLS pinning enables active MitM interception of session traffic.",
                }
            )

        if "TIR-IOS-SAST-020" in by_id and ("TIR-IOS-DAST-001" in by_id or "TIR-IOS-DAST-002" in by_id):
            refs = [fid for fid in ("TIR-IOS-SAST-020", "TIR-IOS-DAST-001", "TIR-IOS-DAST-002") if fid in by_id]
            paths.append(
                {
                    "title": "Client-Side Secret & Plaintext Storage Exposure Chain",
                    "supporting_finding_ids": refs,
                    "validation_note": "Grounded in static secret matches and runtime local storage/log observations.",
                    "impact": "Hardcoded credentials and unencrypted local storage expose backend APIs and user sessions.",
                }
            )

        if "TIR-IOS-SAST-015" in by_id and ("TIR-IOS-DAST-002" in by_id or "TIR-IOS-DAST-031" in by_id):
            refs = [fid for fid in ("TIR-IOS-SAST-015", "TIR-IOS-DAST-002", "TIR-IOS-DAST-031") if fid in by_id]
            paths.append(
                {
                    "title": "Non-Jailbroken Sandbox Extraction & Debugger Attachment Chain",
                    "supporting_finding_ids": refs,
                    "validation_note": "Debuggable entitlement (get-task-allow=true) permits container extraction over USB.",
                    "impact": "An attacker with physical USB access can extract plaintext sandbox artifacts without jailbreaking.",
                }
            )
        return paths

    @staticmethod
    def map_attack_surface(report: ScanReport) -> Dict[str, Any]:
        inv = report.inventory or {}
        return {
            "url_schemes": inv.get("url_schemes", []),
            "associated_domains": inv.get("associated_domains", []),
            "app_extensions": inv.get("app_extensions", []),
            "embedded_frameworks": [fw.get("name") for fw in inv.get("embedded_frameworks", [])],
            "declared_permissions": [p.get("permission_id") for p in report.permissions],
            "api_endpoints_count": len(report.attack_surface.get("api_endpoints", [])),
            "findings_locations": sorted({f.location for f in report.findings}),
        }

    @staticmethod
    def generate_checklist(report: ScanReport) -> List[str]:
        checklist = [
            "Verify release code-signing profile disables get-task-allow before App Store/Enterprise distribution.",
            "Confirm logout and session expiry purge Keychain items, SQLite caches, and URLSession cookies.",
        ]
        if any(f.phase == "API" or f.finding_id.startswith("TIR-IOS-DAST-02") for f in report.findings):
            checklist.append("Validate server-side object-level authorization (BOLA/IDOR) using two authorized test accounts.")
        if any(f.finding_id.startswith("TIR-IOS-DAST-01") for f in report.findings):
            checklist.append("Test WKWebView message handlers with untrusted origin payloads and verify biometric Keychain ACLs.")
        return checklist
