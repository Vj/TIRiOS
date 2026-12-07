"""Device & Jailbreak Security Context Assessor (M06)."""

from datetime import datetime, timezone
import hashlib
from typing import Any, Dict, List


class DeviceSecurityAssessor:
    """
    M06: Captures privacy-conscious device context and evaluates jailbreak/resilience
    posture without treating a jailbreak indicator alone as an application vulnerability.
    """

    def build_device_record(
        self,
        raw_device_summary: Dict[str, Any],
        jailbreak_status: str = "Unknown",
        detection_method: str = "Passive telemetry",
        environment: str = "Physical Device",
    ) -> Dict[str, Any]:
        raw_udid = str(raw_device_summary.get("udid", "unknown"))
        masked_id = (
            raw_udid
            if raw_udid.startswith("sha256:")
            else f"sha256:{hashlib.sha256(raw_udid.encode('utf-8')).hexdigest()[:12]}"
        )
        return {
            "device_model": raw_device_summary.get("product_type", "Unknown"),
            "device_name": raw_device_summary.get("device_name", "Unknown"),
            "ios_version": raw_device_summary.get("ios_version", "Unknown"),
            "build_number": raw_device_summary.get("build_version", "Unknown"),
            "privacy_device_id": masked_id,
            "jailbreak_status": jailbreak_status,
            "detection_method": detection_method,
            "testing_environment": environment,
            "assessed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    @staticmethod
    def assess_compromised_posture(findings: List[Dict[str, Any]], jailbroken: bool) -> Dict[str, Any]:
        """Explains actual application impact under jailbroken vs standard conditions."""
        resilience_gaps = [f for f in findings if f.get("finding_id") in {"TIR-IOS-DAST-030", "TIR-IOS-DAST-031"}]
        storage_leaks = [f for f in findings if f.get("finding_id") in {"TIR-IOS-DAST-002", "TIR-IOS-DAST-004"}]
        return {
            "jailbroken_environment": jailbroken,
            "resilience_gaps_count": len(resilience_gaps),
            "exposed_storage_count": len(storage_leaks),
            "note": (
                "Device jailbreak status alone is an environmental context, not an application defect. "
                "Impact arises where sensitive Keychain/sandbox data or missing server-side attestation "
                "can be abused on compromised devices."
            ),
        }
