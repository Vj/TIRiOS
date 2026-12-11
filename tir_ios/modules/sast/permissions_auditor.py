from __future__ import annotations

from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from tir_ios.core.ipa_extractor import safe_plist_loads
from tir_ios.core.models import Finding, Severity
from tir_ios.core.rule_registry import RuleRegistry


PERMISSION_CATALOG: Dict[str, Dict[str, str]] = {
    "NSCameraUsageDescription": {
        "name": "Camera",
        "impact": "Allows video/photo capture; risk of silent capture if invoked unexpectedly.",
        "risk": "Medium",
        "recommendation": "Verify camera access is triggered strictly by explicit user action.",
    },
    "NSMicrophoneUsageDescription": {
        "name": "Microphone",
        "impact": "Allows audio recording and ambient eavesdropping while active.",
        "risk": "High",
        "recommendation": "Restrict microphone usage to active user-initiated recording flows.",
    },
    "NSLocationAlwaysAndWhenInUseUsageDescription": {
        "name": "Background Location (Always)",
        "impact": "Enables continuous background geolocation tracking.",
        "risk": "High",
        "recommendation": "Downgrade to NSLocationWhenInUseUsageDescription unless continuous background tracking is core.",
    },
    "NSLocationWhenInUseUsageDescription": {
        "name": "Location (When In Use)",
        "impact": "Reveals precise/approximate user location during foreground use.",
        "risk": "Medium",
        "recommendation": "Prefer reduced accuracy where precise coordinates are unnecessary.",
    },
    "NSContactsUsageDescription": {
        "name": "Contacts",
        "impact": "Exposes full address book PII (names, phones, emails).",
        "risk": "High",
        "recommendation": "Use CNContactPickerViewController to avoid requesting full Contacts access.",
    },
    "NSPhotoLibraryUsageDescription": {
        "name": "Photo Library",
        "impact": "Grants read access to user photos and embedded EXIF metadata.",
        "risk": "Medium",
        "recommendation": "Use PHPickerViewController so no broad Photo Library permission is needed.",
    },
    "NSFaceIDUsageDescription": {
        "name": "Face ID Biometrics",
        "impact": "Gates biometric authentication prompts.",
        "risk": "Low",
        "recommendation": "Pair Face ID with Keychain SecAccessControl flags.",
    },
    "NSBluetoothAlwaysUsageDescription": {
        "name": "Bluetooth",
        "impact": "Allows BLE scanning/pairing which can leak nearby device proximity.",
        "risk": "Medium",
        "recommendation": "Limit BLE scanning and validate peripheral data.",
    },
    "NSLocalNetworkUsageDescription": {
        "name": "Local Network",
        "impact": "Allows LAN device discovery (mDNS/Bonjour) and local subnet probing.",
        "risk": "Medium",
        "recommendation": "Declare explicit NSBonjourServices and verify LAN discovery necessity.",
    },
    "NSCalendarsUsageDescription": {
        "name": "Calendars",
        "impact": "Exposes user schedule and event invitee PII.",
        "risk": "Medium",
        "recommendation": "Request write-only calendar access where full read access is unnecessary.",
    },
    "NSRemindersUsageDescription": {
        "name": "Reminders",
        "impact": "Exposes user task lists and reminder notes.",
        "risk": "Low",
        "recommendation": "Confirm reminder access maps to an active user feature.",
    },
    "NSUserTrackingUsageDescription": {
        "name": "App Tracking Transparency (IDFA)",
        "impact": "Enables cross-app user tracking and advertising attribution.",
        "risk": "Medium",
        "recommendation": "Remove tracking SDKs if cross-app advertising attribution is not required.",
    },
}

TRACKING_SDK_KEYWORDS = (
    "FBSDK",
    "Facebook",
    "AppsFlyer",
    "Adjust",
    "Branch",
    "Flurry",
    "GoogleMobileAds",
    "AppLovin",
    "Mixpanel",
    "Amplitude",
    "FirebaseAnalytics",
)


@dataclass
class PermissionRecord:
    permission_id: str
    friendly_name: str
    declared_purpose: str
    declaration_status: str  # Declared / Runtime-Observed / Declared & Observed
    appears_necessary: str   # Needs Review / Justified / Questionable
    related_component: str
    security_privacy_impact: str
    recommendation: str
    risk_level: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class PermissionsPrivacyAuditor:
    """
    M03: Assesses declared Info.plist privacy permissions, background modes,
    runtime permission indicators, and embedded tracking/analytics SDKs.
    """

    def __init__(
        self,
        app_dir: Optional[Path],
        info_plist: Dict[str, Any],
        frameworks: Optional[List[Dict[str, str]]] = None,
        observed_runtime_permissions: Optional[List[str]] = None,
        registry: RuleRegistry | None = None,
        main_binary_path: Optional[Path] = None,
    ):
        self.app_dir = Path(app_dir) if app_dir else None
        self.info_plist = info_plist
        self.frameworks = frameworks or []
        self.observed_runtime_permissions = set(observed_runtime_permissions or [])
        self.registry = registry or RuleRegistry.default()
        self.main_binary_path = Path(main_binary_path) if main_binary_path else None

    def build_inventory(self) -> List[PermissionRecord]:
        records: List[PermissionRecord] = []
        component = f"Payload/{self.app_dir.name}/Info.plist" if self.app_dir else "Info.plist"

        for key, meta in PERMISSION_CATALOG.items():
            declared = key in self.info_plist
            observed = key in self.observed_runtime_permissions or meta["name"] in self.observed_runtime_permissions
            if not declared and not observed:
                continue

            if declared and observed:
                status = "Declared & Runtime-Observed"
                necessity = "Justified (Observed in Runtime)"
            elif declared:
                status = "Declared in Info.plist (Not Observed at Runtime)"
                necessity = "Review Necessity"
            else:
                status = "Observed at Runtime Only"
                necessity = "Verify Info.plist Declaration"

            purpose = str(self.info_plist.get(key, "N/A"))
            if declared and len(purpose.strip()) < 10:
                necessity = "Questionable (Vague Purpose String)"

            records.append(
                PermissionRecord(
                    permission_id=key,
                    friendly_name=meta["name"],
                    declared_purpose=purpose,
                    declaration_status=status,
                    appears_necessary=necessity,
                    related_component=component,
                    security_privacy_impact=meta["impact"],
                    recommendation=meta["recommendation"],
                    risk_level=meta["risk"],
                )
            )

        bg_modes = self.info_plist.get("UIBackgroundModes", [])
        if isinstance(bg_modes, list) and bg_modes:
            records.append(
                PermissionRecord(
                    permission_id="UIBackgroundModes",
                    friendly_name="Background Execution Capabilities",
                    declared_purpose=", ".join(str(m) for m in bg_modes),
                    declaration_status="Declared in Info.plist",
                    appears_necessary="Review Necessity",
                    related_component=component,
                    security_privacy_impact="Allows continued background execution (location, fetch, audio, VoIP).",
                    recommendation="Restrict UIBackgroundModes strictly to required background services.",
                    risk_level="Low",
                )
            )

        return records

    def run_all(self) -> List[Finding]:
        findings: List[Finding] = []
        records = self.build_inventory()
        high_impact = [r for r in records if r.risk_level == "High" or r.permission_id == "NSUserTrackingUsageDescription"]

        if high_impact:
            summary = "; ".join(f"{r.permission_id} ({r.declaration_status})" for r in high_impact)
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-PRIV-001",
                    location=high_impact[0].related_component,
                    evidence=f"High-impact privacy/tracking permissions: {summary}",
                    severity_override=Severity.LOW,
                )
            )

        vague_records = [r for r in records if "Vague Purpose String" in r.appears_necessary]
        if vague_records:
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-PRIV-001",
                    location=vague_records[0].related_component,
                    evidence="Short/vague Info.plist usage descriptions (< 10 chars): "
                    + "; ".join(f"{r.permission_id}='{r.declared_purpose}'" for r in vague_records),
                    title_suffix="(Vague Usage Description)",
                    severity_override=Severity.LOW,
                )
            )

        detected_trackers = [
            fw["name"]
            for fw in self.frameworks
            if any(kw.lower() in fw.get("name", "").lower() for kw in TRACKING_SDK_KEYWORDS)
        ]
        if detected_trackers:
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-PRIV-002",
                    location="Payload/Frameworks",
                    evidence=f"Detected analytics/advertising SDKs: {', '.join(sorted(set(detected_trackers)))}",
                )
            )

        findings.extend(self.audit_privacy_manifests())
        if self.main_binary_path is not None and self.main_binary_path.is_file():
            coverage = self.audit_missing_privacy_manifests(self.app_dir, macho_path=self.main_binary_path)
            missing_apis = coverage.get("missing_required_reason_categories", [])
            if missing_apis:
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-SAST-036",
                        location=f"Payload/{self.app_dir.name}/PrivacyInfo.xcprivacy",
                        evidence=(
                            "Binary references Apple Required Reason API category/categories omitted from "
                            f"PrivacyInfo.xcprivacy: {', '.join(missing_apis)}"
                        ),
                        title_suffix="(Missing Required Reason API Declaration)",
                        severity_override=Severity.LOW,
                    )
                )

        return findings

    @staticmethod
    def parse_privacy_manifests(app_dir: Path) -> List[Dict[str, Any]]:
        """Parses all PrivacyInfo.xcprivacy manifests across an extracted .app bundle."""
        results: List[Dict[str, Any]] = []
        root = Path(app_dir)
        for mpath in sorted(root.rglob("PrivacyInfo.xcprivacy")):
            try:
                data = safe_plist_loads(mpath.read_bytes(), "PrivacyInfo.xcprivacy")
            except Exception:
                continue
            results.append(
                {
                    "manifest_path": mpath.relative_to(root).as_posix(),
                    "tracking_enabled": bool(data.get("NSPrivacyTracking", False)),
                    "tracking_domains": data.get("NSPrivacyTrackingDomains", []),
                    "collected_data_types": data.get("NSPrivacyCollectedDataTypes", []),
                    "accessed_api_types": data.get("NSPrivacyAccessedAPITypes", []),
                }
            )
        return results

    @staticmethod
    def _detect_required_reason_api_usage(macho_path: Path) -> List[str]:
        """Inspects Mach-O imports and __cstring tokens for Apple Required Reason API categories."""
        categories: List[str] = []
        try:
            import lief

            fat = lief.MachO.parse(str(macho_path))
        except Exception:
            return categories
        if not fat:
            return categories

        tokens: set[str] = set()
        for binary in fat:
            tokens.update(getattr(sym, "name", "") or "" for sym in getattr(binary, "imported_symbols", []))
            for sec in getattr(binary, "sections", []):
                if getattr(sec, "name", "") == "__cstring":
                    for chunk in bytes(getattr(sec, "content", b"")).split(b"\x00"):
                        if len(chunk) >= 4:
                            tokens.add(chunk.decode("utf-8", errors="ignore"))
        joined = "\n".join(tokens)
        cat_markers = {
            "NSPrivacyAccessedAPICategoryUserDefaults": ("NSUserDefaults", "CFPreferences"),
            "NSPrivacyAccessedAPICategoryFileTimestamp": ("NSURLCreationDateKey", "NSFileModificationDate", "_stat"),
            "NSPrivacyAccessedAPICategorySystemBootTime": ("systemUptime", "kern.boottime"),
            "NSPrivacyAccessedAPICategoryDiskSpace": ("volumeAvailableCapacityKey", "NSFileSystemFreeSize", "_statfs"),
        }
        for cat, needles in cat_markers.items():
            if any(n in joined for n in needles):
                categories.append(cat)
        return sorted(categories)

    @staticmethod
    def audit_missing_privacy_manifests(app_dir: Path, macho_path: Optional[Path] = None) -> Dict[str, Any]:
        """Audits main bundle, embedded frameworks, and Mach-O Required Reason API coverage."""
        root = Path(app_dir)
        manifests = PermissionsPrivacyAuditor.parse_privacy_manifests(root)
        app_has_manifest = (root / "PrivacyInfo.xcprivacy").is_file()
        missing_frameworks: List[str] = []
        present_frameworks: List[str] = []

        fw_dir = root / "Frameworks"
        if fw_dir.is_dir():
            for fw in sorted(fw_dir.iterdir()):
                if fw.suffix == ".framework" and fw.is_dir():
                    if (fw / "PrivacyInfo.xcprivacy").is_file():
                        present_frameworks.append(fw.name)
                    else:
                        missing_frameworks.append(fw.name)

        required_reason_apis = sorted(
            {
                str(entry.get("NSPrivacyAccessedAPIType", ""))
                for m in manifests
                for entry in (m.get("accessed_api_types") or [])
                if isinstance(entry, dict) and entry.get("NSPrivacyAccessedAPIType")
            }
        )
        detected_api_usage: List[str] = []
        missing_required_reason: List[str] = []
        if macho_path is not None and Path(macho_path).is_file():
            detected_api_usage = PermissionsPrivacyAuditor._detect_required_reason_api_usage(Path(macho_path))
            declared_set = set(required_reason_apis)
            missing_required_reason = [c for c in detected_api_usage if c not in declared_set]

        return {
            "app_has_privacy_manifest": app_has_manifest,
            "manifests_count": len(manifests),
            "manifests": manifests,
            "present_frameworks": present_frameworks,
            "missing_manifest_frameworks": missing_frameworks,
            "required_reason_apis_declared": required_reason_apis,
            "detected_required_reason_api_usage": detected_api_usage,
            "missing_required_reason_categories": missing_required_reason,
        }

    def audit_privacy_manifests(self) -> List[Finding]:
        """Audits iOS 17+ PrivacyInfo.xcprivacy manifests in app bundle and embedded frameworks."""
        findings: List[Finding] = []
        if not self.app_dir or not self.app_dir.is_dir():
            return findings

        manifests: List[Path] = []
        app_manifest = self.app_dir / "PrivacyInfo.xcprivacy"
        if app_manifest.is_file():
            manifests.append(app_manifest)
        fw_dir = self.app_dir / "Frameworks"
        if fw_dir.is_dir():
            manifests.extend(sorted(fw_dir.glob("*.framework/PrivacyInfo.xcprivacy")))

        for mpath in manifests:
            try:
                data = safe_plist_loads(mpath.read_bytes(), "PrivacyInfo.xcprivacy")
            except Exception:
                continue
            rel = f"Payload/{self.app_dir.name}/{mpath.relative_to(self.app_dir).as_posix()}"
            if data.get("NSPrivacyTracking") is True and "NSUserTrackingUsageDescription" not in self.info_plist:
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-PRIV-001",
                        location=rel,
                        evidence="PrivacyInfo.xcprivacy declares NSPrivacyTracking=true without NSUserTrackingUsageDescription in Info.plist.",
                        title_suffix="(Tracking Without ATT Prompt)",
                        severity_override=Severity.MEDIUM,
                    )
                )
            domains = data.get("NSPrivacyTrackingDomains", [])
            if isinstance(domains, list) and domains:
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-PRIV-002",
                        location=rel,
                        evidence=f"PrivacyInfo.xcprivacy declares tracking domains: {', '.join(str(d) for d in domains[:10])}",
                    )
                )

        if self.main_binary_path is not None and self.main_binary_path.is_file():
            coverage = self.audit_missing_privacy_manifests(self.app_dir, macho_path=self.main_binary_path)
            missing_apis = coverage.get("missing_required_reason_categories", [])
            if missing_apis:
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-SAST-036",
                        location=f"Payload/{self.app_dir.name}/PrivacyInfo.xcprivacy",
                        evidence=(
                            "Binary references Apple Required Reason API category/categories omitted from "
                            f"PrivacyInfo.xcprivacy: {', '.join(missing_apis)}"
                        ),
                        title_suffix="(Missing Required Reason API Declaration)",
                        severity_override=Severity.LOW,
                    )
                )

        return findings
