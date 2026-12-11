from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Dict, Any, List, Optional
import lief

from tir_ios.core.ipa_extractor import safe_plist_loads
from tir_ios.core.models import Finding, Severity
from tir_ios.core.rule_registry import RuleRegistry


SENSITIVE_PERMISSIONS = {
    "NSCameraUsageDescription": "Camera",
    "NSMicrophoneUsageDescription": "Microphone",
    "NSLocationAlwaysAndWhenInUseUsageDescription": "Background Location (Always)",
    "NSLocationWhenInUseUsageDescription": "Location (When In Use)",
    "NSContactsUsageDescription": "Contacts",
    "NSPhotoLibraryUsageDescription": "Photo Library",
    "NSFaceIDUsageDescription": "Face ID Biometrics",
    "NSBluetoothAlwaysUsageDescription": "Bluetooth",
}


class PlistAuditor:
    def __init__(
        self,
        app_dir: Path,
        info_plist: Dict[str, Any],
        main_binary_path: Path,
        registry: RuleRegistry | None = None,
    ):
        self.app_dir = Path(app_dir)
        self.info_plist = info_plist
        self.main_binary_path = Path(main_binary_path)
        self.registry = registry or RuleRegistry.default()
        self.location = f"Payload/{self.app_dir.name}/Info.plist"

    def run_all(self) -> List[Finding]:
        findings: List[Finding] = []
        findings.extend(self._audit_ats())
        findings.extend(self._audit_trustkit())
        findings.extend(self._audit_url_schemes())
        findings.extend(self._audit_permissions())
        findings.extend(self._audit_entitlements())
        findings.extend(self._audit_deployment_target())
        findings.extend(self._audit_file_sharing_and_extensions())
        return findings

    def _audit_trustkit(self) -> List[Finding]:
        """Audits TrustKit (`TSKConfiguration`) SPKI pinning, expiration, backup pins, and ATS contradictions."""
        results: List[Finding] = []
        tsk = self.info_plist.get("TSKConfiguration")
        if not isinstance(tsk, dict):
            return results
        pinned_domains = tsk.get("TSKPinnedDomains")
        if not isinstance(pinned_domains, dict):
            return results

        ats = self.info_plist.get("NSAppTransportSecurity")
        ats_global_off = isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads") is True

        for domain, cfg in pinned_domains.items():
            if not isinstance(cfg, dict):
                continue
            loc = f"{self.location} -> TSKConfiguration -> {domain}"
            hashes = cfg.get("TSKPublicKeyHashes") or []
            pin_count = len(hashes) if isinstance(hashes, list) else 0
            if pin_count < 2:
                results.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-SAST-012",
                        location=loc,
                        evidence=f"TrustKit TSKPinnedDomains configures {pin_count} pin(s) for '{domain}' (recommend >= 2 backup pins).",
                        title_suffix=f"(TrustKit Missing Backup Pin for '{domain}')",
                        severity_override=Severity.LOW,
                    )
                )
            if cfg.get("TSKEnforcePinning") is False or ats_global_off:
                results.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-SAST-012",
                        location=loc,
                        evidence=f"TrustKit pinning weakened or contradicted ATS policy (TSKEnforcePinning={cfg.get('TSKEnforcePinning')}, NSAllowsArbitraryLoads={ats_global_off}).",
                        title_suffix=f"(TrustKit Pinning Disabled/Contradicted for '{domain}')",
                        severity_override=Severity.MEDIUM,
                    )
                )
            raw_exp = cfg.get("TSKExpirationDate")
            if raw_exp:
                try:
                    exp_dt = datetime.fromisoformat(str(raw_exp).strip().replace("Z", "+00:00"))
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                    if exp_dt < datetime.now(timezone.utc):
                        results.append(
                            self.registry.build_finding(
                                rule_id="TIR-IOS-SAST-012",
                                location=loc,
                                evidence=f"TrustKit TSKExpirationDate ({raw_exp}) is expired for '{domain}'.",
                                title_suffix=f"(Expired TrustKit Pin for '{domain}')",
                                severity_override=Severity.MEDIUM,
                            )
                        )
                except ValueError:
                    pass
        return results

    def _audit_deployment_target(self) -> List[Finding]:
        raw_min = str(self.info_plist.get("MinimumOSVersion") or "").strip()
        if not raw_min:
            return []
        m = re.match(r"^(\d+)", raw_min)
        if not m:
            return []
        major = int(m.group(1))
        if major < 14:
            return [
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-032",
                    location=f"{self.location} -> MinimumOSVersion",
                    evidence=(
                        f"MinimumOSVersion={raw_min} targets legacy iOS (< 14.0), retaining weaker platform "
                        "privacy/sandbox defaults and older SDK surfaces."
                    ),
                    title_suffix=f"(Legacy MinimumOSVersion iOS {raw_min})",
                    severity_override=Severity.LOW,
                )
            ]
        return []

    def _audit_ats(self) -> List[Finding]:
        return self._audit_ats_dict(self.info_plist.get("NSAppTransportSecurity"), self.location)

    def _audit_ats_dict(self, ats: Any, plist_location: str) -> List[Finding]:
        results: List[Finding] = []
        if not isinstance(ats, dict):
            return results

        if ats.get("NSAllowsArbitraryLoads") is True:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-010",
                    location=f"{plist_location} -> NSAppTransportSecurity",
                    evidence="NSAllowsArbitraryLoads = true (permits cleartext HTTP connections to any domain).",
                )
            )

        if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-011",
                    location=f"{plist_location} -> NSAppTransportSecurity",
                    evidence="NSAllowsArbitraryLoadsInWebContent = true.",
                )
            )

        if ats.get("NSAllowsLocalNetworking") is True:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-012",
                    location=f"{plist_location} -> NSAppTransportSecurity -> NSAllowsLocalNetworking",
                    evidence="NSAllowsLocalNetworking = true (permits cleartext HTTP connections to local-network hosts).",
                    title_suffix="for 'NSAllowsLocalNetworking'",
                )
            )

        pinned_domains = ats.get("NSPinnedDomains", {})
        if isinstance(pinned_domains, dict):
            for domain, cfg in pinned_domains.items():
                if not isinstance(cfg, dict):
                    continue
                ca_pins = cfg.get("NSPinnedCAIdentities") or []
                leaf_pins = cfg.get("NSPinnedLeafIdentities") or []
                total_pins = (len(ca_pins) if isinstance(ca_pins, list) else 0) + (
                    len(leaf_pins) if isinstance(leaf_pins, list) else 0
                )
                if total_pins < 2:
                    results.append(
                        self.registry.build_finding(
                            rule_id="TIR-IOS-SAST-012",
                            location=f"{plist_location} -> NSPinnedDomains -> {domain}",
                            evidence=f"NSPinnedDomains configures {total_pins} SPKI pin(s) for '{domain}' (recommend >= 2 with backup rotation pin).",
                            title_suffix=f"(Single/Missing Backup Pin for '{domain}')",
                            severity_override=Severity.LOW,
                        )
                    )

        exception_domains = ats.get("NSExceptionDomains", {})
        if isinstance(exception_domains, dict):
            for domain, cfg in exception_domains.items():
                if not isinstance(cfg, dict):
                    continue
                insecure_flags = []
                if cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True or cfg.get("NSTemporaryExceptionAllowsInsecureHTTPLoads") is True:
                    insecure_flags.append("NSExceptionAllowsInsecureHTTPLoads=true")
                if cfg.get("NSExceptionRequiresForwardSecrecy") is False or cfg.get("NSTemporaryExceptionRequiresForwardSecrecy") is False:
                    insecure_flags.append("NSExceptionRequiresForwardSecrecy=false")
                min_tls = cfg.get("NSExceptionMinimumTLSVersion") or cfg.get("NSTemporaryExceptionMinimumTLSVersion") or ""
                if min_tls in {"TLSv1.0", "TLSv1.1"}:
                    insecure_flags.append(f"NSExceptionMinimumTLSVersion={min_tls}")

                if insecure_flags:
                    results.append(
                        self.registry.build_finding(
                            rule_id="TIR-IOS-SAST-012",
                            location=f"{plist_location} -> NSExceptionDomains -> {domain}",
                            evidence=", ".join(insecure_flags),
                            title_suffix=f"for '{domain}'",
                        )
                    )

        return results

    def _audit_url_schemes(self) -> List[Finding]:
        results: List[Finding] = []
        url_types = self.info_plist.get("CFBundleURLTypes", [])
        if not isinstance(url_types, list):
            return results
        schemes: List[str] = []

        for entry in url_types:
            if isinstance(entry, dict):
                entry_schemes = entry.get("CFBundleURLSchemes")
                if isinstance(entry_schemes, list):
                    schemes.extend(str(s) for s in entry_schemes if s)

        if schemes:
            entitlements = self._extract_entitlements_dict()
            assoc_domains = entitlements.get("com.apple.developer.associated-domains", [])
            has_applinks = isinstance(assoc_domains, list) and any(
                str(d).lower().startswith("applinks:") for d in assoc_domains
            )
            scheme_note = (
                ""
                if has_applinks
                else " (No applinks: Universal Link domain configured — elevated scheme hijacking risk)"
            )
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-013",
                    location=f"{self.location} -> CFBundleURLTypes",
                    evidence=f"Registered schemes: {', '.join(schemes)}{scheme_note}",
                )
            )

        queried = self.info_plist.get("LSApplicationQueriesSchemes", [])
        if isinstance(queried, list) and queried:
            q_str = ", ".join(str(s) for s in queried)
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-013",
                    location=f"{self.location} -> LSApplicationQueriesSchemes",
                    evidence=f"App queries external URL schemes (IPC / installed-app discovery): {q_str}",
                    title_suffix="(LSApplicationQueriesSchemes)",
                )
            )
        return results

    def _audit_permissions(self) -> List[Finding]:
        results: List[Finding] = []
        declared = [
            f"{label} ({key})"
            for key, label in SENSITIVE_PERMISSIONS.items()
            if key in self.info_plist
        ]
        if declared:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-014",
                    location=self.location,
                    evidence="Declared permissions: " + ", ".join(declared),
                )
            )
        return results

    def _audit_entitlements(self) -> List[Finding]:
        results: List[Finding] = []
        results.extend(self._audit_entitlements_dict(self._extract_entitlements_dict(), f"Payload/{self.app_dir.name}/embedded.mobileprovision (Entitlements)"))
        results.extend(self._audit_mobileprovision(self.app_dir / "embedded.mobileprovision", f"Payload/{self.app_dir.name}/embedded.mobileprovision"))
        return results

    def _audit_entitlements_dict(self, entitlements: Dict[str, Any], ent_location: str) -> List[Finding]:
        results: List[Finding] = []
        if not entitlements:
            return results

        if entitlements.get("get-task-allow") is True:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-015",
                    location=ent_location,
                    evidence="get-task-allow = true (allows debugger attachment and container inspection on non-jailbroken devices).",
                )
            )

        risky_entitlements: List[str] = []
        keychain_groups = entitlements.get("keychain-access-groups", [])
        if isinstance(keychain_groups, list) and any("*" in str(g) for g in keychain_groups):
            risky_entitlements.append("keychain-access-groups contains wildcard (*)")
        assoc_domains = entitlements.get("com.apple.developer.associated-domains", [])
        if isinstance(assoc_domains, list) and any("*" in str(d) for d in assoc_domains):
            risky_entitlements.append("associated-domains contains wildcard (*)")
        if entitlements.get("aps-environment") == "development":
            risky_entitlements.append("aps-environment=development")
        default_dp = entitlements.get("com.apple.developer.default-data-protection")
        if default_dp == "NSFileProtectionNone":
            risky_entitlements.append("com.apple.developer.default-data-protection=NSFileProtectionNone")
        if risky_entitlements:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-032",
                    location=ent_location,
                    evidence="; ".join(risky_entitlements),
                )
            )

        app_groups = entitlements.get("com.apple.security.application-groups", [])
        if isinstance(app_groups, list) and app_groups:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-033",
                    location=ent_location,
                    evidence=f"Shared App Groups configured: {', '.join(str(g) for g in app_groups)}",
                )
            )
        return results

    def _audit_mobileprovision(self, prov_path: Path, prov_location: str) -> List[Finding]:
        results: List[Finding] = []
        prov = self._load_mobileprovision_plist(prov_path)
        if not prov:
            return results

        if prov.get("ProvisionsAllDevices") is True:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-032",
                    location=prov_location,
                    evidence="Enterprise provisioning profile enabled (ProvisionsAllDevices=true; permits arbitrary enterprise sideloading outside App Store controls).",
                    title_suffix="(Enterprise Distribution Profile)",
                    severity_override=Severity.MEDIUM,
                )
            )

        devices = prov.get("ProvisionedDevices", [])
        if isinstance(devices, list) and devices:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-032",
                    location=prov_location,
                    evidence=f"Ad-Hoc / Development provisioning profile embeds {len(devices)} provisioned device UDID(s).",
                    title_suffix="(Ad-Hoc Provisioned Devices List)",
                    severity_override=Severity.LOW,
                )
            )

        raw_exp = prov.get("ExpirationDate")
        if raw_exp:
            exp_dt: Optional[datetime] = None
            if isinstance(raw_exp, datetime):
                exp_dt = raw_exp if raw_exp.tzinfo else raw_exp.replace(tzinfo=timezone.utc)
            else:
                try:
                    exp_dt = datetime.fromisoformat(str(raw_exp).strip().replace("Z", "+00:00"))
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                except ValueError:
                    exp_dt = None
            if exp_dt and exp_dt < datetime.now(timezone.utc):
                results.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-SAST-032",
                        location=prov_location,
                        evidence=f"Provisioning profile expired on {exp_dt.date().isoformat()}.",
                        title_suffix="(Expired Provisioning Profile)",
                        severity_override=Severity.LOW,
                    )
                )
        return results

    def _audit_file_sharing_and_extensions(self) -> List[Finding]:
        results: List[Finding] = []
        if self.info_plist.get("UIFileSharingEnabled") is True or self.info_plist.get("LSSupportsOpeningDocumentsInPlace") is True:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-034",
                    location=self.location,
                    evidence=(
                        f"UIFileSharingEnabled={self.info_plist.get('UIFileSharingEnabled')}, "
                        f"LSSupportsOpeningDocumentsInPlace={self.info_plist.get('LSSupportsOpeningDocumentsInPlace')}"
                    ),
                )
            )

        nested_targets: List[tuple[Path, str]] = []
        plugins_dir = self.app_dir / "PlugIns"
        if plugins_dir.is_dir():
            appex_names = sorted(p.name for p in plugins_dir.glob("*.appex"))
            if appex_names:
                results.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-SAST-033",
                        location=f"Payload/{self.app_dir.name}/PlugIns",
                        evidence=f"Bundled app extensions (.appex): {', '.join(appex_names)}",
                    )
                )
            nested_targets.extend((p, f"Payload/{self.app_dir.name}/PlugIns/{p.name}") for p in sorted(plugins_dir.glob("*.appex")))

        watch_dir = self.app_dir / "Watch"
        if watch_dir.is_dir():
            watch_names = sorted(p.name for p in watch_dir.glob("*.app"))
            if watch_names:
                results.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-SAST-033",
                        location=f"Payload/{self.app_dir.name}/Watch",
                        evidence=f"Bundled watchOS companion apps: {', '.join(watch_names)}",
                        title_suffix="(Watch Companion App Surface)",
                    )
                )
            nested_targets.extend((p, f"Payload/{self.app_dir.name}/Watch/{p.name}") for p in sorted(watch_dir.glob("*.app")))

        for bundle_path, bundle_rel in nested_targets:
            results.extend(self._audit_nested_bundle(bundle_path, bundle_rel))

        return results

    def _audit_nested_bundle(self, bundle_path: Path, bundle_rel: str) -> List[Finding]:
        """Audits Info.plist ATS/sharing and entitlements inside .appex extensions and Watch apps."""
        results: List[Finding] = []
        plist_file = bundle_path / "Info.plist"
        nested_plist: Dict[str, Any] = {}
        if plist_file.is_file():
            try:
                nested_plist = safe_plist_loads(plist_file.read_bytes(), str(plist_file.name))
                plist_loc = f"{bundle_rel}/Info.plist"
                results.extend(self._audit_ats_dict(nested_plist.get("NSAppTransportSecurity"), plist_loc))
                if nested_plist.get("UIFileSharingEnabled") is True:
                    results.append(
                        self.registry.build_finding(
                            rule_id="TIR-IOS-SAST-034",
                            location=plist_loc,
                            evidence="Extension/Watch bundle enables UIFileSharingEnabled=true.",
                        )
                    )
            except Exception:
                nested_plist = {}

        exe_name = str(nested_plist.get("CFBundleExecutable") or bundle_path.stem).strip()
        nested_bin = bundle_path / exe_name if exe_name and "/" not in exe_name and ".." not in exe_name else None
        nested_ent = self._extract_entitlements_from_paths(nested_bin, bundle_path / "embedded.mobileprovision")
        if nested_ent:
            results.extend(self._audit_entitlements_dict(nested_ent, f"{bundle_rel} (Entitlements)"))
        results.extend(self._audit_mobileprovision(bundle_path / "embedded.mobileprovision", f"{bundle_rel}/embedded.mobileprovision"))
        return results

    @staticmethod
    def _load_mobileprovision_plist(prov_path: Path) -> Dict[str, Any]:
        if not prov_path.is_file():
            return {}
        try:
            raw = prov_path.read_bytes()
            match = re.search(rb"<\?xml.*?</plist>", raw, flags=re.DOTALL)
            if match:
                return safe_plist_loads(match.group(0), "mobileprovision_or_entitlements")
        except Exception:
            pass
        return {}

    @classmethod
    def _extract_entitlements_from_paths(cls, binary_path: Optional[Path], prov_path: Path) -> Dict[str, Any]:
        if binary_path is not None and binary_path.is_file():
            try:
                fat = lief.MachO.parse(str(binary_path))
                if fat:
                    for binary in fat:
                        if binary.has_code_signature:
                            sig_bytes = bytes(binary.code_signature.content)
                            match = re.search(rb"<\?xml.*?</plist>", sig_bytes, flags=re.DOTALL)
                            if match:
                                return safe_plist_loads(match.group(0), "mobileprovision_or_entitlements")
            except Exception:
                pass
        prov_plist = cls._load_mobileprovision_plist(prov_path)
        return prov_plist.get("Entitlements", {}) if isinstance(prov_plist, dict) else {}

    def _extract_entitlements_dict(self) -> Dict[str, Any]:
        """Extracts embedded XML entitlements from Mach-O LC_CODE_SIGNATURE or embedded.mobileprovision."""
        return self._extract_entitlements_from_paths(self.main_binary_path, self.app_dir / "embedded.mobileprovision")