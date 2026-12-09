from __future__ import annotations

from pathlib import Path
import plistlib
import re
from typing import Dict, Any, List
import lief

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
        findings.extend(self._audit_url_schemes())
        findings.extend(self._audit_permissions())
        findings.extend(self._audit_entitlements())
        findings.extend(self._audit_file_sharing_and_extensions())
        return findings

    def _audit_ats(self) -> List[Finding]:
        results: List[Finding] = []
        ats = self.info_plist.get("NSAppTransportSecurity")
        if not isinstance(ats, dict):
            return results

        if ats.get("NSAllowsArbitraryLoads") is True:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-010",
                    location=f"{self.location} -> NSAppTransportSecurity",
                    evidence="NSAllowsArbitraryLoads = true (permits cleartext HTTP connections to any domain).",
                )
            )

        if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-011",
                    location=f"{self.location} -> NSAppTransportSecurity",
                    evidence="NSAllowsArbitraryLoadsInWebContent = true.",
                )
            )

        if ats.get("NSAllowsLocalNetworking") is True:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-012",
                    location=f"{self.location} -> NSAppTransportSecurity -> NSAllowsLocalNetworking",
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
                            location=f"{self.location} -> NSPinnedDomains -> {domain}",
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
                            location=f"{self.location} -> NSExceptionDomains -> {domain}",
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
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-013",
                    location=f"{self.location} -> CFBundleURLTypes",
                    evidence=f"Registered schemes: {', '.join(schemes)}",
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
        entitlements = self._extract_entitlements_dict()
        if not entitlements:
            return results

        if entitlements.get("get-task-allow") is True:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-015",
                    location=f"Payload/{self.app_dir.name}/embedded.mobileprovision (Entitlements)",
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
                    location=f"Payload/{self.app_dir.name}/embedded.mobileprovision (Entitlements)",
                    evidence="; ".join(risky_entitlements),
                )
            )

        app_groups = entitlements.get("com.apple.security.application-groups", [])
        if isinstance(app_groups, list) and app_groups:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-033",
                    location=f"Payload/{self.app_dir.name}/embedded.mobileprovision (Entitlements)",
                    evidence=f"Shared App Groups configured: {', '.join(str(g) for g in app_groups)}",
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
        return results

    def _extract_entitlements_dict(self) -> Dict[str, Any]:
        """Extracts embedded XML entitlements from Mach-O LC_CODE_SIGNATURE or embedded.mobileprovision."""
        fat = lief.MachO.parse(str(self.main_binary_path))
        if fat:
            for binary in fat:
                if binary.has_code_signature:
                    sig_bytes = bytes(binary.code_signature.content)
                    match = re.search(rb"<\?xml.*?</plist>", sig_bytes, flags=re.DOTALL)
                    if match:
                        try:
                            return plistlib.loads(match.group(0))
                        except Exception:
                            pass

        prov_path = self.app_dir / "embedded.mobileprovision"
        if prov_path.is_file():
            raw = prov_path.read_bytes()
            match = re.search(rb"<\?xml.*?</plist>", raw, flags=re.DOTALL)
            if match:
                try:
                    prov_plist = plistlib.loads(match.group(0))
                    return prov_plist.get("Entitlements", {})
                except Exception:
                    pass

        return {}