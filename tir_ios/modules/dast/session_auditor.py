"""Application Lifecycle, Logout & Session Invalidation Auditor (M09 / P01 / P11)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from tir_ios.core.models import Finding, Severity
from tir_ios.core.rule_registry import RuleRegistry
from tir_ios.modules.dast.storage_monitor import PLAINTEXT_STORAGE_PATTERNS


class SessionLifecycleAuditor:
    """
    M09 / P01 / P11: Verifies session token invalidation after logout and checks
    whether sensitive credentials/tokens persist in sandbox storage or Keychain post-logout.
    """

    def __init__(self, registry: RuleRegistry | None = None):
        self.registry = registry or RuleRegistry.default()

    def audit_post_logout_storage(
        self,
        post_logout_dir: Path,
        post_logout_keychain: Optional[List[Dict[str, Any]]] = None,
    ) -> List[Finding]:
        """Scans sandbox files and Keychain snapshot captured after user logout for residual secrets."""
        from tir_ios.modules.dast.storage_monitor import SandboxStorageMonitor

        findings: List[Finding] = []
        root = Path(post_logout_dir)
        if root.is_dir():
            # Reuse SandboxStorageMonitor's extraction & redaction helpers cleanly
            mon = SandboxStorageMonitor.__new__(SandboxStorageMonitor)
            mon.registry = self.registry
            for file_path in sorted(root.rglob("*")):
                if not file_path.is_file():
                    continue
                rel = file_path.relative_to(root).as_posix()
                corpus = mon._extract_file_text(file_path)
                if not corpus:
                    continue
                for rule_name, (pattern, sev) in PLAINTEXT_STORAGE_PATTERNS.items():
                    if rule_name == "Email / User PII Stored in Plaintext":
                        continue
                    match = pattern.search(corpus)
                    if match:
                        raw_val = match.group(1) if match.lastindex else match.group(0)
                        redacted = mon._redact(raw_val)
                        findings.append(
                            self.registry.build_finding(
                                rule_id="TIR-IOS-DAST-002",
                                location=f"PostLogoutSandbox/{rel}",
                                evidence=f"Residual {rule_name} persisted after logout: {redacted}",
                                title_suffix="(Persists After Logout)",
                                severity_override=sev or Severity.HIGH,
                                validation_status="Confirmed",
                                confidence="High",
                            )
                        )

        for item in post_logout_keychain or []:
            acct = str(item.get("acct") or item.get("kSecAttrAccount") or "unknown")
            svce = str(item.get("svce") or item.get("kSecAttrService") or "unknown")
            val = str(item.get("v_Data") or item.get("data") or "")
            if any(k in acct.lower() or k in svce.lower() for k in ("token", "session", "auth", "jwt", "refresh")) and val:
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-DAST-004",
                        location=f"PostLogoutKeychain (Service: {svce})",
                        evidence=f"Session credential for account '{acct}' remained in Keychain after logout.",
                        title_suffix="(Session Persists in Keychain Post-Logout)",
                        severity_override=Severity.MEDIUM,
                        validation_status="Confirmed",
                        confidence="High",
                    )
                )

        return findings

    def verify_session_invalidation(
        self,
        logout_url: str,
        protected_url: str,
        auth_headers: Dict[str, str],
        logout_method: str = "POST",
        requester: Optional[Callable[[str, str, Dict[str, str]], Tuple[int, Dict[str, str], str]]] = None,
    ) -> List[Finding]:
        """
        Tests with an explicitly authorized test account whether a session token
        remains valid on a protected endpoint after calling the logout endpoint.
        """
        from tir_ios.modules.api.api_analyzer import APIAnalyzer

        send_req = requester or APIAnalyzer._default_requester
        findings: List[Finding] = []

        logout_status, _, _ = send_req(logout_method.upper(), logout_url, auth_headers)
        if logout_status not in (200, 201, 202, 204):
            return findings

        replay_status, _, replay_body = send_req("GET", protected_url, auth_headers)
        if replay_status in (200, 201) and replay_body.strip():
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-001",
                    location=f"GET {protected_url}",
                    evidence=(
                        f"Session token continued to return HTTP {replay_status} on protected endpoint "
                        f"after logout returned HTTP {logout_status} at {logout_url}."
                    ),
                    title_suffix="(Improper Session Invalidation After Logout)",
                    severity_override=Severity.HIGH,
                    validation_status="Confirmed",
                    confidence="High",
                )
            )
        return findings

    def verify_token_lifecycle(
        self,
        mutation_url: str,
        protected_url: str,
        old_auth_headers: Dict[str, str],
        scenario: str = "refresh_rotation",
        method: str = "POST",
        requester: Optional[Callable[[str, str, Dict[str, str]], Tuple[int, Dict[str, str], str]]] = None,
    ) -> List[Finding]:
        """Tests whether access tokens remain valid server-side after refresh-token rotation or password reset."""
        from tir_ios.modules.api.api_analyzer import APIAnalyzer

        send_req = requester or APIAnalyzer._default_requester
        mut_status, _, _ = send_req(method.upper(), mutation_url, old_auth_headers)
        if mut_status not in (200, 201, 204):
            return []

        replay_status, _, replay_body = send_req("GET", protected_url, old_auth_headers)
        if replay_status in (200, 201) and replay_body.strip():
            label = "Password Change" if "password" in scenario.lower() else "Refresh-Token Rotation"
            return [
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-001",
                    location=f"GET {protected_url}",
                    evidence=(
                        f"Prior access token remained accepted (HTTP {replay_status}) after {label} "
                        f"succeeded (HTTP {mut_status}) at {mutation_url}."
                    ),
                    title_suffix=f"(Token Not Invalidated After {label})",
                    severity_override=Severity.HIGH,
                    validation_status="Confirmed",
                    confidence="High",
                )
            ]
        return []
