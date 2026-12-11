from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
try:
    import frida
except ImportError:
    frida = None  # type: ignore[assignment]

from tir_ios.core.exceptions import ToolUnavailableError
from tir_ios.core.models import Finding
from tir_ios.core.rule_registry import RuleRegistry
from tir_ios.modules.dast.keychain_auditor import KeychainAndSnapshotAuditor


class ResilienceRuntimeAuditor:
    """
    Runs resilience_agent.js to audit Keychain accessibility flags, background
    snapshot masking, jailbreak detection probes, and anti-debugging defenses.
    """

    def __init__(
        self,
        bundle_id: str,
        udid: Optional[str] = None,
        agent_path: Optional[Path] = None,
        registry: RuleRegistry | None = None,
    ):
        self.bundle_id = bundle_id
        self.udid = udid
        self.registry = registry or RuleRegistry.default()
        self.agent_path = agent_path or (Path(__file__).parent / "agents" / "resilience_agent.js")
        self.keychain_auditor = KeychainAndSnapshotAuditor(registry=self.registry)
        self.telemetry_summary: Dict[str, Any] = {}
        self.resilience_effectiveness: Dict[str, Any] = {}
        self._session: Optional[frida.core.Session] = None
        self._owns_session: bool = True
        self._script: Optional[frida.core.Script] = None

    def attach_to_session(self, session: frida.core.Session) -> None:
        """Loads resilience_agent.js onto an existing Frida session (e.g. shared spawned process)."""
        source = self.agent_path.read_text(encoding="utf-8")
        self._session = session
        self._owns_session = False
        self._script = session.create_script(source)
        self._script.on("message", self._on_message)
        self._script.load()

    def start(self, spawn: bool = False, target: int | str | None = None) -> None:
        if frida is None:
            raise ToolUnavailableError("frida Python bindings are not installed; install with `pip install '.[dast]'`.")
        device = frida.get_device(self.udid) if self.udid else frida.get_usb_device(timeout=5)
        source = self.agent_path.read_text(encoding="utf-8")
        self._owns_session = True

        if spawn:
            pid = device.spawn([self.bundle_id])
            self._session = device.attach(pid)
            self._script = self._session.create_script(source)
            self._script.on("message", self._on_message)
            self._script.load()
            device.resume(pid)
        else:
            attach_target = target if target is not None else self.bundle_id
            self._session = device.attach(attach_target)
            self._script = self._session.create_script(source)
            self._script.on("message", self._on_message)
            self._script.load()

    def stop(self) -> List[Finding]:
        telemetry: Dict[str, Any] = {}
        if self._script:
            try:
                telemetry = self._script.exports_sync.get_telemetry_summary()
                self._script.unload()
            except Exception:
                pass
        self.telemetry_summary = dict(telemetry or {})
        if self._session and self._owns_session:
            try:
                self._session.detach()
            except Exception:
                pass

        findings = self.keychain_auditor.get_findings()

        if telemetry and not telemetry.get("sawJailbreakCheck", False):
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-DAST-030",
                    location=f"Runtime Process ({self.bundle_id})",
                    evidence=(
                        "No standard jailbreak filesystem/dyld integrity checks were observed "
                        "during app startup and interaction."
                    ),
                )
            )

        if telemetry and not telemetry.get("sawAntiDebugCheck", False):
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-DAST-031",
                    location=f"Runtime Process ({self.bundle_id})",
                    evidence=(
                        "Process permitted dynamic instrumentation attachment without invoking "
                        "sysctl (P_TRACED) or ptrace (PT_DENY_ATTACH) checks."
                    ),
                )
            )

        if telemetry:
            has_reaction = "reactionObserved" in telemetry
            reaction = str(telemetry.get("reactionObserved", "unknown"))
            saw_any = bool(telemetry.get("sawJailbreakCheck") or telemetry.get("sawAntiDebugCheck"))
            triggered_checks = []
            if telemetry.get("sawJailbreakCheck"):
                triggered_checks.append("jailbreak_fs_or_dyld_probes")
            if telemetry.get("sawAntiDebugCheck"):
                triggered_checks.append("sysctl_or_ptrace_anti_debug")
            eff_status = (
                "Effective (Observed: App Terminated / Blocked Flow)"
                if (has_reaction and saw_any and reaction != "none")
                else ("Weak (Observed: Checks Fired Without Blocking Reaction)" if (has_reaction and saw_any) else "Absent (Observed)")
            )
            self.resilience_effectiveness = {
                "status": eff_status,
                "certainty": "Observed (passive instrumentation; manual verification recommended for custom/async paths)",
                "triggered_checks": triggered_checks,
                "reaction_observed": reaction,
                "reaction_details": list(telemetry.get("reactionDetails", [])),
                "unobserved_reactions": ["exit/_exit/abort", "UIAlertController", "NSURLSession.invalidateAndCancel"] if (has_reaction and reaction == "none") else [],
                "saw_jailbreak_check": bool(telemetry.get("sawJailbreakCheck")),
                "saw_anti_debug_check": bool(telemetry.get("sawAntiDebugCheck")),
                "saw_app_attest": bool(telemetry.get("sawAppAttest")),
            }
            if has_reaction and saw_any and reaction == "none":
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-DAST-030",
                        location=f"Runtime Process ({self.bundle_id})",
                        evidence=(
                            f"Observed resilience triggers ({', '.join(triggered_checks)}) fired without witnessed exit, "
                            "UI alert block, or session teardown during passive Frida window (Observed; not proven against async/custom checks)."
                        ),
                        title_suffix="(Resilience Check Without Effective Blocking)",
                        validation_status="Suspected",
                        confidence="Medium",
                    )
                )

        return findings

    def _on_message(self, message: dict, _data: object) -> None:
        if message.get("type") == "send":
            self.keychain_auditor.process_frida_payload(message.get("payload", {}))