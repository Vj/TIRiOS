from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
try:
    import frida
    _FRIDA_INVALID_OP: type[Exception] = frida.InvalidOperationError
except ImportError:
    frida = None  # type: ignore[assignment]
    _FRIDA_INVALID_OP = Exception

from tir_ios.core.exceptions import ToolUnavailableError
from tir_ios.core.models import Finding
from tir_ios.core.rule_registry import RuleRegistry


CHECK_TYPE_TO_RULE_ID: Dict[str, str] = {
    "WEBVIEW_JS_BRIDGE": "TIR-IOS-DAST-010",
    "WEBVIEW_FILE_ACCESS": "TIR-IOS-DAST-011",
    "BIOMETRIC_BOOLEAN_ONLY": "TIR-IOS-DAST-012",
    "PASTEBOARD_GLOBAL_WRITE": "TIR-IOS-DAST-013",
    "USERDEFAULTS_SECRET_WRITE": "TIR-IOS-DAST-002",
    "FILE_WEAK_PROTECTION": "TIR-IOS-DAST-003",
    "KEYBOARD_CACHE_EXPOSED": "TIR-IOS-DAST-005",
    "DEEP_LINK_SINK_REACHED": "TIR-IOS-DAST-010",
}


class FridaRuntimeAuditor:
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
        self.agent_path = agent_path or (Path(__file__).parent / "agents" / "audit_agent.js")
        self._findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()
        self.observed_permissions: Set[str] = set()
        self.observed_urls: Set[str] = set()
        self.used_secure_enclave: bool = False
        self.saw_tls_trust_eval: bool = False
        self.tls_stacks_observed: Set[str] = set()
        self.debug_errors: List[str] = []
        self._device: Optional[frida.core.Device] = None
        self._pid: Optional[int] = None
        self._session: Optional[frida.core.Session] = None
        self._script: Optional[frida.core.Script] = None

    @property
    def session(self) -> Optional[frida.core.Session]:
        return self._session

    @property
    def pid(self) -> Optional[int]:
        return self._pid

    def start(self, spawn: bool = True, resume: bool = True) -> None:
        if frida is None:
            raise ToolUnavailableError("frida Python bindings are not installed; install with `pip install '.[dast]'`.")
        self._device = frida.get_device(self.udid) if self.udid else frida.get_usb_device(timeout=5)
        agent_source = self.agent_path.read_text(encoding="utf-8")

        if spawn:
            self._pid = self._device.spawn([self.bundle_id])
            self._session = self._device.attach(self._pid)
        else:
            self._session = self._device.attach(self.bundle_id)

        self._script = self._session.create_script(agent_source)
        self._script.on("message", self._on_message)
        self._script.load()

        if spawn and resume and self._pid is not None:
            self._device.resume(self._pid)

    def attach_to_session(self, session: frida.core.Session) -> None:
        """Load this auditor's JS agent into an existing Frida session."""
        self._session = session
        agent_source = self.agent_path.read_text(encoding="utf-8")
        self._script = self._session.create_script(agent_source)
        self._script.on("message", self._on_message)
        self._script.load()

    def resume(self) -> None:
        if self._device is not None and self._pid is not None:
            self._device.resume(self._pid)

    def stop(self) -> List[Finding]:
        if self._script:
            try:
                self._script.unload()
            except _FRIDA_INVALID_OP:
                pass
        if self._session:
            try:
                self._session.detach()
            except _FRIDA_INVALID_OP:
                pass
        return list(self._findings)

    def get_findings(self) -> List[Finding]:
        """Return deduplicated runtime findings collected so far."""
        return list(self._findings)

    def _on_message(self, message: dict, _data: object) -> None:
        if message.get("type") != "send":
            return
        payload = message.get("payload", {})
        category = payload.get("category")

        if category == "TIR_PERMISSION_EVENT":
            perm_id = payload.get("permission_id", "")
            if perm_id:
                self.observed_permissions.add(perm_id)
            return

        if category == "TIR_NETWORK_EVENT":
            url = payload.get("url", "")
            if url:
                self.observed_urls.add(url)
            return

        if category == "TIR_CRYPTO_TELEMETRY":
            if payload.get("secure_enclave"):
                self.used_secure_enclave = True
            return

        if category == "TIR_TRUST_EVENT":
            self.saw_tls_trust_eval = True
            stack = str(payload.get("tls_stack", "Security.framework")).strip()
            if stack:
                self.tls_stacks_observed.add(stack)
            return

        if category == "TIR_DEBUG":
            err = str(payload.get("error", "")).strip()
            if err:
                self.debug_errors.append(err)
            return

        if category == "TIR_PUSH_EVENT":
            evidence = payload.get("evidence", "")
            location = payload.get("location", "PushNotification")
            fp = ("TIR-IOS-DAST-033", evidence)
            if fp not in self._seen:
                self._seen.add(fp)
                self._findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-DAST-033",
                        location=location,
                        evidence=evidence,
                        validation_status="Confirmed",
                        confidence="High",
                    )
                )
            return

        if category == "TIR_CRYPTO_EVENT":
            evidence = payload.get("evidence", "")
            location = payload.get("location", "libcommonCrypto.dylib CCCrypt")
            fp = ("TIR-IOS-SAST-006", evidence)
            if fp not in self._seen:
                self._seen.add(fp)
                finding = self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-006",
                    location=location,
                    evidence=evidence,
                    title_suffix="(Runtime CCCrypt)",
                    validation_status="Confirmed",
                    confidence="High",
                )
                finding.phase = "DAST"
                self._findings.append(finding)
            return

        if category != "TIR_DAST_EVENT":
            return

        check_type = payload.get("check_type", "")
        evidence = payload.get("evidence", "")
        location = payload.get("location", "Runtime")

        rule_id = CHECK_TYPE_TO_RULE_ID.get(check_type)
        if not rule_id:
            return
        fingerprint = (check_type, evidence)
        if fingerprint in self._seen:
            return
        self._seen.add(fingerprint)

        self._findings.append(
            self.registry.build_finding(
                rule_id=rule_id,
                location=location,
                evidence=evidence,
            )
        )