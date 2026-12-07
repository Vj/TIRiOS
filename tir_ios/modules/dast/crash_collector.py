"""Device Crash Log (.ips/.crash) & Screenshot Evidence Collector (M04 / M17)."""

import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional

from tir_ios.core.models import Finding
from tir_ios.core.rule_registry import RuleRegistry


class CrashAndScreenshotCollector:
    """Collects iOS crash logs and live screenshots from physical devices or local .ips directories."""

    def __init__(self, registry: RuleRegistry | None = None):
        self.registry = registry or RuleRegistry.default()

    def parse_local_crash_dir(self, crash_dir: Path, process_name: str) -> List[Finding]:
        root = Path(crash_dir)
        if not root.is_dir():
            return []

        findings: List[Finding] = []
        needle = process_name.lower()
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in {".ips", ".crash"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            if needle not in path.name.lower() and needle not in text.lower():
                continue

            exc_summary = self._extract_crash_summary(text)
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-DAST-032",
                    location=f"CrashReport/{path.name}",
                    evidence=exc_summary,
                    title_suffix=f"({path.name})",
                    validation_status="Confirmed",
                    confidence="High",
                )
            )
        return findings

    def collect_from_device(
        self,
        bridge: Any,
        process_name: str,
        output_dir: Path,
        capture_screenshot: bool = True,
    ) -> Dict[str, Any]:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        crash_dir = out / "crashes"
        crash_dir.mkdir(exist_ok=True)
        screenshot_path: Optional[Path] = None

        try:
            from pymobiledevice3.services.crash_reports import CrashReportsManager

            with CrashReportsManager(lockdown=bridge.lockdown) as crm:
                crm.pull(str(crash_dir), match=process_name)
        except Exception:
            pass

        if capture_screenshot:
            try:
                from pymobiledevice3.services.screenshot import ScreenshotService

                with ScreenshotService(lockdown=bridge.lockdown) as ss:
                    png_bytes = ss.take_screenshot()
                    if png_bytes:
                        screenshot_path = out / f"{process_name}_screen.png"
                        screenshot_path.write_bytes(png_bytes)
            except Exception:
                pass

        findings = self.parse_local_crash_dir(crash_dir, process_name)
        return {"findings": findings, "screenshot_path": screenshot_path}

    @staticmethod
    def _extract_crash_summary(raw_text: str) -> str:
        lines = raw_text.splitlines()
        if lines and lines[0].strip().startswith("{"):
            # Modern JSON .ips header + payload
            try:
                header = json.loads(lines[0])
                proc = header.get("app_name", "Unknown")
                bug_type = header.get("bug_type", "crash")
                payload_str = "\n".join(lines[1:])
                payload = json.loads(payload_str) if payload_str.strip() else {}
                exc = payload.get("exception", {})
                return f"Process={proc}, bug_type={bug_type}, exception={exc.get('type', 'Unknown')} ({exc.get('signal', '')})"
            except Exception:
                pass

        m = re.search(r"Exception Type:\s*(.+)", raw_text)
        exc_type = m.group(1).strip() if m else "Unhandled crash/exception"
        return f"Crash log matched exception: {exc_type}"
