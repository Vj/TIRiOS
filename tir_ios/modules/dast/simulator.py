"""macOS iOS Simulator DAST adapter (M04)."""

import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
from typing import Any, Dict, List

from tir_ios.core.exceptions import ToolUnavailableError


_UDID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-]{2,63}$")
_BUNDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{1,199}$")


class IOSSimulatorBridge:
    """Adapter around Apple's `xcrun simctl` for macOS iOS Simulator dynamic testing."""

    def __init__(self, runner=subprocess.run):
        self._runner = runner
        self._ensure_available()

    @staticmethod
    def is_supported() -> bool:
        return platform.system() == "Darwin" and bool(shutil.which("xcrun"))

    def _ensure_available(self) -> None:
        if not self.is_supported():
            raise ToolUnavailableError("iOS Simulator (`xcrun simctl`) is only supported on macOS with Xcode CLI tools.")

    def _exec(self, args: List[str], timeout: int = 15) -> str:
        proc = self._runner(["xcrun", "simctl", *args], capture_output=True, text=True, timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(f"simctl {' '.join(args)} failed: {proc.stderr.strip()}")
        return proc.stdout

    def list_booted(self) -> List[Dict[str, str]]:
        raw = self._exec(["list", "devices", "booted", "--json"])
        data = json.loads(raw)
        booted: List[Dict[str, str]] = []
        for runtime, devs in data.get("devices", {}).items():
            for d in devs:
                if d.get("state") == "Booted":
                    booted.append({"udid": d["udid"], "name": d.get("name", "Simulator"), "runtime": runtime})
        return booted

    @staticmethod
    def _validate_udid(udid: str) -> str:
        if not _UDID_RE.match(udid):
            raise ValueError(f"Invalid simulator UDID format: {udid}")
        return udid

    @staticmethod
    def _validate_bundle_id(bundle_id: str) -> str:
        if not _BUNDLE_RE.match(bundle_id):
            raise ValueError(f"Invalid bundle ID format: {bundle_id}")
        return bundle_id

    def install_app(self, udid: str, app_dir: Path) -> None:
        self._exec(["install", self._validate_udid(udid), str(Path(app_dir).resolve())], timeout=60)

    def launch_app(self, udid: str, bundle_id: str) -> str:
        return self._exec(["launch", self._validate_udid(udid), self._validate_bundle_id(bundle_id)]).strip()

    def terminate_app(self, udid: str, bundle_id: str) -> None:
        self._exec(["terminate", self._validate_udid(udid), self._validate_bundle_id(bundle_id)])

    def capture_screenshot(self, udid: str, output_png: Path) -> Path:
        out = Path(output_png).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        self._exec(["io", self._validate_udid(udid), "screenshot", str(out)])
        return out

    def collect_logs(self, udid: str, process_name: str, last_window: str = "2m") -> List[str]:
        safe_proc = re.sub(r'["\\]', "", process_name)
        safe_window = re.match(r"^\d+[smhd]$", last_window)
        win = last_window if safe_window else "2m"
        out = self._exec(
            ["spawn", self._validate_udid(udid), "log", "show", "--predicate", f'process == "{safe_proc}"', "--last", win],
            timeout=30,
        )
        return out.splitlines()
