"""Managed mitmdump lifecycle wrapper for automated DAST network auditing (M04 / M08)."""

import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
from typing import Any, Dict, Optional

from tir_ios.core.exceptions import ToolUnavailableError


class ProxyProcessManager:
    """Starts and stops `mitmdump` running `proxy_auditor.py` for a DAST capture window."""

    def __init__(self, port: int = 8080, output_json: Path = Path("proxy_findings.json")):
        if not (1 <= int(port) <= 65535):
            raise ValueError(f"Invalid proxy port: {port}")
        self.port = int(port)
        self.output_json = Path(output_json).resolve()
        self._proc: Optional[subprocess.Popen[str]] = None
        self.last_stderr: str = ""

    @staticmethod
    def is_available() -> bool:
        return bool(shutil.which("mitmdump"))

    def start(self) -> None:
        mitmdump_bin = shutil.which("mitmdump")
        if not mitmdump_bin:
            raise ToolUnavailableError("`mitmdump` binary not found in PATH. Install mitmproxy to automate proxy capture.")

        addon_path = Path(__file__).resolve().parent / "proxy_auditor.py"
        self.output_json.parent.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["TIRIOS_PROXY_OUTPUT"] = str(self.output_json)
        self._proc = subprocess.Popen(
            [mitmdump_bin, "-q", "-p", str(self.port), "-s", str(addon_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )

    def stop(self) -> Dict[str, Any]:
        if self._proc is not None:
            if self._proc.poll() is None:
                try:
                    self._proc.send_signal(signal.SIGINT)
                    self._proc.wait(timeout=5)
                except Exception:
                    self._proc.terminate()
                    try:
                        self._proc.wait(timeout=3)
                    except Exception:
                        self._proc.kill()
            elif self._proc.stderr is not None:
                try:
                    self.last_stderr = self._proc.stderr.read() or ""
                except Exception:
                    pass
            self._proc = None

        if self.output_json.is_file():
            return json.loads(self.output_json.read_text(encoding="utf-8"))
        return {"findings": [], "observed_endpoints": []}
