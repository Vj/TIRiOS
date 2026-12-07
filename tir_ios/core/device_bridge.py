import hashlib
from pathlib import Path
import platform
import plistlib
import re
import shutil
import subprocess
from typing import Any, Dict, Iterator, List, Optional

try:
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.services.installation_proxy import InstallationProxyService
    from pymobiledevice3.services.syslog import SyslogService
    from pymobiledevice3.usbmux import list_devices
except ImportError:  # pragma: no cover - optional DAST dependency
    create_using_usbmux = None
    InstallationProxyService = None
    SyslogService = None
    list_devices = None


class DeviceConnectionError(Exception):
    """Raised when no iOS device is connected or lockdown pairing fails."""


class IOSDeviceBridge:
    def __init__(self, udid: Optional[str] = None):
        if create_using_usbmux is None:
            raise DeviceConnectionError(
                "pymobiledevice3 is not installed. Install with `pip install tir-ios[dast]`."
            )
        self.udid = udid or self._discover_first_udid()
        try:
            self.lockdown = create_using_usbmux(serial=self.udid)
        except Exception as exc:
            raise DeviceConnectionError(f"Failed to establish lockdown session with {self.udid}: {exc}") from exc

    @staticmethod
    def _call_list_devices() -> list:
        if list_devices is None:
            return []
        import asyncio
        import concurrent.futures
        import inspect

        res = list_devices()
        if inspect.isawaitable(res):
            try:
                return list(asyncio.run(res))
            except RuntimeError:
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    return list(pool.submit(asyncio.run, res).result(timeout=5))
        return list(res)

    @staticmethod
    def _discover_first_udid() -> str:
        devices = IOSDeviceBridge._call_list_devices()
        if not devices:
            raise DeviceConnectionError("No iOS devices detected over usbmuxd. Ensure USB connection and device trust.")
        return devices[0].serial

    @staticmethod
    def list_connected_devices(privacy_mask: bool = True) -> List[Dict[str, Any]]:
        """Lists USB-connected iOS devices and macOS iOS Simulators (when on macOS)."""
        results: List[Dict[str, Any]] = []
        if list_devices is not None and create_using_usbmux is not None:
            try:
                for dev in IOSDeviceBridge._call_list_devices():
                    udid = getattr(dev, "serial", "unknown")
                    entry: Dict[str, Any] = {
                        "type": "physical",
                        "udid": udid if not privacy_mask else f"sha256:{hashlib.sha256(udid.encode()).hexdigest()[:12]}",
                        "raw_udid": udid,
                    }
                    try:
                        ld = create_using_usbmux(serial=udid)
                        entry.update(
                            {
                                "device_name": getattr(ld, "display_name", "iOS Device"),
                                "product_type": getattr(ld, "product_type", "Unknown"),
                                "ios_version": getattr(ld, "product_version", "Unknown"),
                                "build_version": getattr(ld, "build_version", "Unknown"),
                            }
                        )
                    except Exception:
                        pass
                    results.append(entry)
            except Exception:
                pass

        if platform.system() == "Darwin" and shutil.which("xcrun"):
            try:
                proc = subprocess.run(
                    ["xcrun", "simctl", "list", "devices", "booted", "--json"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if proc.returncode == 0:
                    import json

                    sim_data = json.loads(proc.stdout)
                    for runtime, devs in sim_data.get("devices", {}).items():
                        for d in devs:
                            if d.get("state") == "Booted":
                                sim_udid = d.get("udid", "")
                                results.append(
                                    {
                                        "type": "simulator",
                                        "udid": sim_udid if not privacy_mask else f"sha256:{hashlib.sha256(sim_udid.encode()).hexdigest()[:12]}",
                                        "raw_udid": sim_udid,
                                        "device_name": d.get("name", "iOS Simulator"),
                                        "product_type": runtime,
                                        "ios_version": runtime.split("iOS-")[-1].replace("-", ".") if "iOS-" in runtime else "Simulator",
                                        "build_version": "Simulator",
                                    }
                                )
            except Exception:
                pass

        return results

    def device_summary(self, privacy_mask: bool = False) -> dict:
        udid_display = (
            f"sha256:{hashlib.sha256(self.udid.encode()).hexdigest()[:12]}"
            if privacy_mask
            else self.udid
        )
        return {
            "udid": udid_display,
            "device_name": getattr(self.lockdown, "display_name", "Unknown"),
            "product_type": getattr(self.lockdown, "product_type", "Unknown"),
            "ios_version": getattr(self.lockdown, "product_version", "Unknown"),
            "build_version": getattr(self.lockdown, "build_version", "Unknown"),
        }

    def list_installed_apps(self) -> List[Dict[str, str]]:
        """Lists third-party applications installed on the connected iOS device."""
        if InstallationProxyService is None:
            return []
        apps: List[Dict[str, str]] = []
        with InstallationProxyService(lockdown=self.lockdown) as installer:
            raw_apps = installer.get_apps(application_type="User")
            if isinstance(raw_apps, dict):
                for bundle_id, info in raw_apps.items():
                    apps.append(
                        {
                            "bundle_id": bundle_id,
                            "app_name": str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or bundle_id),
                            "version": str(info.get("CFBundleShortVersionString") or "Unknown"),
                            "executable": str(info.get("CFBundleExecutable") or ""),
                        }
                    )
        return apps

    def install_ipa(self, ipa_path: Path) -> None:
        ipa_file = Path(ipa_path).resolve()
        if not ipa_file.is_file():
            raise FileNotFoundError(f"IPA file not found: {ipa_file}")
        with InstallationProxyService(lockdown=self.lockdown) as installer:
            installer.install_from_local(str(ipa_file))

    def stream_syslog(self, process_filter: Optional[str] = None) -> Iterator[str]:
        """Yields live syslog entries, optionally filtered by executable/process name."""
        with SyslogService(lockdown=self.lockdown) as syslog:
            for line in syslog.watch():
                if process_filter and process_filter not in line:
                    continue
                yield line

    @classmethod
    def inspect_device(cls, device_id: Optional[str] = None, privacy_mask: bool = True) -> Dict[str, Any]:
        """Inspects a connected USB device or booted macOS Simulator matching device_id."""
        devices = cls.list_connected_devices(privacy_mask=False)
        if not devices:
            raise DeviceConnectionError("No connected physical iOS devices or booted iOS simulators found.")
        match = None
        if not device_id:
            match = devices[0]
        else:
            for dev in devices:
                raw_id = str(dev.get("raw_udid", ""))
                hashed_id = f"sha256:{hashlib.sha256(raw_id.encode()).hexdigest()[:12]}"
                if device_id in {raw_id, hashed_id, str(dev.get("device_name", ""))}:
                    match = dev
                    break
        if match is None:
            raise DeviceConnectionError(f"Requested device '{device_id}' is not currently connected or booted.")

        raw_udid = str(match.get("raw_udid", ""))
        display_udid = f"sha256:{hashlib.sha256(raw_udid.encode()).hexdigest()[:12]}" if privacy_mask else raw_udid
        record: Dict[str, Any] = {
            "device_id": display_udid,
            "type": match.get("type", "physical"),
            "device_name": match.get("device_name", "Unknown"),
            "product_type": match.get("product_type", "Unknown"),
            "ios_version": match.get("ios_version", "Unknown"),
            "build_version": match.get("build_version", "Unknown"),
            "environment": "simulator" if match.get("type") == "simulator" else "non_jailbroken",
            "frida_available": False,
        }
        try:
            import frida  # noqa: F401

            record["frida_available"] = True
        except Exception:
            record["frida_available"] = False
        return record

    @staticmethod
    def device_capability_matrix(device_type: Optional[str] = None) -> Dict[str, Any]:
        """
        GAP 02: Returns explicit DAST capability parity across Simulator, Physical Non-Jailbroken,
        and Physical Jailbroken iOS environments.
        """
        matrix = {
            "simulator": {
                "app_install_and_launch": True,
                "lifecycle_monitoring": True,
                "runtime_logs": True,
                "file_access_monitoring": "Full host-readable Simulator sandbox container",
                "sensitive_data_exposure_monitoring": True,
                "crash_analysis": True,
                "network_connection_monitoring": "Via macOS system proxy / mitmproxy",
                "background_behavior": True,
                "logout_and_session_testing": True,
                "screenshot_evidence": True,
                "runtime_instrumentation": "FridaGadget embedded or LLDB/macOS Simulator",
                "host_requirement": "macOS with Xcode CLI tools (`xcrun simctl`)",
            },
            "non_jailbroken": {
                "app_install_and_launch": "Supported via dev/Enterprise signed IPA",
                "lifecycle_monitoring": True,
                "runtime_logs": True,
                "file_access_monitoring": "VendDocuments by default; full VendContainer requires get-task-allow=true",
                "sensitive_data_exposure_monitoring": True,
                "crash_analysis": True,
                "network_connection_monitoring": "Via Wi-Fi proxy (mitmproxy / Burp)",
                "background_behavior": True,
                "logout_and_session_testing": True,
                "screenshot_evidence": "Supported via DeveloperDiskImage ScreenshotService",
                "runtime_instrumentation": "Requires FridaGadget embedded in IPA + debuggable resign",
                "host_requirement": "Windows, Linux, or macOS with usbmuxd / pymobiledevice3",
            },
            "jailbroken": {
                "app_install_and_launch": True,
                "lifecycle_monitoring": True,
                "runtime_logs": True,
                "file_access_monitoring": "Full sandbox, App Groups, Keychain & system paths",
                "sensitive_data_exposure_monitoring": True,
                "crash_analysis": True,
                "network_connection_monitoring": "Wi-Fi proxy + Frida NSURLSession/SecTrust hooks",
                "background_behavior": True,
                "logout_and_session_testing": True,
                "screenshot_evidence": True,
                "runtime_instrumentation": "Full via frida-server (`audit_agent.js`, `resilience_agent.js`, `network_observer.js`)",
                "host_requirement": "Windows, Linux, or macOS + physical device running frida-server",
            },
        }
        if device_type and device_type.lower() in matrix:
            return {"selected_environment": device_type.lower(), "capabilities": matrix[device_type.lower()]}
        return {"environments": matrix}
