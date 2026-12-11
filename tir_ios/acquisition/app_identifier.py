from __future__ import annotations

from dataclasses import dataclass, field, asdict
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional
import lief

from tir_ios.core.exceptions import AcquisitionError
from tir_ios.core.ipa_extractor import IPAWorkspace, safe_plist_loads


@dataclass
class ApplicationInventory:
    input_type: str  # ipa, extracted_bundle, source_code, installed_app, api_spec, manual
    app_name: str
    bundle_id: str
    version: str
    build_number: str = "Unknown"
    min_os_version: str = "Unknown"
    target_os_version: str = "Unknown"
    sha256: str = ""
    executable_name: str = ""
    team_id: str = ""
    signing_certificate: Dict[str, Any] = field(default_factory=dict)
    provisioning_profile: Dict[str, Any] = field(default_factory=dict)
    entitlements: Dict[str, Any] = field(default_factory=dict)
    architectures: List[str] = field(default_factory=list)
    embedded_frameworks: List[Dict[str, str]] = field(default_factory=list)
    app_extensions: List[Dict[str, Any]] = field(default_factory=list)
    associated_domains: List[str] = field(default_factory=list)
    url_schemes: List[str] = field(default_factory=list)
    detected_frameworks: List[str] = field(default_factory=list)
    missing_privacy_manifests: List[str] = field(default_factory=list)
    source_files_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ApplicationIdentifier:
    """
    M01: Acquires and inventories iOS targets from IPA files, extracted .app bundles,
    Swift/Obj-C source directories, installed device apps, OpenAPI specs, or manual metadata.
    """

    @staticmethod
    def sha256_file(path: Path) -> str:
        digest = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def sha256_directory(root: Path) -> str:
        digest = hashlib.sha256()
        for p in sorted(Path(root).rglob("*")):
            if p.is_file():
                digest.update(p.relative_to(root).as_posix().encode("utf-8"))
                digest.update(ApplicationIdentifier.sha256_file(p).encode("utf-8"))
        return digest.hexdigest()

    def from_ipa(self, ipa_path: Path) -> ApplicationInventory:
        ipa = Path(ipa_path).resolve()
        if not ipa.is_file():
            raise AcquisitionError(f"IPA file not found: {ipa}")

        ipa_hash = self.sha256_file(ipa)
        with IPAWorkspace(ipa) as ws:
            if not ws.app_dir or not ws.main_binary_path:
                raise AcquisitionError("IPA extraction failed to locate .app bundle or binary.")
            inv = self.from_extracted_bundle(ws.app_dir, main_binary_path=ws.main_binary_path)
            inv.input_type = "ipa"
            inv.sha256 = ipa_hash
            return inv

    def from_extracted_bundle(
        self, app_dir: Path, main_binary_path: Optional[Path] = None
    ) -> ApplicationInventory:
        bundle = Path(app_dir).resolve()
        if not bundle.is_dir():
            raise AcquisitionError(f"Extracted .app directory not found: {bundle}")

        info_path = bundle / "Info.plist"
        if not info_path.is_file():
            raise AcquisitionError(f"Missing Info.plist in bundle: {bundle}")

        info = safe_plist_loads(info_path.read_bytes(), str(info_path.name))

        exe_name = str(info.get("CFBundleExecutable", "")).strip()
        binary_path: Optional[Path] = Path(main_binary_path) if main_binary_path else None
        if binary_path is None and exe_name:
            if "/" in exe_name or "\\" in exe_name or ".." in exe_name:
                raise AcquisitionError(f"Unsafe CFBundleExecutable path in Info.plist: '{exe_name}'")
            candidate = (bundle / exe_name).resolve()
            if not candidate.is_relative_to(bundle):
                raise AcquisitionError(f"CFBundleExecutable escapes bundle directory: '{exe_name}'")
            binary_path = candidate
        architectures: List[str] = []
        signing_info: Dict[str, Any] = {}
        entitlements: Dict[str, Any] = {}

        if binary_path and Path(binary_path).is_file():
            fat = lief.MachO.parse(str(binary_path))
            if fat:
                architectures = [str(b.header.cpu_type).split(".")[-1] for b in fat]
                for b in fat:
                    if b.has_code_signature:
                        sig_bytes = bytes(b.code_signature.content)
                        signing_info["has_code_signature"] = True
                        signing_info["code_signature_bytes"] = len(sig_bytes)
                        match = re.search(rb"<\?xml.*?</plist>", sig_bytes, flags=re.DOTALL)
                        if match:
                            try:
                                entitlements = safe_plist_loads(match.group(0), "entitlements")
                            except Exception:
                                pass
                        break

        prov = self._parse_provisioning_profile(bundle)
        if not entitlements and prov.get("entitlements"):
            entitlements = prov["entitlements"]

        team_id = prov.get("team_id") or str(entitlements.get("com.apple.developer.team-identifier", ""))
        if not team_id:
            app_id_prefix = entitlements.get("application-identifier", "")
            if "." in str(app_id_prefix):
                team_id = str(app_id_prefix).split(".", 1)[0]

        frameworks = self._discover_frameworks(bundle)
        extensions = self._discover_extensions(bundle)
        detected_stack = self._detect_runtime_frameworks(bundle, frameworks)
        missing_manifests = [
            fw["name"] for fw in frameworks if fw.get("has_privacy_manifest") == "false"
        ]
        url_schemes: List[str] = []
        for entry in info.get("CFBundleURLTypes", []):
            if isinstance(entry, dict) and isinstance(entry.get("CFBundleURLSchemes"), list):
                url_schemes.extend(str(s) for s in entry["CFBundleURLSchemes"] if s)

        assoc_domains = [
            str(d)
            for d in entitlements.get("com.apple.developer.associated-domains", [])
            if isinstance(entitlements.get("com.apple.developer.associated-domains"), list)
        ]

        return ApplicationInventory(
            input_type="extracted_bundle",
            app_name=str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or bundle.stem),
            bundle_id=str(info.get("CFBundleIdentifier", "Unknown")),
            version=str(info.get("CFBundleShortVersionString", "Unknown")),
            build_number=str(info.get("CFBundleVersion", "Unknown")),
            min_os_version=str(info.get("MinimumOSVersion", "Unknown")),
            target_os_version=str(info.get("DTPlatformVersion") or info.get("DTSDKName") or "Unknown"),
            sha256=self.sha256_directory(bundle),
            executable_name=exe_name,
            team_id=team_id,
            signing_certificate=signing_info,
            provisioning_profile={k: v for k, v in prov.items() if k != "entitlements"},
            entitlements=entitlements,
            architectures=architectures,
            embedded_frameworks=frameworks,
            app_extensions=extensions,
            associated_domains=assoc_domains,
            url_schemes=url_schemes,
            detected_frameworks=detected_stack,
            missing_privacy_manifests=missing_manifests,
        )

    def from_source_directory(self, source_dir: Path) -> ApplicationInventory:
        root = Path(source_dir).resolve()
        if not root.is_dir():
            raise AcquisitionError(f"Source directory not found: {root}")

        source_files = [
            p for p in root.rglob("*")
            if p.is_file()
            and p.suffix.lower() in {".swift", ".m", ".mm", ".h", ".c", ".cpp", ".dart", ".js", ".jsx", ".ts", ".tsx"}
            and not any(part in {"Pods", "node_modules", ".dart_tool", ".build", "Carthage", "DerivedData"} for part in p.parts)
        ]
        detected_stack: List[str] = []
        if (root / "pubspec.yaml").is_file() or any(p.suffix.lower() == ".dart" for p in source_files):
            detected_stack.append("Flutter")
        if (root / "package.json").is_file() or any(p.suffix.lower() in {".jsx", ".tsx"} for p in source_files):
            detected_stack.append("React Native / JS")
        if any(p.suffix.lower() in {".swift", ".m", ".mm"} for p in source_files):
            detected_stack.append("Native iOS (Swift/Obj-C)")
        info: Dict[str, Any] = {}
        for plist_candidate in root.rglob("Info.plist"):
            try:
                info = safe_plist_loads(plist_candidate.read_bytes(), str(plist_candidate.name))
                break
            except Exception:
                continue

        return ApplicationInventory(
            input_type="source_code",
            app_name=str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or root.name),
            bundle_id=str(info.get("CFBundleIdentifier", f"source.{root.name}")),
            version=str(info.get("CFBundleShortVersionString", "Source")),
            build_number=str(info.get("CFBundleVersion", "Source")),
            min_os_version=str(info.get("MinimumOSVersion", "Unknown")),
            sha256=self.sha256_directory(root),
            detected_frameworks=detected_stack,
            source_files_count=len(source_files),
        )

    def from_api_spec(self, spec_path: Path) -> ApplicationInventory:
        spec_file = Path(spec_path).resolve()
        if not spec_file.is_file():
            raise AcquisitionError(f"API specification file not found: {spec_file}")

        if spec_file.suffix.lower() in {".yaml", ".yml", ".json"}:
            from tir_ios.modules.api.yaml_loader import load_spec_file

            data = load_spec_file(spec_file)
        else:
            data = json.loads(spec_file.read_text(encoding="utf-8"))

        info = data.get("info", {})
        return ApplicationInventory(
            input_type="api_spec",
            app_name=str(info.get("title", spec_file.stem)),
            bundle_id=f"api.{spec_file.stem}",
            version=str(info.get("version", "1.0")),
            sha256=self.sha256_file(spec_file),
        )

    def from_installed_app(self, bundle_id: str, bridge: Any = None) -> ApplicationInventory:
        """Acquires metadata for an application installed on a connected iOS device."""
        if bridge is None:
            from tir_ios.core.device_bridge import IOSDeviceBridge

            bridge = IOSDeviceBridge()
        apps = bridge.list_installed_apps()
        match = next((a for a in apps if a.get("bundle_id") == bundle_id), None)
        if not match:
            raise AcquisitionError(f"Installed application '{bundle_id}' not found on connected device.")
        return ApplicationInventory(
            input_type="installed_app",
            app_name=match.get("app_name", bundle_id),
            bundle_id=bundle_id,
            version=match.get("version", "Unknown"),
            executable_name=match.get("executable", ""),
        )

    def from_manual(
        self,
        bundle_id: str,
        app_name: str,
        version: str = "Unknown",
        min_os_version: str = "Unknown",
    ) -> ApplicationInventory:
        return ApplicationInventory(
            input_type="manual",
            app_name=app_name,
            bundle_id=bundle_id,
            version=version,
            min_os_version=min_os_version,
        )

    @staticmethod
    def _parse_provisioning_profile(bundle: Path) -> Dict[str, Any]:
        prov_path = bundle / "embedded.mobileprovision"
        if not prov_path.is_file():
            return {}
        raw = prov_path.read_bytes()
        match = re.search(rb"<\?xml.*?</plist>", raw, flags=re.DOTALL)
        if not match:
            return {"present": True, "parsed": False}
        try:
            plist_data = safe_plist_loads(match.group(0), "mobileprovision")
        except Exception:
            return {"present": True, "parsed": False}

        team_ids = plist_data.get("TeamIdentifier", [])
        certs = plist_data.get("DeveloperCertificates", [])
        parsed_certs: List[Dict[str, str]] = []
        if isinstance(certs, list):
            try:
                from cryptography import x509

                for der_bytes in certs:
                    if isinstance(der_bytes, (bytes, bytearray)):
                        cert = x509.load_der_x509_certificate(bytes(der_bytes))
                        parsed_certs.append(
                            {
                                "subject": cert.subject.rfc4514_string(),
                                "issuer": cert.issuer.rfc4514_string(),
                                "not_valid_before": cert.not_valid_before_utc.isoformat(),
                                "not_valid_after": cert.not_valid_after_utc.isoformat(),
                                "serial_number": hex(cert.serial_number),
                            }
                        )
            except Exception:
                pass

        return {
            "present": True,
            "parsed": True,
            "profile_name": str(plist_data.get("Name", "")),
            "app_id_name": str(plist_data.get("AppIDName", "")),
            "team_name": str(plist_data.get("TeamName", "")),
            "team_id": str(team_ids[0]) if team_ids else "",
            "provisioned_devices_count": len(plist_data.get("ProvisionedDevices", []) or []),
            "provisions_all_devices": bool(plist_data.get("ProvisionsAllDevices", False)),
            "expiration_date": str(plist_data.get("ExpirationDate", "")),
            "developer_certificates_count": len(certs) if isinstance(certs, list) else 0,
            "certificates": parsed_certs,
            "entitlements": plist_data.get("Entitlements", {}),
        }

    @staticmethod
    def _discover_frameworks(bundle: Path) -> List[Dict[str, str]]:
        frameworks_dir = bundle / "Frameworks"
        if not frameworks_dir.is_dir():
            return []
        found: List[Dict[str, str]] = []
        for item in sorted(frameworks_dir.iterdir()):
            if item.suffix == ".framework" and item.is_dir():
                version = "Unknown"
                info_p = item / "Info.plist"
                if info_p.is_file():
                    try:
                        pl = safe_plist_loads(info_p.read_bytes(), str(info_p.name))
                        version = str(pl.get("CFBundleShortVersionString") or pl.get("CFBundleVersion") or "Unknown")
                    except Exception:
                        pass
                found.append(
                    {
                        "name": item.stem,
                        "path": f"Frameworks/{item.name}",
                        "version": version,
                        "has_privacy_manifest": str((item / "PrivacyInfo.xcprivacy").is_file()).lower(),
                    }
                )
            elif item.suffix == ".dylib" and item.is_file():
                found.append({"name": item.name, "path": f"Frameworks/{item.name}", "version": "Unknown", "has_privacy_manifest": "false"})
        return found

    @staticmethod
    def _detect_runtime_frameworks(bundle: Path, frameworks: List[Dict[str, str]]) -> List[str]:
        fw_names = {str(fw.get("name", "")).lower() for fw in frameworks}
        detected: List[str] = []
        if "flutter" in fw_names or (bundle / "Frameworks" / "App.framework").is_dir():
            detected.append("Flutter")
        if "hermes" in fw_names or (bundle / "main.jsbundle").is_file() or (bundle / "assets" / "index.ios.bundle").is_file():
            detected.append("React Native")
        if (bundle / "www").is_dir() or (bundle / "public").is_dir() or "capacitor" in fw_names or "cordova" in fw_names:
            detected.append("Cordova / Capacitor")
        if "unityframework" in fw_names:
            detected.append("Unity")
        if "mono" in fw_names or any("monosgen" in n or "xamarin" in n for n in fw_names) or (bundle / "assemblies").is_dir() or any(bundle.glob("*.dll")):
            detected.append("Xamarin / .NET MAUI")
        if any(name.startswith("firebase") for name in fw_names) or (bundle / "GoogleService-Info.plist").is_file():
            detected.append("Firebase")
        if not detected:
            detected.append("Native iOS (Swift/Obj-C)")
        return detected

    @staticmethod
    def _discover_extensions(bundle: Path) -> List[Dict[str, Any]]:
        extensions: List[Dict[str, Any]] = []
        plugins_dir = bundle / "PlugIns"
        if plugins_dir.is_dir():
            for ext in sorted(plugins_dir.glob("*.appex")):
                ext_info: Dict[str, Any] = {"name": ext.name, "type": "app_extension", "extension_point": "Unknown", "bundle_id": "Unknown"}
                info_p = ext / "Info.plist"
                if info_p.is_file():
                    try:
                        pl = safe_plist_loads(info_p.read_bytes(), str(info_p.name))
                        ext_info["bundle_id"] = str(pl.get("CFBundleIdentifier", "Unknown"))
                        ns_ext = pl.get("NSExtension", {})
                        if isinstance(ns_ext, dict):
                            ext_info["extension_point"] = str(ns_ext.get("NSExtensionPointIdentifier", "Unknown"))
                    except Exception:
                        pass
                extensions.append(ext_info)
        watch_dir = bundle / "Watch"
        if watch_dir.is_dir():
            for wapp in sorted(watch_dir.glob("*.app")):
                w_info: Dict[str, Any] = {"name": wapp.name, "type": "watch_app", "extension_point": "com.apple.watchkit", "bundle_id": "Unknown"}
                info_p = wapp / "Info.plist"
                if info_p.is_file():
                    try:
                        pl = safe_plist_loads(info_p.read_bytes(), str(info_p.name))
                        w_info["bundle_id"] = str(pl.get("CFBundleIdentifier", "Unknown"))
                    except Exception:
                        pass
                extensions.append(w_info)
        return extensions
