from __future__ import annotations

from pathlib import Path
import plistlib
import shutil
import stat
import tempfile
import zipfile
from typing import Dict, Any, Tuple


MAX_ZIP_ENTRIES = 10_000
MAX_UNCOMPRESSED_BYTES = 512 * 1024 * 1024
MAX_COMPRESSION_RATIO = 100.0


class IPAExtractionError(Exception):
    """Raised when an IPA archive is malformed or missing core bundle artifacts."""


def safe_plist_loads(raw: bytes, source_name: str = "plist") -> Any:
    """Parses binary or XML plist bytes while rejecting <!ENTITY XXE/billion-laughs declarations."""
    if not raw.startswith(b"bplist") and b"<!entity" in raw.lower():
        raise IPAExtractionError(f"Refusing XML {source_name} containing <!ENTITY declarations (XXE risk).")
    return plistlib.loads(raw)


class IPAWorkspace:
    def __init__(self, ipa_path: Path):
        self.ipa_path = Path(ipa_path).resolve()
        if not self.ipa_path.is_file():
            raise FileNotFoundError(f"IPA file not found: {self.ipa_path}")

        self._temp_dir = Path(tempfile.mkdtemp(prefix="tir_ios_"))
        self.app_dir: Path | None = None
        self.info_plist_path: Path | None = None
        self.info_plist: Dict[str, Any] = {}
        self.main_binary_path: Path | None = None

    def extract(self) -> Tuple[Path, Dict[str, Any], Path]:
        """Unzips the IPA safely (Zip Slip, symlink, and zip-bomb checks) and resolves bundle paths."""
        with zipfile.ZipFile(self.ipa_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                raise IPAExtractionError(f"Archive entry limit exceeded ({len(infos)} > {MAX_ZIP_ENTRIES}).")

            temp_root = self._temp_dir.resolve()
            total_uncompressed = 0
            for info in infos:
                # Guard against ZIP symlink entries (POSIX mode bits in upper 16 bits of external_attr)
                mode = (info.external_attr >> 16) & 0o170000
                if mode == stat.S_IFLNK:
                    raise IPAExtractionError(f"Unsafe symlink entry detected in archive: {info.filename}")

                # Guard against Zip Slip path traversal
                target = (self._temp_dir / info.filename).resolve()
                if not target.is_relative_to(temp_root):
                    raise IPAExtractionError(f"Unsafe archive entry detected: {info.filename}")

                # Guard against Zip Bombs (cumulative uncompressed size & extreme compression ratio)
                total_uncompressed += info.file_size
                if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                    raise IPAExtractionError("Archive exceeds maximum uncompressed extraction size limit.")
                if info.file_size > 1024 * 1024:
                    if info.compress_size == 0 or (info.file_size / info.compress_size) > MAX_COMPRESSION_RATIO:
                        raise IPAExtractionError(f"Suspicious compression ratio detected for entry: {info.filename}")

            zf.extractall(self._temp_dir)

        payload_dir = self._temp_dir / "Payload"
        if not payload_dir.is_dir():
            raise IPAExtractionError("Invalid IPA: Missing 'Payload' directory.")

        app_bundles = sorted(p for p in payload_dir.glob("*.app") if p.is_dir())
        if not app_bundles:
            raise IPAExtractionError("Invalid IPA: No .app bundle found inside Payload.")

        self.app_dir = app_bundles[0]
        self.info_plist_path = self.app_dir / "Info.plist"
        if not self.info_plist_path.is_file():
            raise IPAExtractionError("Invalid .app bundle: Missing Info.plist.")

        with open(self.info_plist_path, "rb") as f:
            self.info_plist = safe_plist_loads(f.read(), "Info.plist")

        executable_name = self.info_plist.get("CFBundleExecutable")
        if not executable_name or not isinstance(executable_name, str):
            raise IPAExtractionError("Info.plist missing valid 'CFBundleExecutable' key.")
        if "/" in executable_name or "\\" in executable_name or ".." in executable_name:
            raise IPAExtractionError(f"Unsafe CFBundleExecutable value: {executable_name}")

        candidate_bin = (self.app_dir / executable_name).resolve()
        if not candidate_bin.is_relative_to(self.app_dir.resolve()):
            raise IPAExtractionError(f"CFBundleExecutable escapes .app bundle: {executable_name}")

        self.main_binary_path = candidate_bin
        if not self.main_binary_path.is_file():
            raise IPAExtractionError(f"Main Mach-O executable missing: {self.main_binary_path}")

        return self.app_dir, self.info_plist, self.main_binary_path

    def cleanup(self) -> None:
        if self._temp_dir.exists():
            shutil.rmtree(self._temp_dir, ignore_errors=True)

    def __enter__(self) -> "IPAWorkspace":
        try:
            self.extract()
            return self
        except Exception:
            self.cleanup()
            raise

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.cleanup()
