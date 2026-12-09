from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import pytest

from tir_ios.core.models import Severity
from tir_ios.modules.sast.macho_inspector import MachOInspector


def test_macho_hardened_binary_produces_no_findings(tmp_path: Path, mock_macho_factory):
    dummy_bin = tmp_path / "HardenedApp"
    dummy_bin.write_bytes(b"stub")

    hardened = mock_macho_factory(
        has_pie=True,
        imported_symbols=["___stack_chk_fail", "___stack_chk_guard", "_objc_release", "_swift_release"],
        has_encryption_info=True,
        crypt_id=1,
        cstrings=["https://api.example.com/v2/health"],
    )

    with patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[hardened]):
        inspector = MachOInspector(dummy_bin)
        findings = inspector.run_all()

    assert findings == []
    assert inspector.get_architectures() == ["ARM64"]


def test_macho_detects_missing_protections_and_weak_crypto(tmp_path: Path, mock_macho_factory):
    dummy_bin = tmp_path / "WeakApp"
    dummy_bin.write_bytes(b"stub")

    vulnerable = mock_macho_factory(
        has_pie=False,
        imported_symbols=["_strcpy", "_rand", "_CC_MD5"],
        has_encryption_info=True,
        crypt_id=0,
        cstrings=["kCCOptionECBMode"],
    )

    with patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[vulnerable]):
        inspector = MachOInspector(dummy_bin)
        findings = inspector.run_all()

    by_id = {f.finding_id: f for f in findings}

    assert "TIR-IOS-SAST-001" in by_id  # PIE disabled
    assert by_id["TIR-IOS-SAST-001"].severity == Severity.HIGH

    assert "TIR-IOS-SAST-002" in by_id  # Stack canaries absent
    assert "TIR-IOS-SAST-003" in by_id  # ARC disabled
    assert "TIR-IOS-SAST-004" in by_id  # cryptid = 0 (Info)
    assert by_id["TIR-IOS-SAST-004"].severity == Severity.INFO

    assert "TIR-IOS-SAST-005" in by_id  # _strcpy, _rand
    assert "_strcpy" in by_id["TIR-IOS-SAST-005"].evidence
    assert "_rand" in by_id["TIR-IOS-SAST-005"].evidence

    assert "TIR-IOS-SAST-006" in by_id  # CC_MD5 & kCCOptionECBMode
    assert "CC_MD5" in by_id["TIR-IOS-SAST-006"].evidence
    assert "kCCOptionECBMode" in by_id["TIR-IOS-SAST-006"].evidence


def test_macho_skips_flutter_dart_and_pure_c_arc_false_positives(tmp_path: Path, mock_macho_factory):
    app_dir = tmp_path / "Runner.app"
    main_bin = app_dir / "Runner"
    dart_bin = app_dir / "Frameworks" / "App.framework" / "App"
    c_bin = app_dir / "Frameworks" / "nanopb.framework" / "nanopb"
    main_bin.parent.mkdir(parents=True)
    dart_bin.parent.mkdir(parents=True)
    c_bin.parent.mkdir(parents=True)
    main_bin.write_bytes(b"stub")
    dart_bin.write_bytes(b"stub")
    c_bin.write_bytes(b"stub")

    main_stub = mock_macho_factory(
        has_pie=True,
        imported_symbols=["___stack_chk_fail", "_objc_release"],
        crypt_id=1,
    )
    dart_stub = mock_macho_factory(has_pie=True, imported_symbols=[], crypt_id=1)
    c_stub = mock_macho_factory(has_pie=True, imported_symbols=["___stack_chk_fail"], crypt_id=1)
    c_stub.libraries = [SimpleNamespace(name="/usr/lib/libSystem.B.dylib")]

    def _parse(path_str: str):
        if path_str.endswith("App.framework/App"):
            return [dart_stub]
        if path_str.endswith("nanopb.framework/nanopb"):
            return [c_stub]
        return [main_stub]

    with patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", side_effect=_parse):
        findings = MachOInspector.inspect_bundle_binaries(app_dir, main_bin)

    assert not any(f.finding_id in {"TIR-IOS-SAST-002", "TIR-IOS-SAST-003"} for f in findings)