import plistlib
import sqlite3
from pathlib import Path
from unittest.mock import MagicMock, patch

from tir_ios.core.models import Severity
from tir_ios.modules.dast.storage_monitor import SandboxStorageMonitor


def test_storage_monitor_scans_sqlite_plist_and_diffing(tmp_path: Path):
    mock_bridge = MagicMock()
    monitor = SandboxStorageMonitor(mock_bridge, bundle_id="com.example.demo")
    try:
        baseline_dir = monitor._work_dir / "baseline"
        post_dir = monitor._work_dir / "post_session"
        (baseline_dir / "Documents").mkdir(parents=True)
        (post_dir / "Documents").mkdir(parents=True)
        (post_dir / "Library/Preferences").mkdir(parents=True)

        # Unchanged file in baseline and post_session must be skipped
        unchanged = b'{"status": "ok", "contact": "ignored@example.com"}'
        (baseline_dir / "Documents/static.json").write_bytes(unchanged)
        (post_dir / "Documents/static.json").write_bytes(unchanged)

        # New SQLite DB with plaintext token & email
        db_path = post_dir / "Documents/cache.sqlite"
        with sqlite3.connect(db_path) as conn:
            conn.execute("CREATE TABLE sessions (email TEXT, access_token TEXT)")
            conn.execute(
                "INSERT INTO sessions VALUES (?, ?)",
                ("bob@example.com", "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYm9iIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"),
            )

        # New binary plist with password
        plist_path = post_dir / "Library/Preferences/com.example.demo.plist"
        plist_path.write_bytes(
            plistlib.dumps({"password": "MyVerySecretPassword99"}, fmt=plistlib.FMT_BINARY)
        )

        monitor._baseline_hashes = monitor._hash_directory(baseline_dir)
        with patch.object(monitor, "_pull_container", return_value=None):
            findings = monitor.analyze_post_session()

        evidence_blob = "\n".join(f.evidence for f in findings)
        assert "ignored@example.com" not in evidence_blob
        assert "MyVerySecretPassword99" not in evidence_blob
        assert any(f.finding_id == "TIR-IOS-DAST-002" and f.severity == Severity.HIGH for f in findings)
        assert any("JWT / Bearer Session Token" in f.title for f in findings)
        assert any("Email / User PII" in f.title for f in findings)
    finally:
        monitor.cleanup()


def test_storage_monitor_backup_exclusion_when_xattr_supported(tmp_path: Path):
    mock_bridge = MagicMock()
    monitor = SandboxStorageMonitor(mock_bridge, bundle_id="com.example.demo")
    try:
        post_dir = monitor._work_dir / "post_session"
        (post_dir / "Documents").mkdir(parents=True)
        secret_file = post_dir / "Documents/user.json"
        secret_file.write_text('{"password": "SecretValue123"}', encoding="utf-8")

        with (
            patch.object(monitor, "_pull_container", return_value=None),
            patch("tir_ios.modules.dast.storage_monitor.os.listxattr", create=True, return_value=[]),
            patch("tir_ios.modules.dast.storage_monitor.os.getxattr", create=True, side_effect=OSError),
        ):
            monitor._pulled_via_afc = False
            findings = monitor.analyze_post_session()

        assert any(f.finding_id == "TIR-IOS-DAST-003" for f in findings)
    finally:
        monitor.cleanup()
