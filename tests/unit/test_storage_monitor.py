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


def test_storage_monitor_decodes_cache_db_sqlite_blobs(tmp_path: Path):
    sb = tmp_path / "sandbox"
    cache_dir = sb / "Library" / "Caches" / "com.example.app"
    cache_dir.mkdir(parents=True)
    db_path = cache_dir / "Cache.db"

    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE cfurl_cache_receiver_data (entry_ID INTEGER PRIMARY KEY, receiver_data BLOB)")
    conn.execute(
        "INSERT INTO cfurl_cache_receiver_data VALUES (?, ?)",
        (1, b'{"refresh_token":"tok_cached_987654","otp":"8899","phone_no":"9876543210"}'),
    )
    conn.commit()
    conn.close()

    res = SandboxStorageMonitor().assess_storage_container(sb)
    ev = "\n".join(f.evidence for f in res["findings"])
    assert "[Cache retention]" in ev
    assert any(f.finding_id == "TIR-IOS-DAST-002" for f in res["findings"])
    assert "tok_cached_987654" not in ev


def test_storage_monitor_tier2_binarycookies_splashboard_keyboard_webkit_sqlcipher_and_manifest(tmp_path: Path):
    import struct

    sb = tmp_path / "tier2_sandbox"
    (sb / "Library" / "Cookies").mkdir(parents=True)
    (sb / "Library" / "SplashBoard" / "Snapshots").mkdir(parents=True)
    (sb / "Library" / "Keyboard").mkdir(parents=True)
    (sb / "Library" / "WebKit" / "WebsiteData").mkdir(parents=True)
    (sb / "Documents").mkdir(parents=True)

    # Construct a minimal Apple BinaryCookies payload with a plaintext JWT session cookie
    jwt_val = b"eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYmluIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    url_b = b"api.bank.example\x00"
    name_b = b"session_token\x00"
    path_b = b"/\x00"
    val_b = jwt_val + b"\x00"
    hdr_sz = 48
    u_off = hdr_sz
    n_off = u_off + len(url_b)
    p_off = n_off + len(name_b)
    v_off = p_off + len(path_b)
    cookie_blob = bytearray(hdr_sz)
    struct.pack_into("<I", cookie_blob, 8, 0)  # neither Secure nor HttpOnly
    struct.pack_into("<IIII", cookie_blob, 16, u_off, n_off, p_off, v_off)
    cookie_bytes = bytes(cookie_blob) + url_b + name_b + path_b + val_b
    page = b"\x00\x00\x01\x00" + struct.pack("<II", 1, 12) + cookie_bytes
    bin_cookies = b"cook" + struct.pack(">II", 1, len(page)) + page
    (sb / "Library" / "Cookies" / "Cookies.binarycookies").write_bytes(bin_cookies)

    (sb / "Library" / "SplashBoard" / "Snapshots" / "main.png").write_bytes(b"\x89PNG\r\n\x1a\nsnapshot")
    (sb / "Library" / "Keyboard" / "dynamic-text.dat").write_text('{"otp": "654321"}', encoding="utf-8")
    (sb / "Library" / "WebKit" / "WebsiteData" / "localstorage.json").write_text(
        '{"email": "user@bank.example"}', encoding="utf-8"
    )
    (sb / "Documents" / "cipher.sqlite").write_bytes(b"ENC_SQLCIPHER_HDR_0123456789ABCDEF")
    (sb / "Library" / "CredentialStorage" / "NSURLCredentialStorage").mkdir(parents=True, exist_ok=True)
    (sb / "Library" / "CredentialStorage" / "NSURLCredentialStorage" / "creds.plist").write_text(
        '{"password":"CredPassword99"}', encoding="utf-8"
    )
    (sb / "Manifest.db").write_bytes(b"")  # empty backup manifest file present for inventory

    res = SandboxStorageMonitor().assess_storage_container(sb)
    f_ids = {f.finding_id for f in res["findings"]}
    cats = set(res["categories_covered"])
    assert "TIR-IOS-DAST-002" in f_ids
    assert "TIR-IOS-DAST-005" in f_ids
    assert {"Cookies", "Screenshots", "Keyboard Cache", "WebKit Storage", "Credential Storage", "Backups"}.issubset(cats)
    assert any(
        loc.get("location") == "AppSandbox/Documents/cipher.sqlite" and loc.get("encrypted_sqlite_or_sqlcipher") is True
        for loc in res["discovered_locations"]
    )
