from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    from pymobiledevice3.services.house_arrest import HouseArrestService
except ImportError:
    HouseArrestService = None  # type: ignore[assignment,misc]

from tir_ios.core.device_bridge import IOSDeviceBridge
from tir_ios.core.ipa_extractor import safe_plist_loads
from tir_ios.core.models import Finding, Severity
from tir_ios.core.rule_registry import RuleRegistry
from tir_ios.modules.dast.keychain_auditor import KeychainAndSnapshotAuditor


PLAINTEXT_STORAGE_PATTERNS: Dict[str, Tuple[re.Pattern[str], Severity | None]] = {
    "JWT / Bearer Session Token": (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        Severity.HIGH,
    ),
    "Plaintext Password / Secret Key-Value": (
        re.compile(
            r"(?i)(?:password|passwd|pwd|secret|access_token|refresh_token|auth_token|session_token|api_key|pin_code)"
            r"['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9+/=_\-!@#$%^&*]{6,128})['\"]?"
        ),
        Severity.HIGH,
    ),
    "Numeric OTP / PIN Cached in Plaintext": (
        re.compile(r'(?i)"(?:otp|pin_code|verification_code)"\s*[:=]\s*"?(\d{4,8})"?'),
        Severity.HIGH,
    ),
    "Credit Card Number (PAN)": (
        re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b"),
        Severity.CRITICAL,
    ),
    "Email / User PII Stored in Plaintext": (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        Severity.LOW,
    ),
}

# Sandbox subdirectories subject to iCloud / Finder backups unless excluded
BACKUP_ELIGIBLE_ROOTS = ("Documents", "Library/Application Support", "Library/Preferences")
INSPECTABLE_EXTENSIONS = {".plist", ".sqlite", ".sqlite3", ".db", ".realm", ".json", ".xml", ".txt", ".dat", ".binarycookies"}


class SandboxStorageMonitor:
    """
    Pulls an app's sandbox container via pymobiledevice3 HouseArrestService,
    diffs pre/post-session artifacts, scans SQLite/Realm/plist files for
    plaintext sensitive data, and verifies backup exclusion attributes.
    """

    def __init__(
        self,
        bridge: Optional[IOSDeviceBridge] = None,
        bundle_id: str = "Unknown",
        registry: RuleRegistry | None = None,
    ):
        self.bridge = bridge
        self.bundle_id = bundle_id
        self.registry = registry or RuleRegistry.default()
        self._work_dir = Path(tempfile.mkdtemp(prefix="tir_ios_sandbox_"))
        self._baseline_hashes: Dict[str, str] = {}
        self._seen_findings: Set[Tuple[str, str, str]] = set()
        self._pulled_via_afc: bool = False

    def capture_baseline(self) -> Dict[str, str]:
        """Pulls the initial sandbox container and records SHA-256 digests of existing files."""
        baseline_dir = self._work_dir / "baseline"
        self._pull_container(baseline_dir)
        self._baseline_hashes = self._hash_directory(baseline_dir)
        return dict(self._baseline_hashes)

    def analyze_post_session(self) -> List[Finding]:
        """
        Pulls the post-exercise sandbox container, identifies newly created or
        modified files, scans them for plaintext secrets, and checks backup flags.
        """
        post_dir = self._work_dir / "post_session"
        self._pull_container(post_dir)
        post_hashes = self._hash_directory(post_dir)

        findings: List[Finding] = []
        for rel_path, current_hash in post_hashes.items():
            # If a baseline was captured, focus on files created or modified during the test session
            if self._baseline_hashes and self._baseline_hashes.get(rel_path) == current_hash:
                continue

            local_file = post_dir / rel_path
            if not local_file.is_file():
                continue

            has_sensitive_data = False
            if self._is_inspectable(local_file):
                storage_findings = self._scan_sandbox_file(local_file, rel_path)
                if storage_findings:
                    has_sensitive_data = True
                    findings.extend(storage_findings)

            # Check NSURLIsExcludedFromBackupKey for sensitive files inside backup-eligible folders.
            # AFC transfers (HouseArrestService) do not mirror iOS extended attributes onto the host,
            # so only assert missing exclusion when local xattrs are actually verifiable.
            if (
                has_sensitive_data
                and self._is_backup_eligible(rel_path)
                and self._can_verify_backup_xattr()
            ):
                if not self._is_excluded_from_backup(local_file, rel_path):
                    findings.append(self._build_backup_finding(rel_path))

        return findings

    def cleanup(self) -> None:
        if self._work_dir.exists():
            shutil.rmtree(self._work_dir, ignore_errors=True)

    def __enter__(self) -> "SandboxStorageMonitor":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.cleanup()

    def _pull_container(self, destination: Path) -> None:
        """
        Connects via HouseArrestService ('VendContainer' for debuggable apps or
        'VendDocuments' fallback) and mirrors the sandbox container locally.
        """
        if self.bridge is None:
            raise RuntimeError("IOSDeviceBridge is required to pull a live device container.")
        if destination.exists():
            shutil.rmtree(destination)
        destination.mkdir(parents=True, exist_ok=True)
        self._pulled_via_afc = True

        try:
            with HouseArrestService(lockdown=self.bridge.lockdown, bundle_id=self.bundle_id, cmd="VendContainer") as afc:
                afc.pull("/", str(destination))
        except Exception:
            # Fallback to VendDocuments if VendContainer is restricted on non-debuggable builds
            with HouseArrestService(lockdown=self.bridge.lockdown, bundle_id=self.bundle_id, cmd="VendDocuments") as afc:
                docs_dest = destination / "Documents"
                docs_dest.mkdir(parents=True, exist_ok=True)
                afc.pull("/Documents", str(docs_dest))

    def _scan_sandbox_file(self, file_path: Path, rel_path: str) -> List[Finding]:
        text_corpus = self._extract_file_text(file_path)
        if not text_corpus:
            return []

        results: List[Finding] = []
        for rule_name, (pattern, severity_override) in PLAINTEXT_STORAGE_PATTERNS.items():
            for match in pattern.finditer(text_corpus):
                raw_val = match.group(1) if match.lastindex else match.group(0)
                redacted = self._redact(raw_val)
                fp = ("TIR-IOS-DAST-002", rel_path, f"{rule_name}:{redacted}")
                if fp in self._seen_findings:
                    continue
                self._seen_findings.add(fp)

                results.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-DAST-002",
                        location=f"AppSandbox/{rel_path}",
                        evidence=f"Plaintext {rule_name} found at rest: {redacted}",
                        title_suffix=f"({rule_name})",
                        severity_override=severity_override,
                    )
                )
        return results

    def _extract_file_text(self, file_path: Path) -> str:
        suffix = file_path.suffix.lower()
        try:
            raw = file_path.read_bytes()

            # 1. Binary or XML Property Lists (NSUserDefaults, caches)
            if suffix == ".plist" or raw.startswith(b"bplist"):
                parsed = safe_plist_loads(raw, "sandbox_plist")
                return self._flatten_obj(parsed)

            # 2. SQLite / CoreData / WebKit IndexedDB Databases
            if suffix in {".sqlite", ".sqlite3", ".db"} or raw.startswith(b"SQLite format 3\x00"):
                if raw.startswith(b"SQLite format 3\x00"):
                    return self._dump_sqlite_text(file_path)
                return ""

            # 2b. Apple Binary Cookies (Cookies.binarycookies)
            if suffix == ".binarycookies" or raw.startswith(b"cook"):
                return self._parse_binary_cookies(raw)

            # 3. Realm / Binary Stores (extract printable UTF-8 strings >= 6 chars)
            if suffix == ".realm":
                chunks = re.findall(rb"[\x20-\x7e]{6,}", raw)
                return "\n".join(c.decode("ascii", errors="ignore") for c in chunks)

            # 4. Plaintext JSON / XML / TXT
            return raw.decode("utf-8", errors="ignore")
        except Exception:
            return ""

        return lines and "\n".join(lines) or ""

    @staticmethod
    def _parse_binary_cookies(raw: bytes) -> str:
        """Parses Apple BinaryCookies (`cook`) format into searchable key=value lines cleanly without external dependencies."""
        import struct

        if len(raw) < 12 or not raw.startswith(b"cook"):
            return ""
        try:
            num_pages = struct.unpack(">I", raw[4:8])[0]
            offset = 8 + (4 * num_pages)
            lines: List[str] = []
            for p_idx in range(min(num_pages, 64)):
                page_size = struct.unpack(">I", raw[8 + 4 * p_idx : 12 + 4 * p_idx])[0]
                page = raw[offset : offset + page_size]
                offset += page_size
                if len(page) < 8:
                    continue
                num_cookies = struct.unpack("<I", page[4:8])[0]
                for c_idx in range(min(num_cookies, 200)):
                    c_off = struct.unpack("<I", page[8 + 4 * c_idx : 12 + 4 * c_idx])[0]
                    if c_off + 44 > len(page):
                        continue
                    flags = struct.unpack("<I", page[c_off + 8 : c_off + 12])[0]
                    url_off, name_off, path_off, val_off = struct.unpack("<IIII", page[c_off + 16 : c_off + 32])
                    def _cstr(start: int) -> str:
                        if c_off + start >= len(page):
                            return ""
                        end = page.find(b"\x00", c_off + start)
                        return page[c_off + start : (end if end != -1 else len(page))].decode("utf-8", errors="ignore")
                    is_secure = bool(flags & 0x1)
                    is_httponly = bool(flags & 0x4)
                    lines.append(
                        f"[BinaryCookie] domain={_cstr(url_off)} name={_cstr(name_off)} path={_cstr(path_off)} "
                        f"secure={is_secure} httpOnly={is_httponly} value={_cstr(val_off)}"
                    )
            return "\n".join(lines)
        except Exception:
            return "\n".join(c.decode("ascii", errors="ignore") for c in re.findall(rb"[\x20-\x7e]{6,}", raw))

    @staticmethod
    def _dump_sqlite_text(db_path: Path) -> str:
        """Reads all user tables from a SQLite/CoreData database in read-only mode."""
        lines: List[str] = []
        uri = f"{db_path.resolve().as_uri()}?mode=ro"
        with sqlite3.connect(uri, uri=True) as conn:
            cursor = conn.cursor()
            tables = [
                row[0]
                for row in cursor.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';"
                ).fetchall()
            ]
            for table in tables:
                safe_table = table.replace('"', '""')
                col_info = cursor.execute(f'PRAGMA table_info("{safe_table}");').fetchall()
                col_names = [c[1] for c in col_info]
                rows = cursor.execute(f'SELECT * FROM "{safe_table}" LIMIT 500;').fetchall()
                for r in rows:
                    row_pairs: List[str] = []
                    for col, val in zip(col_names, r):
                        if val is None:
                            continue
                        if isinstance(val, (bytes, bytearray, memoryview)):
                            raw_blob = bytes(val)
                            if raw_blob.startswith(b"bplist"):
                                try:
                                    parsed_blob = safe_plist_loads(raw_blob, "sqlite_plist_blob")
                                    val_text = SandboxStorageMonitor._flatten_obj(parsed_blob)
                                except Exception:
                                    val_text = raw_blob.decode("utf-8", errors="ignore")
                            else:
                                val_text = raw_blob.decode("utf-8", errors="ignore")
                            if val_text.strip():
                                row_pairs.append(f"{col}={val_text}")
                        else:
                            row_pairs.append(f"{col}={val}")
                    if row_pairs:
                        lines.append(f"[{table}] " + ", ".join(row_pairs))
        return "\n".join(lines)

    @classmethod
    def _flatten_obj(cls, obj: object, prefix: str = "") -> str:
        lines: List[str] = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                key_path = f"{prefix}.{k}" if prefix else str(k)
                lines.append(cls._flatten_obj(v, key_path))
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                lines.append(cls._flatten_obj(item, f"{prefix}[{idx}]"))
        else:
            lines.append(f'{prefix} = "{obj}"')
        return "\n".join(lines)

    def _can_verify_backup_xattr(self) -> bool:
        return (
            not self._pulled_via_afc
            and hasattr(os, "listxattr")
            and hasattr(os, "getxattr")
        )

    def _is_excluded_from_backup(self, local_file: Path, rel_path: str) -> bool:
        """
        Checks NSURLIsExcludedFromBackupKey via extended attributes
        ('com.apple.MobileBackup') or Apple's backup exclusion plist metadata.
        """
        try:
            if hasattr(os, "listxattr") and hasattr(os, "getxattr"):
                attrs = os.listxattr(local_file)
                if "com.apple.MobileBackup" in attrs:
                    val = os.getxattr(local_file, "com.apple.MobileBackup")
                    if val in {b"1", b"\x01", b"true"}:
                        return True
        except OSError:
            pass

        # Fallback: check if parent directory itself carries the backup exclusion xattr
        parent = local_file.parent
        try:
            if hasattr(os, "getxattr"):
                val = os.getxattr(parent, "com.apple.MobileBackup")
                if val in {b"1", b"\x01", b"true"}:
                    return True
        except OSError:
            pass

        return False

    def _build_backup_finding(self, rel_path: str) -> Finding:
        return self.registry.build_finding(
            rule_id="TIR-IOS-DAST-003",
            location=f"AppSandbox/{rel_path}",
            evidence=(
                f"Sensitive file '{rel_path}' resides in a backup-eligible directory "
                "without NSURLIsExcludedFromBackupKey (com.apple.MobileBackup) set."
            ),
        )

    @staticmethod
    def _is_inspectable(file_path: Path) -> bool:
        if file_path.suffix.lower() in INSPECTABLE_EXTENSIONS:
            return True
        # Also inspect extensionless files under Library/Preferences or Documents
        return file_path.stat().st_size <= 2 * 1024 * 1024

    @staticmethod
    def _is_backup_eligible(rel_path: str) -> bool:
        normalized = rel_path.lstrip("/")
        if normalized.startswith("Library/Caches") or normalized.startswith("tmp"):
            return False
        return any(normalized.startswith(root) for root in BACKUP_ELIGIBLE_ROOTS)

    @staticmethod
    def _hash_directory(root_dir: Path) -> Dict[str, str]:
        hashes: Dict[str, str] = {}
        if not root_dir.exists():
            return hashes
        for path in root_dir.rglob("*"):
            if path.is_file():
                rel = path.relative_to(root_dir).as_posix()
                digest = hashlib.sha256()
                with open(path, "rb") as f:
                    for chunk in iter(lambda: f.read(65536), b""):
                        digest.update(chunk)
                hashes[rel] = digest.hexdigest()
        return hashes

    @staticmethod
    def _classify_storage_location(rel_path: str, file_path: Path) -> str:
        norm = rel_path.replace("\\", "/").lstrip("/")
        lower = norm.lower()
        if "splashboard/snapshots" in lower or "snapshots" in lower or (lower.endswith((".png", ".jpg", ".ktx")) and "snapshot" in lower):
            return "Screenshots"
        if "library/keyboard" in lower or lower.startswith("keyboard/"):
            return "Keyboard Cache"
        if lower.endswith("cookies.binarycookies") or "/cookies/" in f"/{lower}":
            return "Cookies"
        if "library/webkit" in lower or "localstorage" in lower or "indexeddb" in lower or "websitedata" in lower:
            return "WebKit Storage"
        if "nsurlcredentialstorage" in lower or "credentialstorage" in lower:
            return "Credential Storage"
        if "manifest.db" in lower:
            return "Backups"
        if norm.startswith("Library/Preferences") and lower.endswith(".plist"):
            return "UserDefaults"
        if lower.endswith((".sqlite", ".sqlite3", ".db", ".momd")) and ("coredata" in lower or "application support" in lower):
            return "Core Data"
        if norm.startswith("Library/Caches"):
            return "Cache"
        if lower.endswith((".sqlite", ".sqlite3", ".db", ".realm")):
            return "SQLite"
        if norm.startswith("tmp") or norm.startswith("Library/tmp"):
            return "Temporary Files"
        if lower.endswith(".log") or "/logs/" in f"/{lower}":
            return "Logs"
        return "Application Files"

    def assess_storage_container(
        self,
        container_root: Path,
        keychain_entries: Optional[List[Dict[str, Any]]] = None,
        pasteboard_events: Optional[List[Dict[str, Any]]] = None,
        snapshot_events: Optional[List[Dict[str, Any]]] = None,
        post_logout_dir: Optional[Path] = None,
        post_expiry_dir: Optional[Path] = None,
        post_termination_dir: Optional[Path] = None,
        app_group_dirs: Optional[List[Path]] = None,
        secure_enclave_used: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        GAP 03: Comprehensive Keychain & iOS local storage assessment across all 11+
        storage categories. Distinguishes neutral discovered location inventory from
        demonstrated security weaknesses.
        """
        root = Path(container_root)
        discovered_locations: List[Dict[str, Any]] = []
        findings: List[Finding] = []

        def _scan_root(scan_dir: Path, label_prefix: str = "AppSandbox") -> None:
            if not scan_dir.is_dir():
                return
            for p in sorted(scan_dir.rglob("*")):
                if not p.is_file():
                    continue
                rel = p.relative_to(scan_dir).as_posix()
                loc_cat = "Shared App Group" if label_prefix != "AppSandbox" else self._classify_storage_location(rel, p)
                raw_head = b""
                try:
                    with open(p, "rb") as fh:
                        raw_head = fh.read(32)
                except OSError:
                    continue
                is_plaintext_sqlite = raw_head.startswith(b"SQLite format 3\x00")
                is_sqlcipher = p.suffix.lower() in {".sqlite", ".sqlite3", ".db"} and len(raw_head) >= 16 and not is_plaintext_sqlite
                backup_excluded = self._is_excluded_from_backup(p, rel) if os.name != "nt" else None
                discovered_locations.append(
                    {
                        "category": loc_cat,
                        "location": f"{label_prefix}/{rel}",
                        "size_bytes": p.stat().st_size,
                        "unencrypted_sqlite": is_plaintext_sqlite,
                        "encrypted_sqlite_or_sqlcipher": is_sqlcipher,
                        "backup_eligible": self._is_backup_eligible(rel),
                        "backup_excluded": backup_excluded,
                    }
                )
                if self._is_inspectable(p):
                    file_findings = self._scan_sandbox_file(p, rel if label_prefix == "AppSandbox" else f"{label_prefix}/{rel}")
                    for f in file_findings:
                        if loc_cat in {"Cache", "Temporary Files"}:
                            f.evidence = f"[{loc_cat} retention] {f.evidence}"
                        findings.append(f)

                if loc_cat == "Screenshots" and p.stat().st_size > 0:
                    findings.append(
                        self.registry.build_finding(
                            rule_id="TIR-IOS-DAST-005",
                            location=f"{label_prefix}/{rel}",
                            evidence=f"Persisted application background snapshot found ({p.stat().st_size} bytes).",
                            title_suffix="(Persisted UI Snapshot)",
                        )
                    )

        _scan_root(root, "AppSandbox")
        for idx, grp_dir in enumerate(app_group_dirs or [], start=1):
            _scan_root(Path(grp_dir), label_prefix=f"AppGroup-{idx}")

        if keychain_entries is not None or snapshot_events is not None:
            kc = KeychainAndSnapshotAuditor(self.registry)
            if keychain_entries:
                for entry in keychain_entries:
                    discovered_locations.append(
                        {
                            "category": "Keychain",
                            "location": f"iOS Keychain ({entry.get('svce') or entry.get('kSecAttrService') or 'default'})",
                            "accessibility": entry.get("pdmn") or entry.get("kSecAttrAccessible") or "unset",
                        }
                    )
                kc.audit_keychain_dump(keychain_entries)
            for ev in snapshot_events or []:
                discovered_locations.append({"category": "Screenshots", "location": ev.get("location", "UIWindow")})
                kc.process_frida_payload(ev)
            findings.extend(kc.get_findings())

        for pb in pasteboard_events or []:
            discovered_locations.append({"category": "Clipboard", "location": pb.get("location", "UIPasteboard")})
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-DAST-013",
                    location=pb.get("location", "UIPasteboard"),
                    evidence=pb.get("evidence", "Sensitive string written to global UIPasteboard."),
                )
            )

        for lifecycle_label, ldir in (
            ("Post-Logout Retention", post_logout_dir),
            ("Post-Session-Expiry Retention", post_expiry_dir),
            ("Post-Termination Retention", post_termination_dir),
        ):
            if ldir and Path(ldir).is_dir():
                from tir_ios.modules.dast.session_auditor import SessionLifecycleAuditor

                lf_findings = SessionLifecycleAuditor(self.registry).audit_post_logout_storage(Path(ldir))
                for lf in lf_findings:
                    lf.evidence = f"[{lifecycle_label}] {lf.evidence}"
                    lf.title = f"{lf.title} ({lifecycle_label})"
                    findings.append(lf)

        if secure_enclave_used is False and keychain_entries:
            discovered_locations.append(
                {
                    "category": "Keychain",
                    "location": "Secure Enclave",
                    "secure_enclave_indicated": False,
                }
            )

        if any(loc.get("backup_eligible") for loc in discovered_locations):
            discovered_locations.append(
                {
                    "category": "Backups",
                    "location": "iCloud / Finder Backup Eligible Paths",
                    "eligible_files": sum(1 for loc in discovered_locations if loc.get("backup_eligible")),
                }
            )

        categories_covered = sorted({loc["category"] for loc in discovered_locations})
        return {
            "discovered_locations": discovered_locations,
            "categories_covered": categories_covered,
            "total_locations_inventoried": len(discovered_locations),
            "total_weaknesses_confirmed": len(findings),
            "secure_enclave_indicated": secure_enclave_used,
            "findings": findings,
        }

    @staticmethod
    def _redact(value: str) -> str:
        if len(value) <= 10:
            return value[:2] + "*" * (len(value) - 2)
        return f"{value[:4]}...{value[-4:]}"