"""SQLite persistence layer with schema migrations (v1 -> v2), WAL mode, and atomic backups."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional
import uuid

from tir_ios.core.exceptions import DatabaseError
from tir_ios.core.models import Finding, ScanReport, normalize_lifecycle_status


SCHEMA_VERSION = 3

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS clients (
    client_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS engagements (
    engagement_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    app_id TEXT,
    version_id TEXT,
    profile TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    report_extra_json TEXT,
    FOREIGN KEY (client_id) REFERENCES clients(client_id)
);

CREATE TABLE IF NOT EXISTS applications (
    app_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    bundle_id TEXT NOT NULL,
    app_name TEXT NOT NULL,
    UNIQUE(client_id, bundle_id),
    FOREIGN KEY (client_id) REFERENCES clients(client_id)
);

CREATE TABLE IF NOT EXISTS application_versions (
    version_id TEXT PRIMARY KEY,
    app_id TEXT NOT NULL,
    version TEXT NOT NULL,
    build_number TEXT,
    min_os_version TEXT,
    sha256 TEXT,
    architectures_json TEXT,
    inventory_json TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (app_id) REFERENCES applications(app_id)
);

CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    device_name TEXT,
    product_type TEXT,
    ios_version TEXT,
    build_number TEXT,
    jailbreak_status TEXT,
    environment TEXT,
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS test_cases (
    testcase_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    mode TEXT NOT NULL,
    owasp_mapping_json TEXT
);

CREATE TABLE IF NOT EXISTS test_executions (
    execution_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    testcase_id TEXT NOT NULL,
    status TEXT NOT NULL,
    reason TEXT,
    executed_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id),
    FOREIGN KEY (testcase_id) REFERENCES test_cases(testcase_id)
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    version_id TEXT,
    finding_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    cvss_score REAL NOT NULL,
    masvs_category TEXT,
    mastg_test_id TEXT,
    phase TEXT,
    location TEXT,
    evidence TEXT,
    remediation TEXT,
    validation_status TEXT,
    confidence TEXT,
    retest_status TEXT,
    lifecycle_status TEXT,
    raw_json TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id)
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    testcase_id TEXT,
    artifact_type TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    file_path TEXT,
    timestamp TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id)
);

CREATE TABLE IF NOT EXISTS remediations (
    remediation_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    status TEXT NOT NULL,
    notes TEXT,
    updated_by TEXT,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id)
);

CREATE TABLE IF NOT EXISTS finding_status_history (
    history_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    old_status TEXT,
    new_status TEXT NOT NULL,
    actor TEXT NOT NULL,
    notes TEXT,
    changed_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id)
);

CREATE TABLE IF NOT EXISTS retests (
    retest_id TEXT PRIMARY KEY,
    baseline_engagement_id TEXT NOT NULL,
    target_engagement_id TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    diff_json TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_configurations (
    config_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    config_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id)
);

CREATE TABLE IF NOT EXISTS assessment_logs (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id TEXT NOT NULL,
    message TEXT NOT NULL,
    logged_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id)
);

CREATE TABLE IF NOT EXISTS external_tool_executions (
    exec_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    status TEXT NOT NULL,
    details TEXT,
    executed_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id)
);
"""


class AssessmentDatabase:
    """SQLite persistence store covering all 14 TIRiOS engagement entities."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @property
    def schema_version(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
            return int(row["v"] or 0) if row else 0

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        return conn

    def _init_schema(self) -> None:
        try:
            with self._connect() as conn:
                conn.executescript(SCHEMA_SQL)
                self._migrate_to_v2(conn)
                self._migrate_to_v3(conn)
                existing = conn.execute(
                    "SELECT version FROM schema_migrations WHERE version = ?", (SCHEMA_VERSION,)
                ).fetchone()
                if not existing:
                    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    conn.execute(
                        "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                        (SCHEMA_VERSION, now),
                    )
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to initialize SQLite schema: {exc}") from exc

    @staticmethod
    def _migrate_to_v2(conn: sqlite3.Connection) -> None:
        """Upgrades legacy v1 SQLite databases in-place without losing historical data."""
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(engagements)").fetchall()}
        if "app_id" not in cols:
            conn.execute("ALTER TABLE engagements ADD COLUMN app_id TEXT;")
        if "version_id" not in cols:
            conn.execute("ALTER TABLE engagements ADD COLUMN version_id TEXT;")
        if "report_extra_json" not in cols:
            conn.execute("ALTER TABLE engagements ADD COLUMN report_extra_json TEXT;")

        # Backfill version_id and app_id for any legacy v1 engagement rows
        legacy_rows = conn.execute(
            "SELECT engagement_id, client_id FROM engagements WHERE version_id IS NULL OR app_id IS NULL"
        ).fetchall()
        for row in legacy_rows:
            eng_id = row["engagement_id"]
            f_row = conn.execute(
                "SELECT version_id FROM findings WHERE engagement_id = ? AND version_id IS NOT NULL LIMIT 1",
                (eng_id,),
            ).fetchone()
            ver_id = f_row["version_id"] if f_row else None
            app_id = None
            if ver_id:
                v_row = conn.execute("SELECT app_id FROM application_versions WHERE version_id = ?", (ver_id,)).fetchone()
                app_id = v_row["app_id"] if v_row else None
            if app_id or ver_id:
                conn.execute(
                    "UPDATE engagements SET app_id = COALESCE(app_id, ?), version_id = COALESCE(version_id, ?) WHERE engagement_id = ?",
                    (app_id, ver_id, eng_id),
                )

    @staticmethod
    def _migrate_to_v3(conn: sqlite3.Connection) -> None:
        """Upgrades v1/v2 databases to v3 with finding lifecycle columns and status audit trail."""
        f_cols = {row["name"] for row in conn.execute("PRAGMA table_info(findings)").fetchall()}
        if "lifecycle_status" not in f_cols:
            conn.execute("ALTER TABLE findings ADD COLUMN lifecycle_status TEXT;")
        r_cols = {row["name"] for row in conn.execute("PRAGMA table_info(remediations)").fetchall()}
        if "updated_by" not in r_cols:
            conn.execute("ALTER TABLE remediations ADD COLUMN updated_by TEXT;")
        rt_cols = {row["name"] for row in conn.execute("PRAGMA table_info(retests)").fetchall()}
        if "diff_json" not in rt_cols:
            conn.execute("ALTER TABLE retests ADD COLUMN diff_json TEXT;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS finding_status_history (
                history_id TEXT PRIMARY KEY,
                engagement_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                old_status TEXT,
                new_status TEXT NOT NULL,
                actor TEXT NOT NULL,
                notes TEXT,
                changed_at TEXT NOT NULL,
                FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id)
            )
            """
        )

    def verify_integrity(self) -> Dict[str, Any]:
        """Executes SQLite PRAGMA integrity_check."""
        try:
            with self._connect() as conn:
                rows = [r[0] for r in conn.execute("PRAGMA integrity_check;").fetchall()]
            ok = rows == ["ok"]
            return {"ok": ok, "details": rows}
        except sqlite3.Error as exc:
            return {"ok": False, "details": [str(exc)]}

    def save_assessment(
        self,
        report: ScanReport,
        config_dict: Optional[Dict[str, Any]] = None,
        device_info: Optional[Dict[str, Any]] = None,
        external_tools: Optional[List[Dict[str, str]]] = None,
    ) -> str:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        eng_id = report.engagement_id or f"ENG-{uuid.uuid4().hex[:8].upper()}"
        client_name = report.client_name or "Internal Security Assessment"

        extra_payload = {
            "permissions": report.permissions,
            "sbom": report.sbom,
            "attack_surface": report.attack_surface,
            "assessment_summary": report.assessment_summary,
            "execution_log": report.execution_log,
            "target_os_version": report.target_os_version,
            "team_id": report.team_id,
        }

        try:
            with self._connect() as conn:
                row = conn.execute("SELECT client_id FROM clients WHERE name = ?", (client_name,)).fetchone()
                if row:
                    client_id = row["client_id"]
                else:
                    client_id = f"CLI-{uuid.uuid4().hex[:8].upper()}"
                    conn.execute(
                        "INSERT INTO clients (client_id, name, created_at) VALUES (?, ?, ?)",
                        (client_id, client_name, now),
                    )

                app_row = conn.execute(
                    "SELECT app_id FROM applications WHERE client_id = ? AND bundle_id = ?",
                    (client_id, report.bundle_id),
                ).fetchone()
                if app_row:
                    app_id = app_row["app_id"]
                else:
                    app_id = f"APP-{uuid.uuid4().hex[:8].upper()}"
                    conn.execute(
                        "INSERT INTO applications (app_id, client_id, bundle_id, app_name) VALUES (?, ?, ?, ?)",
                        (app_id, client_id, report.bundle_id, report.app_name),
                    )

                version_id = f"VER-{uuid.uuid4().hex[:8].upper()}"
                conn.execute(
                    """
                    INSERT INTO application_versions (
                        version_id, app_id, version, build_number, min_os_version, sha256,
                        architectures_json, inventory_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        version_id,
                        app_id,
                        report.bundle_version,
                        report.build_number,
                        report.min_os_version,
                        report.app_sha256,
                        json.dumps(report.architectures),
                        json.dumps(report.inventory),
                        now,
                    ),
                )

                conn.execute(
                    """
                    INSERT INTO engagements (
                        engagement_id, client_id, app_id, version_id, profile, status,
                        started_at, completed_at, report_extra_json
                    ) VALUES (?, ?, ?, ?, ?, 'Completed', ?, ?, ?)
                    ON CONFLICT(engagement_id) DO UPDATE SET
                        client_id=excluded.client_id,
                        app_id=excluded.app_id,
                        version_id=excluded.version_id,
                        profile=excluded.profile,
                        status='Completed',
                        completed_at=excluded.completed_at,
                        report_extra_json=excluded.report_extra_json
                    """,
                    (eng_id, client_id, app_id, version_id, report.profile, now, now, json.dumps(extra_payload)),
                )

                if device_info:
                    dev_id = str(device_info.get("privacy_device_id") or device_info.get("udid") or f"DEV-{uuid.uuid4().hex[:8]}")
                    conn.execute(
                        """
                        INSERT INTO devices (device_id, device_name, product_type, ios_version, build_number, jailbreak_status, environment, recorded_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(device_id) DO UPDATE SET ios_version=excluded.ios_version, recorded_at=excluded.recorded_at
                        """,
                        (
                            dev_id,
                            device_info.get("device_name", "Unknown"),
                            device_info.get("product_type", "Unknown"),
                            device_info.get("ios_version", "Unknown"),
                            device_info.get("build_number") or device_info.get("build_version", "Unknown"),
                            device_info.get("jailbreak_status", "Unknown"),
                            device_info.get("testing_environment") or device_info.get("environment", "Physical"),
                            now,
                        ),
                    )

                # Idempotent re-save cleanup for engagement_id
                conn.execute("DELETE FROM findings WHERE engagement_id = ?", (eng_id,))
                conn.execute("DELETE FROM remediations WHERE engagement_id = ?", (eng_id,))
                conn.execute("DELETE FROM test_executions WHERE engagement_id = ?", (eng_id,))
                conn.execute("DELETE FROM evidence WHERE engagement_id = ?", (eng_id,))

                for tc in report.testcase_results:
                    tc_id = tc["testcase_id"]
                    conn.execute(
                        """
                        INSERT INTO test_cases (testcase_id, name, category, mode, owasp_mapping_json)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(testcase_id) DO UPDATE SET name=excluded.name
                        """,
                        (tc_id, tc["name"], tc["category"], tc["mode"], json.dumps(tc.get("owasp_mapping", {}))),
                    )
                    conn.execute(
                        """
                        INSERT INTO test_executions (execution_id, engagement_id, testcase_id, status, reason, executed_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (f"EX-{uuid.uuid4().hex[:8].upper()}", eng_id, tc_id, tc["status"], tc.get("reason", ""), now),
                    )

                for f in report.findings:
                    f_dict = f.to_dict()
                    conn.execute(
                        """
                        INSERT INTO findings (
                            id, engagement_id, version_id, finding_id, fingerprint, title, severity, cvss_score,
                            masvs_category, mastg_test_id, phase, location, evidence, remediation,
                            validation_status, confidence, retest_status, lifecycle_status, raw_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f"FND-{uuid.uuid4().hex[:10].upper()}",
                            eng_id,
                            version_id,
                            f.finding_id,
                            f.fingerprint,
                            f.title,
                            f.severity.value,
                            f.cvss_score,
                            f.masvs_category,
                            f.mastg_test_id,
                            f.phase,
                            f.location,
                            f.evidence,
                            f.remediation,
                            f.validation_status,
                            f.confidence,
                            f.retest_status,
                            f.lifecycle_status,
                            json.dumps(f_dict),
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO remediations (remediation_id, engagement_id, fingerprint, finding_id, status, notes, updated_by, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f"REM-{uuid.uuid4().hex[:8].upper()}",
                            eng_id,
                            f.fingerprint,
                            f.finding_id,
                            f.lifecycle_status or f.retest_status,
                            "",
                            "orchestrator",
                            now,
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO finding_status_history (
                            history_id, engagement_id, fingerprint, old_status, new_status, actor, notes, changed_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f"HIST-{uuid.uuid4().hex[:8].upper()}",
                            eng_id,
                            f.fingerprint,
                            None,
                            f.lifecycle_status or "Detected",
                            "orchestrator",
                            f"Initial assessment ({report.profile})",
                            now,
                        ),
                    )

                for ev in report.evidence_items:
                    conn.execute(
                        """
                        INSERT INTO evidence (evidence_id, engagement_id, finding_id, testcase_id, artifact_type, sha256, file_path, timestamp, raw_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ev["evidence_id"],
                            eng_id,
                            ev["finding_id"],
                            ev.get("testcase_id", ""),
                            ev["artifact_type"],
                            ev["sha256"],
                            ev.get("file_path", ""),
                            ev["timestamp"],
                            json.dumps(ev),
                        ),
                    )

                if config_dict is not None:
                    conn.execute(
                        "INSERT INTO tool_configurations (config_id, engagement_id, config_json, created_at) VALUES (?, ?, ?, ?)",
                        (f"CFG-{uuid.uuid4().hex[:8].upper()}", eng_id, json.dumps(config_dict), now),
                    )

                for msg in report.execution_log:
                    conn.execute(
                        "INSERT INTO assessment_logs (engagement_id, message, logged_at) VALUES (?, ?, ?)",
                        (eng_id, msg, now),
                    )

                for tool in external_tools or []:
                    conn.execute(
                        "INSERT INTO external_tool_executions (exec_id, engagement_id, tool_name, status, details, executed_at) VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            f"TOOL-{uuid.uuid4().hex[:8].upper()}",
                            eng_id,
                            tool.get("tool_name", "unknown"),
                            tool.get("status", "unknown"),
                            tool.get("details", ""),
                            now,
                        ),
                    )

            return eng_id
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to persist engagement '{eng_id}': {exc}") from exc

    def load_engagement_report(self, engagement_id: str) -> ScanReport:
        with self._connect() as conn:
            eng = conn.execute(
                """
                SELECT e.engagement_id, e.profile, e.report_extra_json, c.name AS client_name,
                       COALESCE(a.bundle_id, a_fallback.bundle_id) AS bundle_id,
                       COALESCE(a.app_name, a_fallback.app_name) AS app_name,
                       v.version, v.build_number, v.min_os_version, v.sha256, v.architectures_json, v.inventory_json
                FROM engagements e
                JOIN clients c ON e.client_id = c.client_id
                LEFT JOIN application_versions v ON e.version_id = v.version_id
                LEFT JOIN applications a ON e.app_id = a.app_id
                LEFT JOIN applications a_fallback ON e.app_id IS NULL AND a_fallback.client_id = c.client_id
                WHERE e.engagement_id = ?
                LIMIT 1
                """,
                (engagement_id,),
            ).fetchone()
            if not eng:
                raise DatabaseError(f"Engagement not found: {engagement_id}")

            extra = json.loads(eng["report_extra_json"] or "{}")

            finding_rows = conn.execute(
                "SELECT raw_json, retest_status, validation_status FROM findings WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchall()
            findings: List[Finding] = []
            for r in finding_rows:
                f_obj = Finding.from_dict(json.loads(r["raw_json"]))
                if r["retest_status"]:
                    f_obj.retest_status = r["retest_status"]
                if r["validation_status"]:
                    f_obj.validation_status = r["validation_status"]
                findings.append(f_obj)

            ev_rows = conn.execute("SELECT raw_json FROM evidence WHERE engagement_id = ?", (engagement_id,)).fetchall()
            evidence_items = [json.loads(r["raw_json"]) for r in ev_rows]

            tc_rows = conn.execute(
                """
                SELECT te.testcase_id, tc.name, tc.category, tc.mode, te.status, te.reason, tc.owasp_mapping_json
                FROM test_executions te
                JOIN test_cases tc ON te.testcase_id = tc.testcase_id
                WHERE te.engagement_id = ?
                """,
                (engagement_id,),
            ).fetchall()
            testcase_results = [
                {
                    "testcase_id": r["testcase_id"],
                    "name": r["name"],
                    "category": r["category"],
                    "mode": r["mode"],
                    "status": r["status"],
                    "reason": r["reason"],
                    "owasp_mapping": json.loads(r["owasp_mapping_json"] or "{}"),
                }
                for r in tc_rows
            ]

            return ScanReport(
                app_name=eng["app_name"] or "Unknown",
                bundle_id=eng["bundle_id"] or "Unknown",
                bundle_version=eng["version"] or "Unknown",
                build_number=eng["build_number"] or "Unknown",
                min_os_version=eng["min_os_version"] or "Unknown",
                target_os_version=extra.get("target_os_version", "Unknown"),
                team_id=extra.get("team_id", ""),
                architectures=json.loads(eng["architectures_json"] or "[]"),
                findings=findings,
                engagement_id=eng["engagement_id"],
                client_name=eng["client_name"],
                profile=eng["profile"],
                app_sha256=eng["sha256"] or "",
                inventory=json.loads(eng["inventory_json"] or "{}"),
                permissions=extra.get("permissions", []),
                sbom=extra.get("sbom", {}),
                testcase_results=testcase_results,
                evidence_items=evidence_items,
                attack_surface=extra.get("attack_surface", {}),
                execution_log=extra.get("execution_log", []),
                assessment_summary=extra.get("assessment_summary", {}),
            )

    def list_engagements(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT e.engagement_id, c.name AS client_name, e.profile, e.status, e.started_at, e.completed_at,
                       (SELECT COUNT(*) FROM findings f WHERE f.engagement_id = e.engagement_id) AS finding_count
                FROM engagements e
                JOIN clients c ON e.client_id = c.client_id
                ORDER BY e.started_at DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def record_retest(
        self,
        baseline_id: str,
        target_id: str,
        summary: Dict[str, Any],
        diff_payload: Optional[Dict[str, Any]] = None,
    ) -> str:
        retest_id = f"RET-{uuid.uuid4().hex[:8].upper()}"
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO retests (retest_id, baseline_engagement_id, target_engagement_id, summary_json, diff_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (retest_id, baseline_id, target_id, json.dumps(summary), json.dumps(diff_payload or {}), now),
            )
        return retest_id

    def update_remediation_status(
        self,
        engagement_id: str,
        fingerprint: str,
        status: str,
        notes: str = "",
        actor: str = "assessor",
    ) -> None:
        canonical = normalize_lifecycle_status(status)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._connect() as conn:
            rem_cur = conn.execute(
                "UPDATE remediations SET status = ?, notes = ?, updated_by = ?, updated_at = ? WHERE engagement_id = ? AND fingerprint = ?",
                (canonical, notes, actor, now, engagement_id, fingerprint),
            )
            val_status = None
            if canonical == "Confirmed":
                val_status = "Confirmed"
            elif canonical in {"False positive", "Suppressed"}:
                val_status = "False Positive"
            elif canonical == "Suspected":
                val_status = "Suspected"

            rows = conn.execute(
                "SELECT id, raw_json, validation_status, lifecycle_status, retest_status FROM findings WHERE engagement_id = ? AND fingerprint = ?",
                (engagement_id, fingerprint),
            ).fetchall()
            if not rows and rem_cur.rowcount == 0:
                raise DatabaseError(f"Finding '{fingerprint}' not found in engagement '{engagement_id}'.")

            for r in rows:
                payload = json.loads(r["raw_json"])
                old_status = r["lifecycle_status"] or payload.get("lifecycle_status") or r["retest_status"] or "Detected"
                # Preserve exact 'Fixed' / 'Reopened' / 'Retest pending' for retest workflows, else keep canonical
                retest_val = status if status in {"Open", "Confirmed", "False Positive", "Fixed", "Partially Fixed", "Reopened", "Retest pending"} else canonical
                payload["retest_status"] = retest_val
                payload["lifecycle_status"] = canonical
                effective_val = val_status or r["validation_status"] or payload.get("validation_status", "Suspected")
                payload["validation_status"] = effective_val
                hist_entry = {
                    "old_status": old_status,
                    "new_status": canonical,
                    "actor": actor,
                    "notes": notes,
                    "timestamp": now,
                }
                history_list = list(payload.get("status_history", []))
                history_list.append(hist_entry)
                payload["status_history"] = history_list
                conn.execute(
                    "UPDATE findings SET retest_status = ?, validation_status = ?, lifecycle_status = ?, raw_json = ? WHERE id = ?",
                    (retest_val, effective_val, canonical, json.dumps(payload), r["id"]),
                )
                conn.execute(
                    """
                    INSERT INTO finding_status_history (
                        history_id, engagement_id, fingerprint, old_status, new_status, actor, notes, changed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"HIST-{uuid.uuid4().hex[:8].upper()}",
                        engagement_id,
                        fingerprint,
                        old_status,
                        canonical,
                        actor,
                        notes,
                        now,
                    ),
                )

    def get_status_history(self, engagement_id: str, fingerprint: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if fingerprint:
                rows = conn.execute(
                    "SELECT * FROM finding_status_history WHERE engagement_id = ? AND fingerprint = ? ORDER BY changed_at ASC",
                    (engagement_id, fingerprint),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM finding_status_history WHERE engagement_id = ? ORDER BY changed_at ASC",
                    (engagement_id,),
                ).fetchall()
            return [dict(r) for r in rows]

    def update_testcase_status(self, engagement_id: str, testcase_id: str, status: str, reason: str = "") -> None:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE test_executions SET status = ?, reason = ?, executed_at = ? WHERE engagement_id = ? AND testcase_id = ?",
                (status, reason, now, engagement_id, testcase_id),
            )
            if cur.rowcount == 0:
                raise DatabaseError(f"Test case '{testcase_id}' not found in engagement '{engagement_id}'.")

    def export_backup(self, destination: Path) -> Path:
        dest = Path(destination).resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as src_conn:
            with sqlite3.connect(str(dest)) as dst_conn:
                src_conn.backup(dst_conn)
        return dest
