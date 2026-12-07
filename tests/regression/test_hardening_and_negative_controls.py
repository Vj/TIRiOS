import json
from pathlib import Path
import plistlib
import sqlite3
import stat
import threading
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import zipfile

from click.testing import CliRunner
import pytest

from tests.fixtures.macho_builder import build_real_macho_arm64
from tests.fixtures.reference_apps import (
    build_secure_reference_target,
    build_vulnerable_reference_target,
)
from scripts.ios_entitlements_diff import compare_ipa_builds
from scripts.ios_privacy_manifest_audit import audit_ipa_privacy_manifests
from scripts.ios_recon_extractor import extract_recon
from tir_ios.cli import cli
from tir_ios.core import ipa_extractor
from tir_ios.core.configuration import AssessmentConfig
from tir_ios.core.exceptions import AcquisitionError, DatabaseError
from tir_ios.core.ipa_extractor import IPAExtractionError, IPAWorkspace
from tir_ios.core.orchestrator import AssessmentOrchestrator
from tir_ios.dashboard.server import create_dashboard_server
from tir_ios.database.store import AssessmentDatabase, SCHEMA_VERSION
from tir_ios.evidence.evidence_manager import EvidenceManager
from tir_ios.modules.dast.proxy_runner import ProxyProcessManager
from tir_ios.modules.dast.simulator import IOSSimulatorBridge
from tir_ios.modules.sast.dependency_scanner import DependencyAndSBOMScanner
from tir_ios.core.models import Finding, ScanReport, Severity


def test_ipa_workspace_rejects_symlinks_traversal_ratio_and_entry_limits(tmp_path: Path, monkeypatch):
    # 1. Symlink inside IPA
    sym_ipa = tmp_path / "sym.ipa"
    with zipfile.ZipFile(sym_ipa, "w") as zf:
        zi = zipfile.ZipInfo("Payload/Demo.app/evil_link")
        zi.create_system = 3
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(IPAExtractionError, match="symlink"):
        with IPAWorkspace(sym_ipa):
            pass

    # 2. Entry count cap
    many_ipa = tmp_path / "many.ipa"
    with zipfile.ZipFile(many_ipa, "w") as zf:
        for i in range(10):
            zf.writestr(f"Payload/Demo.app/f{i}.txt", b"a")
    monkeypatch.setattr(ipa_extractor, "MAX_ZIP_ENTRIES", 5)
    with pytest.raises(IPAExtractionError, match="entry limit"):
        with IPAWorkspace(many_ipa):
            pass
    monkeypatch.undo()

    # 3. Compression ratio bomb guard (> 1 MB entry with extreme ratio)
    bomb_ipa = tmp_path / "bomb.ipa"
    with zipfile.ZipFile(bomb_ipa, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Payload/Demo.app/blob.bin", b"\x00" * 1_100_000)
    with pytest.raises(IPAExtractionError, match="ratio"):
        with IPAWorkspace(bomb_ipa):
            pass

    # 4. Malicious CFBundleExecutable traversal
    trav_ipa = tmp_path / "trav.ipa"
    plist = {
        "CFBundleName": "Bad",
        "CFBundleIdentifier": "com.example.bad",
        "CFBundleShortVersionString": "1.0",
        "CFBundleExecutable": "../../evil",
    }
    with zipfile.ZipFile(trav_ipa, "w") as zf:
        zf.writestr("Payload/Bad.app/Info.plist", plistlib.dumps(plist))
    with pytest.raises(IPAExtractionError, match="CFBundleExecutable"):
        with IPAWorkspace(trav_ipa):
            pass


def test_input_validation_and_app_dir_guards(tmp_path: Path):
    # app_dir missing Info.plist
    empty_app = tmp_path / "Missing.app"
    empty_app.mkdir()
    orch = AssessmentOrchestrator(AssessmentConfig(engagement_id="ENG-ERR-1", workspace_dir=tmp_path, db_path=tmp_path / "e.db"))
    with pytest.raises((AcquisitionError, FileNotFoundError), match="Info.plist"):
        orch.run_assessment(app_dir=empty_app)

    # Malicious CFBundleExecutable in extracted .app
    bad_exe_app = tmp_path / "BadExe.app"
    bad_exe_app.mkdir()
    (bad_exe_app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": "../escape"}))
    with pytest.raises((AcquisitionError, ValueError), match="CFBundleExecutable"):
        orch.run_assessment(app_dir=bad_exe_app)

    # Path traversal engagement_id blocked in orchestrator and CLI
    bad_orch = AssessmentOrchestrator(AssessmentConfig(engagement_id="../pwn", workspace_dir=tmp_path, db_path=tmp_path / "e.db"))
    with pytest.raises(ValueError, match="engagement_id"):
        bad_orch.run_assessment(bundle_id="com.example.x")

    res = CliRunner().invoke(cli, ["assess", "--bundle-id", "com.example.x", "--engagement-id", "../pwn"])
    assert res.exit_code != 0

    # Simulator flag injection and proxy invalid port blocked
    with (
        patch("tir_ios.modules.dast.simulator.platform.system", return_value="Darwin"),
        patch("tir_ios.modules.dast.simulator.shutil.which", return_value="/usr/bin/xcrun"),
    ):
        sim = IOSSimulatorBridge(runner=lambda *a, **kw: SimpleNamespace(returncode=0, stdout="", stderr=""))
        with pytest.raises(ValueError, match="Invalid simulator UDID"):
            sim.launch_app("--help", "com.example.app")

    with pytest.raises(ValueError, match="Invalid proxy port"):
        ProxyProcessManager(port=70000)

    # Advisory DB rejects malformed schema
    bad_adv = tmp_path / "bad_adv.json"
    bad_adv.write_text(json.dumps({"advisories": [{"package": "Foo"}]}), encoding="utf-8")
    with pytest.raises(ValueError, match="affected_below"):
        DependencyAndSBOMScanner.update_advisory_database(str(bad_adv), target_path=tmp_path / "target_adv.json")


def test_sqlite_v1_migration_multi_app_isolation_and_backup(tmp_path: Path):
    db_file = tmp_path / "legacy_v1.db"
    with sqlite3.connect(str(db_file)) as conn:
        conn.executescript(
            """
            CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
            INSERT INTO schema_migrations VALUES (1, '2026-01-01T00:00:00Z');
            CREATE TABLE clients (client_id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE engagements (engagement_id TEXT PRIMARY KEY, client_id TEXT NOT NULL, profile TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT NOT NULL, completed_at TEXT, FOREIGN KEY (client_id) REFERENCES clients(client_id));
            """
        )

    db = AssessmentDatabase(db_file)
    assert db.schema_version == SCHEMA_VERSION
    assert db.verify_integrity()["ok"] is True

    # Two distinct apps for the exact same client must remain isolated on load
    rep_a = ScanReport(
        app_name="AlphaApp",
        bundle_id="com.shared.alpha",
        bundle_version="1.0",
        min_os_version="15.0",
        engagement_id="ENG-ALPHA",
        client_name="SharedClient",
        findings=[Finding("TIR-IOS-SAST-001", "PIE", Severity.HIGH, 7.1, "MASVS-RESILIENCE-1", "MASTG-TEST-0086", "SAST", "Alpha", "ev", "rem")],
    )
    rep_b = ScanReport(
        app_name="BetaApp",
        bundle_id="com.shared.beta",
        bundle_version="2.4",
        min_os_version="16.0",
        engagement_id="ENG-BETA",
        client_name="SharedClient",
    )
    db.save_assessment(rep_a)
    db.save_assessment(rep_b)

    loaded_a = db.load_engagement_report("ENG-ALPHA")
    loaded_b = db.load_engagement_report("ENG-BETA")
    assert loaded_a.bundle_id == "com.shared.alpha" and loaded_a.bundle_version == "1.0"
    assert loaded_b.bundle_id == "com.shared.beta" and loaded_b.bundle_version == "2.4"

    backup_db = db.export_backup(tmp_path / "backup.db")
    assert AssessmentDatabase(backup_db).load_engagement_report("ENG-ALPHA").app_name == "AlphaApp"

    # Strict missing-row errors + CLI non-zero exit on triage
    with pytest.raises(DatabaseError):
        db.update_remediation_status("ENG-ALPHA", "nonexistent-fp", "Fixed")
    triage_res = CliRunner().invoke(
        cli,
        ["triage", "--engagement-id", "ENG-ALPHA", "--db", str(db_file), "--fingerprint", "missing-fp", "--status", "Fixed"],
    )
    assert triage_res.exit_code != 0


def test_evidence_tamper_detection_and_checkpoint_sha_mismatch(tmp_path: Path, build_sample_ipa):
    ev_dir = tmp_path / "ev"
    mgr = EvidenceManager(ev_dir, redact=True)
    item = mgr.record_text_evidence("TC-IOS-SEC-001", "TIR-IOS-SAST-020", "text", "Secret snippet", "token=abc123456")
    assert mgr.verify_integrity()["verified"] is True

    zip_p = mgr.export_evidence_zip(tmp_path / "ev.zip")
    assert EvidenceManager.verify_evidence_zip(zip_p)["verified"] is True

    # Tamper disk artifact
    Path(item.file_path).write_text("TAMPERED", encoding="utf-8")
    tamper_res = mgr.verify_integrity()
    assert tamper_res["verified"] is False
    assert item.evidence_id in tamper_res["mismatches"]

    # Tamper checkpoint SHA mismatch check
    ipa1 = build_sample_ipa(info_plist_dict={"CFBundleShortVersionString": "1.0"})
    ipa2_dir = tmp_path / "app2"
    ipa2_dir.mkdir()
    ipa2 = ipa2_dir / "App2.ipa"
    with zipfile.ZipFile(ipa2, "w") as zf:
        zf.writestr(
            "Payload/App2.app/Info.plist",
            plistlib.dumps(
                {
                    "CFBundleName": "App2",
                    "CFBundleIdentifier": "com.example.app2",
                    "CFBundleShortVersionString": "2.0",
                    "CFBundleExecutable": "App2",
                }
            ),
        )
        zf.writestr("Payload/App2.app/App2", build_real_macho_arm64())

    cp_file = tmp_path / "cp.json"
    cp_file.write_text(json.dumps({"app_sha256": "0" * 64, "executed_modules": ["macho_inspector"], "raw_findings": []}), encoding="utf-8")
    orch = AssessmentOrchestrator(AssessmentConfig(engagement_id="ENG-CP-1", workspace_dir=tmp_path, db_path=tmp_path / "cp.db"))
    with pytest.raises(ValueError, match="SHA-256"):
        orch.run_assessment(ipa_path=ipa2, resume_checkpoint=cp_file)


def test_dashboard_csrf_root_confinement_headers_and_size_limit(tmp_path: Path, build_sample_ipa):
    db_file = tmp_path / "dash_sec.db"
    workspace = tmp_path / "allowed_ws"
    workspace.mkdir()
    outside_ipa = build_sample_ipa()

    server, port = create_dashboard_server(db_file, host="127.0.0.1", port=0, allowed_root=workspace)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        with urlopen(f"{base}/") as r:
            assert r.headers.get("X-Content-Type-Options") == "nosniff"
            assert r.headers.get("X-Frame-Options") == "DENY"
            assert r.headers.get("Cache-Control") == "no-store"

        # 1. Missing CSRF token -> 403
        bad_req = Request(
            f"{base}/api/triage",
            method="POST",
            data=b'{"engagement_id":"X","fingerprint":"Y","status":"Fixed"}',
            headers={"Content-Type": "application/json"},
        )
        with pytest.raises(HTTPError) as exc:
            urlopen(bad_req)
        assert exc.value.code == 403

        # 2. Path outside allowed_root -> 403
        root_req = Request(
            f"{base}/api/assessments/start",
            method="POST",
            data=json.dumps({"engagement_id": "ENG-1", "ipa_path": str(outside_ipa)}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-TIRiOS-Token": server.auth_token},
        )
        with pytest.raises(HTTPError) as exc2:
            urlopen(root_req)
        assert exc2.value.code == 403

        # 3. Oversized Content-Length -> 413
        big_req = Request(
            f"{base}/api/triage",
            method="POST",
            data=b"{}",
            headers={
                "Content-Type": "application/json",
                "X-TIRiOS-Token": server.auth_token,
                "Content-Length": str(2 * 1024 * 1024),
            },
        )
        with pytest.raises(HTTPError) as exc3:
            urlopen(big_req)
        assert exc3.value.code == 413
    finally:
        server.shutdown()
        server.server_close()


def test_refactored_scripts_work_against_reference_ipas(tmp_path: Path):
    vuln = build_vulnerable_reference_target(tmp_path / "v")
    sec = build_secure_reference_target(tmp_path / "s")

    manifests = audit_ipa_privacy_manifests(vuln["ipa"])
    assert len(manifests) == 1 and manifests[0]["tracking_enabled"] is True

    recon = extract_recon(vuln["ipa"])
    assert any("vulnbank.example.com" in u for u in recon["urls"])

    diff = compare_ipa_builds(vuln["ipa"], sec["ipa"])
    assert diff["old_version"].startswith("1.0.0")
    assert diff["new_version"].startswith("2.0.0")


def test_gap_02_06_07_09_10_cli_lifecycle_dual_evidence_error_status_and_sbom(tmp_path: Path):
    from tir_ios.core.models import VALID_LIFECYCLE_STATUSES
    from tir_ios.modules.sast.dependency_scanner import DependencyAndSBOMScanner
    from tir_ios.reporting.exporters import ReportExporter
    from tir_ios.testcases.testcase_library import TestCaseLibrary, TestStatus
    from tir_ios.validation.correlator import FindingCorrelator
    from tir_ios.validation.retest import RetestComparator

    # GAP 02 CLI: device capabilities & runtime analyze
    cap_res = CliRunner().invoke(cli, ["device", "capabilities", "--type", "all"])
    assert cap_res.exit_code == 0 and "non_jailbroken" in cap_res.output and "jailbroken" in cap_res.output
    rt_box = tmp_path / "rt_box"
    (rt_box / "Documents").mkdir(parents=True)
    (rt_box / "Documents" / "session.plist").write_bytes(plistlib.dumps({"token": "secret_runtime_tok_999"}))
    rt_res = CliRunner().invoke(cli, ["runtime", "analyze", "--engagement-id", "ENG-RT-1", "--container-dir", str(rt_box), "--db", str(tmp_path / "missing_rt.db")])
    assert rt_res.exit_code == 0 and "storage_assessment" in rt_res.output

    # GAP 06: 12 statuses + actor audit trail + suppression expiry
    db_file = tmp_path / "lifecycle.db"
    db = AssessmentDatabase(db_file)
    f1 = Finding("TIR-IOS-SAST-010", "ATS", Severity.HIGH, 7.4, "MASVS-NETWORK-1", "MASTG-TEST-0065", "SAST", "Info.plist", "ev", "rem")
    f2 = Finding("TIR-IOS-SAST-020", "Secret", Severity.HIGH, 7.5, "MASVS-STORAGE-1", "MASTG-TEST-0052", "SAST", "Cfg.plist", "AKIAIOSFODNN7EXAMPLE", "rem")
    rep = ScanReport("Demo", "com.demo", "1.0", "15.0", findings=[f1, f2], engagement_id="ENG-LC-1")
    db.save_assessment(rep)

    for st in VALID_LIFECYCLE_STATUSES:
        triage_out = CliRunner().invoke(
            cli,
            ["triage", "--engagement-id", "ENG-LC-1", "--db", str(db_file), "--fingerprint", f1.fingerprint, "--status", st, "--actor", "qa_lead", "--notes", f"Set {st}"],
        )
        assert triage_out.exit_code == 0

    history = db.get_status_history("ENG-LC-1", f1.fingerprint)
    assert len(history) >= len(VALID_LIFECYCLE_STATUSES)
    assert history[-1]["actor"] == "qa_lead"

    # Expired suppression must NOT suppress; future suppression must mark Suppressed
    res_expired = FindingCorrelator().correlate(
        [Finding.from_dict(f1.to_dict())],
        suppressions=[{"finding_id": "TIR-IOS-SAST-010", "expires_at": "2020-01-01", "reason": "Old exception"}],
    )
    assert res_expired[0].validation_status != "False Positive"

    res_active = FindingCorrelator().correlate(
        [Finding.from_dict(f1.to_dict())],
        suppressions=[{"finding_id": "TIR-IOS-SAST-010", "expires_at": "2099-12-31", "reason": "Approved WontFix"}],
    )
    assert res_active[0].lifecycle_status == "Suppressed" and res_active[0].suppression_reason == "Approved WontFix"

    # Retest non-auto-fixed rule
    r_diff = RetestComparator().compare(rep, ScanReport("Demo", "com.demo", "1.1", "15.0", findings=[], engagement_id="ENG-LC-2"))
    assert r_diff["summary"]["resolved"] == 0 and r_diff["summary"]["retest_pending"] == 2

    # GAP 07: Raw custody preserved while separate redacted copy exported + CLI commands
    ev_dir = tmp_path / "reports" / "evidence" / "ENG-LC-1"
    mgr = EvidenceManager(ev_dir, redact=True, engagement_id="ENG-LC-1")
    item = mgr.record_text_evidence("TC-IOS-SEC-001", f2.finding_id, "source_snippet", "AWS Key", "aws=AKIAIOSFODNN7EXAMPLE")
    assert "AKIAIOSFODNN7EXAMPLE" in Path(item.file_path).read_text(encoding="utf-8")
    assert "AKIAIOSFODNN7EXAMPLE" not in Path(item.redacted_file_path).read_text(encoding="utf-8")
    assert mgr.verify_integrity()["verified"] is True

    rep.evidence_items = [item.to_dict()]
    db.save_assessment(rep)
    ev_db = db_file
    assert CliRunner().invoke(cli, ["evidence", "list", "--engagement-id", "ENG-LC-1", "--db", str(ev_db)]).exit_code == 0
    assert CliRunner().invoke(cli, ["evidence", "verify", "--engagement-id", "ENG-LC-1", "--db", str(ev_db)]).exit_code == 0
    zip_out = tmp_path / "client_ev.zip"
    assert CliRunner().invoke(cli, ["evidence", "export", "--engagement-id", "ENG-LC-1", "--db", str(ev_db), "-o", str(zip_out)]).exit_code == 0
    assert EvidenceManager.verify_evidence_zip(zip_out)["verified"] is True

    # GAP 09: TestStatus.ERROR & HTML Evidence column
    tc_res = TestCaseLibrary().evaluate(
        selected_testcase_ids={"TC-IOS-API-001", "TC-IOS-BIN-001"},
        executed_modules={"macho_inspector"},
        blocked_modules={},
        not_applicable_modules=set(),
        findings=[],
        error_modules={"api_analyzer": "OpenAPI parser timeout"},
    )
    by_id = {t.testcase_id: t for t in tc_res}
    assert by_id["TC-IOS-API-001"].status == TestStatus.ERROR
    assert by_id["TC-IOS-BIN-001"].evidence_present == "Yes"
    rep.testcase_results = [t.to_dict() for t in tc_res]
    html_p = ReportExporter.export_html(rep, tmp_path / "matrix.html")
    html_txt = html_p.read_text(encoding="utf-8")
    assert "Execution Status" in html_txt and "Evidence" in html_txt and "Error" in html_txt

    # GAP 10: Transitive dependencies + unaffected SBOM tracking + `tirios sbom generate`
    pod_dir = tmp_path / "pod_src"
    pod_dir.mkdir()
    (pod_dir / "Podfile.lock").write_text(
        "PODS:\n"
        "  - Alamofire (5.9.1):\n"
        "    - SubCrypto (~> 1.0)\n"
        "  - SubCrypto (1.0.2)\n"
        "DEPENDENCIES:\n"
        "  - Alamofire (~> 5.9)\n",
        encoding="utf-8",
    )
    dep_scanner = DependencyAndSBOMScanner(source_dir=pod_dir)
    dep_findings = dep_scanner.run_all()
    assert dep_findings == []  # 5.9.1 >= 5.9.0 -> must NOT flag vulnerability
    assert any(u["name"] == "Alamofire" and u["status"] == "Unaffected" for u in dep_scanner.unaffected_components)
    sbom_p = tmp_path / "sbom.json"
    sbom_res = CliRunner().invoke(cli, ["sbom", "generate", "--source", str(pod_dir), "--format", "cyclonedx", "-o", str(sbom_p)])
    assert sbom_res.exit_code == 0
    sbom_data = json.loads(sbom_p.read_text(encoding="utf-8"))
    assert len(sbom_data["dependencies"]) == 1 and "SubCrypto" in str(sbom_data["dependencies"][0])

