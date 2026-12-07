import sqlite3
from pathlib import Path
import zipfile

from tir_ios.core.models import Finding, ScanReport, Severity
from tir_ios.database.store import AssessmentDatabase
from tir_ios.evidence.evidence_manager import EvidenceManager
from tir_ios.intelligence.assistant import IntelligentAssessmentAssistant
from tir_ios.profiles.profiles import PROFILES, get_profile
from tir_ios.testcases.testcase_library import TestCaseLibrary, TestStatus
from tir_ios.validation.correlator import FindingCorrelator
from tir_ios.validation.retest import RetestComparator


def test_testcase_library_never_marks_unexecuted_or_blocked_as_passed():
    lib = TestCaseLibrary()
    results = {
        r.testcase_id: r
        for r in lib.evaluate(
            selected_testcase_ids={"TC-IOS-BIN-001", "TC-IOS-STOR-001", "TC-IOS-LIFE-001"},
            executed_modules={"macho_inspector"},
            blocked_modules={"dast_storage_and_logs": "No USB device"},
            not_applicable_modules=set(),
            findings=[],
        )
    }
    assert results["TC-IOS-BIN-001"].status == TestStatus.PASSED
    assert results["TC-IOS-STOR-001"].status == TestStatus.BLOCKED_BY_ENV
    assert results["TC-IOS-LIFE-001"].status == TestStatus.NOT_TESTED
    assert results["TC-IOS-API-001"].status == TestStatus.NOT_TESTED


def test_all_nine_profiles_exist():
    assert {"quick", "standard", "comprehensive", "jailbroken", "non-jailbroken", "api-focused", "privacy-focused", "retest", "custom"}.issubset(
        set(PROFILES.keys())
    )
    custom = get_profile("custom", custom_modules=["macho_inspector"])
    assert custom.modules == ["macho_inspector"]


def test_evidence_manager_redacts_isolates_and_zips(tmp_path: Path):
    ev_mgr = EvidenceManager(tmp_path / "ev", redact=True)
    item = ev_mgr.record_text_evidence(
        testcase_id="TC-IOS-SEC-001",
        finding_id="TIR-IOS-SAST-020",
        artifact_type="source_snippet",
        description="Matched AWS key",
        content="aws_key=AKIAIOSFODNN7EXAMPLE password=SuperSecret123",
    )
    assert "AKIAIOSFODNN7EXAMPLE" not in item.content_preview
    assert "SuperSecret123" not in item.content_preview
    assert len(item.sha256) == 64
    assert ev_mgr.get_for_finding("TIR-IOS-SAST-020") == [item]
    assert ev_mgr.get_for_finding("TIR-IOS-SAST-001") == []

    zip_path = ev_mgr.export_evidence_zip(tmp_path / "evidence.zip")
    with zipfile.ZipFile(zip_path) as zf:
        names = zf.namelist()
        assert "manifest.json" in names
        assert any(n.startswith("artifacts/EV-") for n in names)


def test_correlator_and_retest_preserve_severity_and_track_remediation():
    f_ats = Finding(
        finding_id="TIR-IOS-SAST-010",
        title="ATS Disabled",
        severity=Severity.HIGH,
        cvss_score=7.4,
        masvs_category="MASVS-NETWORK-1",
        mastg_test_id="MASTG-TEST-0065",
        phase="SAST",
        location="Info.plist",
        evidence="NSAllowsArbitraryLoads=true",
        remediation="Disable ATS exception",
    )
    f_http = Finding(
        finding_id="TIR-IOS-DAST-021",
        title="Cleartext HTTP",
        severity=Severity.HIGH,
        cvss_score=7.5,
        masvs_category="MASVS-NETWORK-1",
        mastg_test_id="MASTG-TEST-0066",
        phase="DAST",
        location="http://api.example.com",
        evidence="Cleartext HTTP",
        remediation="Use HTTPS",
    )
    correlated = FindingCorrelator().correlate([f_ats, f_http, f_ats])
    assert len(correlated) == 2
    assert all(f.validation_status == "Confirmed" and f.confidence == "High" for f in correlated)
    assert all(f.severity == Severity.HIGH for f in correlated)

    base = ScanReport("App", "com.ex", "1.0", "15.0", findings=[f_ats, f_http], engagement_id="ENG-1")
    curr = ScanReport("App", "com.ex", "1.1", "15.0", findings=[f_http], engagement_id="ENG-2")
    # GAP 06: scan-absent finding must NOT be marked Fixed without explicit verification evidence
    unverified_diff = RetestComparator().compare(base, curr)
    assert unverified_diff["summary"]["resolved"] == 0
    assert unverified_diff["summary"]["retest_pending"] == 1
    assert unverified_diff["summary"]["unresolved"] == 1

    verified_diff = RetestComparator().compare(base, curr, verified_fixed_fingerprints={f_ats.fingerprint})
    assert verified_diff["summary"]["resolved"] == 1
    assert verified_diff["summary"]["unresolved"] == 1


def test_sqlite_database_stores_all_14_entities_and_assistant(tmp_path: Path):
    db_path = tmp_path / "tirios.db"
    db = AssessmentDatabase(db_path)
    finding = Finding(
        finding_id="TIR-IOS-SAST-015",
        title="Debuggable",
        severity=Severity.HIGH,
        cvss_score=7.8,
        masvs_category="MASVS-RESILIENCE-2",
        mastg_test_id="MASTG-TEST-0084",
        phase="SAST",
        location="entitlements",
        evidence="get-task-allow=true",
        remediation="Disable get-task-allow",
    )
    report = ScanReport(
        app_name="Demo",
        bundle_id="com.ex.demo",
        bundle_version="1.0",
        min_os_version="15.0",
        findings=[finding],
        engagement_id="ENG-DB-1",
        client_name="Acme Corp",
        testcase_results=[{"testcase_id": "TC-IOS-PLAT-001", "name": "Entitlements", "category": "Platform", "mode": "automated", "status": "Failed", "reason": "Found"}],
        evidence_items=[{"evidence_id": "EV-1", "finding_id": "TIR-IOS-SAST-015", "testcase_id": "TC-IOS-PLAT-001", "artifact_type": "config", "sha256": "abc", "file_path": "", "timestamp": "2026-12-07T00:00:00Z"}],
        execution_log=["Started scan"],
    )
    db.save_assessment(
        report,
        config_dict={"profile": "standard"},
        device_info={"udid": "sha256:123", "ios_version": "17.4"},
        external_tools=[{"tool_name": "lief", "status": "ok"}],
    )
    loaded = db.load_engagement_report("ENG-DB-1")
    assert loaded.bundle_id == "com.ex.demo"
    assert len(loaded.findings) == 1

    with sqlite3.connect(db_path) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert {
        "clients",
        "engagements",
        "applications",
        "application_versions",
        "devices",
        "test_cases",
        "test_executions",
        "findings",
        "evidence",
        "remediations",
        "retests",
        "tool_configurations",
        "assessment_logs",
        "external_tool_executions",
    }.issubset(tables)

    ai_out = IntelligentAssessmentAssistant().analyze(report)
    assert ai_out["human_review_required"] is True
    assert ai_out["external_ai_used"] is False
