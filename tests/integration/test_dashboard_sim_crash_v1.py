import json
from pathlib import Path
import threading
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.request import Request, urlopen
from click.testing import CliRunner

from tir_ios.cli import cli
from tir_ios.core.exceptions import ToolUnavailableError
from tir_ios.core.models import Finding, ScanReport, Severity
from tir_ios.dashboard.server import create_dashboard_server
from tir_ios.database.store import AssessmentDatabase
from tir_ios.intelligence.assistant import IntelligentAssessmentAssistant
from tir_ios.modules.dast.crash_collector import CrashAndScreenshotCollector
from tir_ios.modules.dast.simulator import IOSSimulatorBridge
from tir_ios.modules.sast.macho_inspector import MachOInspector
from tir_ios.reporting.exporters import ReportExporter
from tir_ios.validation.retest import RetestComparator


def test_dashboard_http_server_reads_and_triages_sqlite(tmp_path: Path):
    db_path = tmp_path / "dash.db"
    db = AssessmentDatabase(db_path)
    finding = Finding(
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
    report = ScanReport(
        app_name="DashApp",
        bundle_id="com.example.dash",
        bundle_version="1.0",
        min_os_version="15.0",
        findings=[finding],
        engagement_id="ENG-DASH-1",
        client_name="DashClient",
    )
    db.save_assessment(report)

    server, port = create_dashboard_server(db_path, host="127.0.0.1", port=0)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        with urlopen(f"{base}/") as r:
            assert r.status == 200 and "TIRiOS" in r.read().decode("utf-8")

        with urlopen(f"{base}/api/engagements") as r:
            engs = json.loads(r.read().decode("utf-8"))["engagements"]
            assert engs[0]["engagement_id"] == "ENG-DASH-1"

        with urlopen(f"{base}/api/engagements/ENG-DASH-1") as r:
            detail = json.loads(r.read().decode("utf-8"))
            assert detail["metadata"]["bundle_id"] == "com.example.dash"

        with urlopen(f"{base}/api/report/ENG-DASH-1.html") as r:
            assert "DashApp" in r.read().decode("utf-8")

        req = Request(
            f"{base}/api/triage",
            method="POST",
            data=json.dumps(
                {
                    "engagement_id": "ENG-DASH-1",
                    "fingerprint": finding.fingerprint,
                    "status": "Fixed",
                    "notes": "Verified",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-TIRiOS-Token": server.auth_token},
        )
        with urlopen(req) as r:
            resp = json.loads(r.read().decode("utf-8"))
            assert resp["updated"] is True

        updated = db.load_engagement_report("ENG-DASH-1")
        assert updated.findings[0].retest_status == "Fixed"
    finally:
        server.shutdown()
        server.server_close()


def test_simulator_bridge_and_crash_collector(tmp_path: Path):
    with patch("tir_ios.modules.dast.simulator.platform.system", return_value="Windows"):
        try:
            IOSSimulatorBridge()
            assert False, "Expected ToolUnavailableError"
        except ToolUnavailableError:
            pass

    def fake_run(cmd, **_kwargs):
        if "list" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps({"devices": {"iOS-17-4": [{"udid": "SIM-1", "name": "iPhone 15", "state": "Booted"}]}}),
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="1234", stderr="")

    with (
        patch("tir_ios.modules.dast.simulator.platform.system", return_value="Darwin"),
        patch("tir_ios.modules.dast.simulator.shutil.which", return_value="/usr/bin/xcrun"),
    ):
        sim = IOSSimulatorBridge(runner=fake_run)
        booted = sim.list_booted()
        assert len(booted) == 1 and booted[0]["udid"] == "SIM-1"
        assert sim.launch_app("SIM-1", "com.example.app") == "1234"

    crash_dir = tmp_path / "crashes"
    crash_dir.mkdir()
    (crash_dir / "DemoApp-2026.ips").write_text(
        json.dumps({"app_name": "DemoApp", "bug_type": "309"})
        + "\n"
        + json.dumps({"exception": {"type": "EXC_CRASH", "signal": "SIGABRT"}}),
        encoding="utf-8",
    )
    crash_findings = CrashAndScreenshotCollector().parse_local_crash_dir(crash_dir, "DemoApp")
    assert len(crash_findings) == 1
    assert crash_findings[0].finding_id == "TIR-IOS-DAST-032"
    assert "EXC_CRASH" in crash_findings[0].evidence


def test_wx_segment_evidence_appendix_selective_retest_and_ai_masking(tmp_path: Path, build_sample_ipa, mock_macho_factory):
    # 1. W^X segment check
    dummy_bin = tmp_path / "WXApp"
    dummy_bin.write_bytes(b"stub")
    wx_bin = mock_macho_factory(has_pie=True, imported_symbols=["___stack_chk_fail", "_objc_release"], crypt_id=1)
    wx_bin.symbols = []
    seg = MagicMock()
    seg.name = "__TEXT"
    seg.init_protection = 0x7  # R+W+X
    wx_bin.segments = [seg]

    with patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[wx_bin]):
        findings = MachOInspector(dummy_bin).run_all()
    assert any(f.finding_id == "TIR-IOS-SAST-035" for f in findings)

    # 2. Selective retest module mapping
    base_rep = ScanReport(
        "App",
        "com.ex",
        "1.0",
        "15.0",
        findings=[
            Finding("TIR-IOS-SAST-010", "ATS", Severity.HIGH, 7.4, "MASVS-NETWORK-1", "MASTG-TEST-0065", "SAST", "Info.plist", "ev", "rem"),
            Finding("TIR-IOS-SAST-001", "PIE", Severity.HIGH, 7.1, "MASVS-RESILIENCE-1", "MASTG-TEST-0086", "SAST", "Bin", "ev", "rem", retest_status="Fixed"),
        ],
    )
    selected = RetestComparator.select_modules_for_retest(base_rep)
    assert "plist_auditor" in selected and "macho_inspector" not in selected

    # 3. External AI hook strictly masks secrets
    captured_prompts = []
    secret_rep = ScanReport(
        "App",
        "com.ex",
        "1.0",
        "15.0",
        findings=[
            Finding("TIR-IOS-SAST-020", "Secret", Severity.CRITICAL, 9.1, "MASVS-STORAGE-1", "MASTG-TEST-0052", "SAST", "env.json", "AKIAIOSFODNN7EXAMPLE", "Rotate"),
        ],
    )
    ai = IntelligentAssessmentAssistant(
        enable_external_ai=True,
        provider_fn=lambda p: captured_prompts.append(p) or "Advisory summary",
    )
    ai_res = ai.analyze(secret_rep)
    assert ai_res["external_ai_used"] is True
    assert ai_res["human_review_required"] is True
    assert "AKIAIOSFODNN7EXAMPLE" not in captured_prompts[0]

    # 4. CLI --evidence-appendix
    ipa_path = build_sample_ipa(info_plist_dict={"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}})
    hardened = mock_macho_factory(has_pie=True, imported_symbols=["___stack_chk_fail", "_objc_release"], crypt_id=1)
    hardened.symbols = []
    out_dir = tmp_path / "cli_app"
    runner = CliRunner()
    with (
        patch("tir_ios.acquisition.app_identifier.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.plist_auditor.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.secrets_scan.lief.MachO.parse", return_value=[hardened]),
    ):
        res = runner.invoke(
            cli,
            ["assess", "--ipa", str(ipa_path), "--profile", "quick", "--engagement-id", "ENG-EV-1", "--output", str(out_dir), "--evidence-appendix"],
        )
        assert res.exit_code == 0
    assert (out_dir / "ENG-EV-1_evidence_appendix.html").is_file()
