import csv
import json
from pathlib import Path
from unittest.mock import patch
from click.testing import CliRunner

from tir_ios import __version__
from tir_ios.cli import cli
from tir_ios.core.configuration import AssessmentConfig
from tir_ios.core.orchestrator import AssessmentOrchestrator


def test_orchestrator_end_to_end_and_cli_v1_commands(tmp_path: Path, build_sample_ipa, mock_macho_factory):
    ipa_path = build_sample_ipa(
        info_plist_dict={
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
            "NSCameraUsageDescription": "Scan QR codes",
        }
    )
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "Login.swift").write_text('NSLog("token=\\(tok)")\n', encoding="utf-8")

    spec_path = tmp_path / "openapi.json"
    spec_path.write_text(
        json.dumps({"openapi": "3.0.0", "servers": [{"url": "http://api.test.local"}], "paths": {"/items": {"get": {}}}}),
        encoding="utf-8",
    )

    hardened = mock_macho_factory(has_pie=True, imported_symbols=["___stack_chk_fail", "_objc_release"], crypt_id=1)

    with (
        patch("tir_ios.acquisition.app_identifier.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.plist_auditor.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.secrets_scan.lief.MachO.parse", return_value=[hardened]),
    ):
        cfg = AssessmentConfig(
            engagement_id="ENG-INT-001",
            client_name="TestClient",
            profile="comprehensive",
            workspace_dir=tmp_path / "out",
            db_path=tmp_path / "out/tirios.db",
            evidence_dir=tmp_path / "out/evidence",
        )
        with patch("tir_ios.core.device_bridge.IOSDeviceBridge", side_effect=RuntimeError("No USB device")):
            report = AssessmentOrchestrator(cfg).run_assessment(
                ipa_path=ipa_path,
                source_dir=src_dir,
                api_spec_path=spec_path,
            )

        assert report.engagement_id == "ENG-INT-001"
        assert report.assessment_summary["blocked_tests"] >= 1  # Device tests blocked cleanly
        assert report.assessment_summary["completion_percentage"] < 100.0
        assert any(f.finding_id == "TIR-IOS-SAST-010" for f in report.findings)
        assert any(f.finding_id == "TIR-IOS-SAST-030" for f in report.findings)
        assert any(f.finding_id == "TIR-IOS-API-001" for f in report.findings)

        runner = CliRunner()
        res_ver = runner.invoke(cli, ["--version"])
        assert res_ver.exit_code == 0 and __version__ in res_ver.output

        res_doc = runner.invoke(cli, ["doctor", "--json-out"])
        assert res_doc.exit_code == 0 and '"version": "1.0.0"' in res_doc.output

        res_insp = runner.invoke(cli, ["app", "inspect", "--ipa", str(ipa_path)])
        assert res_insp.exit_code == 0 and '"bundle_id": "com.example.demoapp"' in res_insp.output

        cli_out = tmp_path / "cli_reports"
        res_assess = runner.invoke(
            cli,
            [
                "assess",
                "--ipa",
                str(ipa_path),
                "--profile",
                "standard",
                "--engagement-id",
                "ENG-CLI-1",
                "--output",
                str(cli_out),
                "--csv",
                "--evidence-zip",
            ],
        )
        assert res_assess.exit_code == 0
        assert (cli_out / "ENG-CLI-1_report.json").is_file()
        assert (cli_out / "ENG-CLI-1_report.html").is_file()
        assert (cli_out / "ENG-CLI-1_findings.csv").is_file()
        assert (cli_out / "ENG-CLI-1_sbom_cyclonedx.json").is_file()
        assert (cli_out / "ENG-CLI-1_evidence.zip").is_file()

        with open(cli_out / "ENG-CLI-1_findings.csv", encoding="utf-8") as cf:
            rows = list(csv.DictReader(cf))
            assert len(rows) >= 1

        res_rep = runner.invoke(
            cli,
            ["report", "--engagement-id", "ENG-CLI-1", "--db", str(cli_out / "tirios.db"), "--output", str(tmp_path / "regen")],
        )
        assert res_rep.exit_code == 0
        assert (tmp_path / "regen/ENG-CLI-1_report.html").is_file()

        res_ret = runner.invoke(
            cli,
            ["retest", "--baseline", str(cli_out / "ENG-CLI-1_report.json"), "--current", str(cli_out / "ENG-CLI-1_report.json")],
        )
        assert res_ret.exit_code == 0 and '"resolved": 0' in res_ret.output
