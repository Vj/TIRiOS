import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from click.testing import CliRunner
import pytest

from tir_ios.cli import cli
from tir_ios.core.configuration import AssessmentConfig
from tir_ios.core.exceptions import ToolUnavailableError
from tir_ios.core.orchestrator import AssessmentOrchestrator
from tir_ios.modules.api.api_analyzer import APIAnalyzer
from tir_ios.modules.dast.proxy_auditor import ProxyTrafficAuditor
from tir_ios.modules.sast.dependency_scanner import DependencyAndSBOMScanner
from tir_ios.testcases.testcase_library import TestCaseLibrary


def test_oauth_aasa_and_proxy_rate_limit_checks():
    api = APIAnalyzer()
    oauth_findings = api.inspect_oauth_url(
        "https://auth.example.com/authorize?client_id=mob123&response_type=token&redirect_uri=http://localhost/cb"
    )
    assert len(oauth_findings) == 1
    assert "PKCE" in oauth_findings[0].evidence
    assert "state" in oauth_findings[0].evidence
    assert "implicit grant" in oauth_findings[0].evidence

    aasa_findings = api.inspect_aasa_document(
        "app.example.com",
        {"applinks": {"apps": [], "details": [{"appID": "TEAM.com.example.app", "paths": ["*"]}]}},
    )
    assert len(aasa_findings) == 1
    assert aasa_findings[0].finding_id == "TIR-IOS-SAST-032"

    proxy = ProxyTrafficAuditor()
    flow = SimpleNamespace(
        request=SimpleNamespace(
            method="POST",
            scheme="https",
            pretty_host="api.example.com",
            path="/v1/login",
            headers={},
            query={},
        ),
        response=SimpleNamespace(status_code=200, headers={}, text='{"ok": true}'),
    )
    proxy.request(flow)
    proxy.response(flow)
    assert any("Missing Rate-Limit Headers" in f.title for f in proxy.get_findings())


def test_advisory_updater_offline_and_cli(tmp_path: Path):
    target_db = tmp_path / "advisories.json"
    feed = tmp_path / "feed.json"
    feed.write_text(
        json.dumps(
            {
                "metadata": {"source": "Internal CERT Feed"},
                "advisories": [
                    {
                        "package": "Kingfisher",
                        "affected_below": "7.11.0",
                        "cve": "TIR-ADV-KF-001",
                        "severity": "Medium",
                        "title": "Test Kingfisher advisory",
                        "remediation": "Upgrade Kingfisher",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ToolUnavailableError):
        DependencyAndSBOMScanner.update_advisory_database(
            "https://example.com/advisories.json",
            target_path=target_db,
            offline_mode=True,
        )

    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["advisories", "update", "--source", str(feed), "--target", str(target_db)],
    )
    assert res.exit_code == 0
    saved = json.loads(target_db.read_text(encoding="utf-8"))
    assert saved["metadata"]["source"] == "Internal CERT Feed"
    assert len(saved["advisories"]) == 1


def test_granular_testcases_and_checkpoint_resume(tmp_path: Path, build_sample_ipa, mock_macho_factory):
    lib = TestCaseLibrary()
    ids = {tc["testcase_id"] for tc in lib.list_testcases()}
    assert {"TC-IOS-NET-002", "TC-IOS-WEB-001", "TC-IOS-STOR-002", "TC-IOS-CRASH-001", "TC-IOS-AASA-001"}.issubset(ids)

    ipa_path = build_sample_ipa(info_plist_dict={"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}})
    hardened = mock_macho_factory(has_pie=True, imported_symbols=["___stack_chk_fail", "_objc_release"], crypt_id=1)
    hardened.symbols = []

    out_dir = tmp_path / "resume_out"
    cfg = AssessmentConfig(
        engagement_id="ENG-RES-1",
        profile="standard",
        workspace_dir=out_dir,
        db_path=out_dir / "tirios.db",
        evidence_dir=out_dir / "evidence",
    )

    with (
        patch("tir_ios.acquisition.app_identifier.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.plist_auditor.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.secrets_scan.lief.MachO.parse", return_value=[hardened]),
    ):
        first = AssessmentOrchestrator(cfg).run_assessment(ipa_path=ipa_path)
        checkpoint = out_dir / "ENG-RES-1_checkpoint.json"
        assert checkpoint.is_file()

        # Resume from checkpoint: previously executed static modules must be skipped without duplicating findings
        with patch("tir_ios.core.orchestrator.MachOInspector.inspect_bundle_binaries", side_effect=AssertionError("Should not re-run")):
            resumed = AssessmentOrchestrator(cfg).run_assessment(ipa_path=ipa_path, resume_checkpoint=checkpoint)

        assert {f.fingerprint for f in resumed.findings} == {f.fingerprint for f in first.findings}
