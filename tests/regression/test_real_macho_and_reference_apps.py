import json
from pathlib import Path
import plistlib
from click.testing import CliRunner
import lief
import zipfile

from tests.fixtures.macho_builder import write_real_macho_arm64
from tests.fixtures.reference_apps import (
    build_multistack_corpus,
    build_secure_reference_target,
    build_vulnerable_reference_target,
    evaluate_benchmark_precision_recall,
)
from tir_ios.cli import cli
from tir_ios.core.configuration import AssessmentConfig
from tir_ios.core.orchestrator import AssessmentOrchestrator
from tir_ios.modules.sast.macho_inspector import MachOInspector
from tir_ios.modules.sast.secrets_scan import SecretsScanner
from tir_ios.testcases.testcase_library import TestStatus


def test_real_macho_arm64_binary_parsed_by_lief_without_mocks(tmp_path: Path):
    vuln_bin = write_real_macho_arm64(
        tmp_path / "VulnBin",
        has_pie=False,
        crypt_id=0,
        wx_segment=True,
        imported_symbols=["_strcpy", "_CC_MD5"],
        cstrings=["sk_" + "live_REALMACHOSECRET1234567890"],
        rpath="/Users/dev/CustomFW",
    )
    parsed = lief.MachO.parse(str(vuln_bin))
    assert parsed and len(parsed) == 1

    findings = MachOInspector(vuln_bin).run_all()
    fids = {f.finding_id for f in findings}
    assert {"TIR-IOS-SAST-001", "TIR-IOS-SAST-004", "TIR-IOS-SAST-005", "TIR-IOS-SAST-006", "TIR-IOS-SAST-035", "TIR-IOS-SAST-036"}.issubset(fids)

    sec_findings = SecretsScanner(tmp_path, vuln_bin).run_all()
    assert any(f.finding_id == "TIR-IOS-SAST-020" and vuln_bin.name in f.location for f in sec_findings)


def test_vulnerable_vs_secure_reference_apps_end_to_end_and_compare(tmp_path: Path):
    vuln = build_vulnerable_reference_target(tmp_path / "vuln_target")
    sec = build_secure_reference_target(tmp_path / "sec_target")

    out_dir = tmp_path / "reports"
    vuln_cfg = AssessmentConfig(
        engagement_id="ENG-REF-VULN",
        client_name="RefClient",
        profile="comprehensive",
        workspace_dir=out_dir,
        db_path=out_dir / "tirios.db",
        evidence_dir=out_dir / "evidence",
    )
    vuln_report = AssessmentOrchestrator(vuln_cfg).run_assessment(
        ipa_path=vuln["ipa"],
        source_dir=vuln["source"],
        api_spec_path=vuln["api_spec"],
    )
    vuln_fids = {f.finding_id for f in vuln_report.findings}
    expected_vuln = {
        "TIR-IOS-SAST-001",
        "TIR-IOS-SAST-004",
        "TIR-IOS-SAST-010",
        "TIR-IOS-SAST-020",
        "TIR-IOS-SAST-033",
        "TIR-IOS-SAST-034",
        "TIR-IOS-SAST-035",
        "TIR-IOS-PRIV-001",
        "TIR-IOS-PRIV-002",
        "TIR-IOS-SC-001",
    }
    assert expected_vuln.issubset(vuln_fids)
    assert any(f.finding_id.startswith("TIR-IOS-API-") for f in vuln_report.findings)

    sec_cfg = AssessmentConfig(
        engagement_id="ENG-REF-SEC",
        client_name="RefClient",
        profile="standard",
        workspace_dir=out_dir,
        db_path=out_dir / "tirios.db",
        evidence_dir=out_dir / "evidence",
    )
    sec_report = AssessmentOrchestrator(sec_cfg).run_assessment(
        ipa_path=sec["ipa"],
        source_dir=sec["source"],
        api_spec_path=sec["api_spec"],
    )
    sec_fids = {f.finding_id for f in sec_report.findings}
    assert not (expected_vuln & sec_fids)

    # Verify capability-gated tests stay Not tested without active proxy/online/session checks (even when 0 findings match)
    tc_map = {t["testcase_id"]: t["status"] for t in vuln_report.testcase_results}
    assert tc_map["TC-IOS-NET-002"] == TestStatus.NOT_TESTED.value
    assert tc_map["TC-IOS-BIN-001"] == TestStatus.FAILED.value

    sec_tc = {t["testcase_id"]: t["status"] for t in sec_report.testcase_results}
    assert sec_tc["TC-IOS-BIN-001"] == TestStatus.PASSED.value
    assert sec_tc["TC-IOS-NET-001"] == TestStatus.PASSED.value
    assert sec_tc["TC-IOS-AASA-001"] == TestStatus.NOT_TESTED.value

    # Clean API-focused run with 0 findings must pass TC-IOS-API-001 while keeping NET-002 & SESS-001 Not tested
    sec_api_cfg = AssessmentConfig(
        engagement_id="ENG-REF-SEC-API",
        client_name="RefClient",
        profile="api-focused",
        workspace_dir=out_dir,
        db_path=out_dir / "tirios.db",
        evidence_dir=out_dir / "evidence",
    )
    sec_api_rep = AssessmentOrchestrator(sec_api_cfg).run_assessment(ipa_path=sec["ipa"], api_spec_path=sec["api_spec"])
    sec_api_tc = {t["testcase_id"]: t["status"] for t in sec_api_rep.testcase_results}
    assert sec_api_tc["TC-IOS-API-001"] == TestStatus.PASSED.value
    assert sec_api_tc["TC-IOS-NET-002"] == TestStatus.NOT_TESTED.value
    assert sec_api_tc["TC-IOS-SESS-001"] == TestStatus.NOT_TESTED.value

    # Compare VulnBank -> SecureBank via CLI with HTML export
    v1_json = out_dir / "vuln.json"
    v2_json = out_dir / "sec.json"
    cmp_json = out_dir / "cmp.json"
    cmp_html = out_dir / "cmp.html"
    v1_json.write_text(vuln_report.to_json(), encoding="utf-8")
    v2_json.write_text(sec_report.to_json(), encoding="utf-8")

    res = CliRunner().invoke(
        cli,
        ["compare", "--v1", str(v1_json), "--v2", str(v2_json), "-o", str(cmp_json), "--html", str(cmp_html)],
    )
    assert res.exit_code == 0
    cmp_data = json.loads(cmp_json.read_text(encoding="utf-8"))
    assert cmp_data["risk_score_delta"] < 0
    assert cmp_data["finding_summary"]["resolved"] >= len(expected_vuln)
    assert cmp_data["hash_changed"] is True
    assert cmp_data["v1_sha256"] and cmp_data["v2_sha256"]
    assert "Alamofire" in cmp_data["changed_application_components"]["dependencies_version_changed"] or "api_endpoints_added" in cmp_data["attack_surface_delta"]
    assert len(cmp_data["security_configuration_regressions"]) == 0
    assert cmp_html.is_file()
    assert "TIRiOS Application Version Posture Comparison" in cmp_html.read_text(encoding="utf-8")

    # GAP 01: Source-to-binary mapping and enclosing symbol attribution verified
    assert "source_to_binary_mapping" in vuln_report.attack_surface
    assert "evidence_note" in vuln_report.attack_surface["source_to_binary_mapping"]
    src_findings = [f for f in vuln_report.findings if f.finding_id == "TIR-IOS-SAST-030"]
    assert any("saveSession" in (f.affected_symbol or f.affected_component) for f in src_findings)


def test_gap_03_storage_engine_gap_04_api_role_matrix_and_gap_05_zap_templates(tmp_path: Path):
    from tir_ios.modules.api.api_analyzer import APIAnalyzer, AuthorizedTestAccount
    from tir_ios.modules.dast.storage_monitor import SandboxStorageMonitor

    # GAP 03: All 11+ storage areas separated into neutral inventory vs confirmed weaknesses
    sb = tmp_path / "sandbox"
    (sb / "Library" / "Preferences").mkdir(parents=True)
    (sb / "Library" / "Caches").mkdir(parents=True)
    (sb / "Library" / "Application Support" / "CoreDataModel.momd").mkdir(parents=True)
    (sb / "Library" / "Caches" / "Snapshots").mkdir(parents=True)
    (sb / "Documents").mkdir(parents=True)
    (sb / "tmp").mkdir(parents=True)
    (sb / "Logs").mkdir(parents=True)
    app_grp = tmp_path / "app_group"
    app_grp.mkdir()

    (sb / "Library" / "Preferences" / "clean.plist").write_bytes(plistlib.dumps({"theme": "dark"}))
    (sb / "Library" / "Preferences" / "auth.plist").write_bytes(plistlib.dumps({"refresh_token": "tok_secret_value_123"}))
    (sb / "Library" / "Caches" / "cache.json").write_text('{"access_token": "cached_tok_98765"}', encoding="utf-8")
    (sb / "tmp" / "session.txt").write_text("password=TempPassword999", encoding="utf-8")
    (sb / "Logs" / "app.log").write_text("Bearer header not logged", encoding="utf-8")
    (sb / "Library" / "Caches" / "Snapshots" / "main_snapshot.png").write_bytes(b"\x89PNG\r\n")
    (app_grp / "shared.json").write_text('{"api_key": "shared_secret_abcdef"}', encoding="utf-8")

    # Unencrypted SQLite DB with clean row -> inventoried without false positive unless sensitive
    import sqlite3 as _sqlite3
    clean_db = sb / "Documents" / "catalog.sqlite"
    with _sqlite3.connect(str(clean_db)) as conn:
        conn.execute("CREATE TABLE items (name TEXT)")
        conn.execute("INSERT INTO items VALUES ('Widget')")

    post_logout = tmp_path / "post_logout"
    post_logout.mkdir()
    (post_logout / "leftover.json").write_text('{"session_token": "post_logout_tok_999"}', encoding="utf-8")

    storage_res = SandboxStorageMonitor().assess_storage_container(
        sb,
        keychain_entries=[{"kSecAttrService": "Auth", "kSecAttrAccount": "u1", "kSecAttrAccessible": "kSecAttrAccessibleAlways"}],
        pasteboard_events=[{"location": "UIPasteboard", "evidence": "Copied OTP"}],
        post_logout_dir=post_logout,
        app_group_dirs=[app_grp],
        secure_enclave_used=False,
    )
    assert storage_res["total_locations_inventoried"] >= 8
    assert {"UserDefaults", "Cache", "Temporary Files", "SQLite", "Screenshots", "Keychain", "Clipboard", "Shared App Group"}.issubset(
        set(storage_res["categories_covered"])
    )
    assert not any("catalog.sqlite" in f.location for f in storage_res["findings"])
    assert any("Post-Logout Retention" in f.title for f in storage_res["findings"])

    # GAP 04 & 05: ZAP JSON ingestion + traffic templates + controlled multi-role verification
    zap_json = tmp_path / "zap.json"
    zap_json.write_text(
        json.dumps(
            {
                "site": {
                    "alerts": [
                        {
                            "name": "Missing Rate Limit",
                            "desc": "Auth endpoint lacks throttling",
                            "instances": [
                                {"uri": "https://api.example.com/v1/login?client=ios", "method": "POST", "param": "client"},
                                {"uri": "https://api.example.com/v1/users/{id}?include=profile", "method": "GET", "param": "id"},
                            ],
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    api = APIAnalyzer()
    api.ingest_zap_report(zap_json)
    assert len(api.traffic_summary["auth_flows"]) >= 1
    templates = api.candidate_test_templates
    assert any(t["test_type"] == "bola_idor_swap" for t in templates)
    assert any(t["test_type"] == "rate_limit_check" for t in templates)

    api.register_test_account(
        AuthorizedTestAccount(
            name="standard_user",
            role="user",
            headers={"Authorization": "Bearer user_tok"},
            owned_record_ids=["rec-100"],
            denied_endpoints=["/v1/admin/settings"],
        )
    )
    api.register_test_account(
        AuthorizedTestAccount(name="other_user", role="user", headers={"Authorization": "Bearer other_tok"})
    )

    def _fake_api(method: str, url: str, headers: dict):
        if "/admin/settings" in url:
            return 200, {}, '{"admin": true}'
        if method == "PATCH" and "/users/rec-100" in url:
            return 200, {}, '{"id": "rec-100", "is_admin": true}'
        if method == "TRACE":
            return 200, {}, "TRACE OK"
        if "/users/rec-100" in url:
            return 200, {}, '{"user": "rec-100"}'
        if "/login" in url:
            return 200, {}, '{"ok": true}'
        return 404, {}, ""

    role_findings = api.run_role_authorization_matrix("https://api.example.com", requester=_fake_api)
    assert len(role_findings) >= 2
    assert any("Broken Function Level Auth" in f.title for f in role_findings)
    assert any("BOLA" in f.title for f in role_findings)
    assert len(api.run_http_method_checks("https://api.example.com", "/v1/users/rec-100", requester=_fake_api)) >= 1
    assert len(api.run_mass_assignment_check("https://api.example.com", "/v1/users/rec-100", requester=_fake_api)) == 1
    assert len(api.run_rate_limit_check("https://api.example.com", "/v1/login", attempts=3, requester=_fake_api)) == 1

    # API spec version comparison
    s1 = tmp_path / "s1.json"
    s2 = tmp_path / "s2.json"
    s1.write_text(json.dumps({"openapi": "3.0.0", "security": [{"bearer": []}], "paths": {"/orders": {"get": {"security": [{"bearer": []}]}}}}), encoding="utf-8")
    s2.write_text(json.dumps({"openapi": "3.0.0", "paths": {"/orders": {"get": {"security": []}}, "/v2/metrics": {"get": {}}}}), encoding="utf-8")
    spec_diff = api.compare_api_specs(s1, s2)
    assert "GET /orders" in spec_diff["auth_requirement_regressions"]
    assert "GET /v2/metrics" in spec_diff["added_endpoints"]


def test_benchmark_precision_recall_and_multistack_corpus(tmp_path: Path):
    vuln = build_vulnerable_reference_target(tmp_path / "bench_vuln")
    cfg = AssessmentConfig(
        engagement_id="ENG-BENCH-1",
        profile="comprehensive",
        workspace_dir=tmp_path / "bench_out",
        db_path=tmp_path / "bench_out" / "tirios.db",
        evidence_dir=tmp_path / "bench_out" / "ev",
    )
    report = AssessmentOrchestrator(cfg).run_assessment(
        ipa_path=vuln["ipa"],
        source_dir=vuln["source"],
        api_spec_path=vuln["api_spec"],
    )
    expected = {
        "TIR-IOS-SAST-001",
        "TIR-IOS-SAST-002",
        "TIR-IOS-SAST-003",
        "TIR-IOS-SAST-004",
        "TIR-IOS-SAST-005",
        "TIR-IOS-SAST-006",
        "TIR-IOS-SAST-010",
        "TIR-IOS-SAST-013",
        "TIR-IOS-SAST-014",
        "TIR-IOS-SAST-020",
        "TIR-IOS-SAST-030",
        "TIR-IOS-SAST-033",
        "TIR-IOS-SAST-034",
        "TIR-IOS-SAST-035",
        "TIR-IOS-PRIV-001",
        "TIR-IOS-PRIV-002",
        "TIR-IOS-SC-001",
        "TIR-IOS-API-001",
        "TIR-IOS-API-002",
        "TIR-IOS-API-003",
    }
    metrics = evaluate_benchmark_precision_recall(expected, report.findings)
    assert metrics["recall"] == 1.0, f"Benchmark missed expected rules: {metrics}"
    assert metrics["precision"] >= 0.85, f"Benchmark unexpected rules: {metrics}"

    corpus = build_multistack_corpus(tmp_path / "corpus")
    assert set(corpus.keys()) == {"SwiftOnlyApp", "ObjCLegacyApp", "RNHermesApp", "FlutterFintechApp", "EnterpriseExtApp"}
    for name, ipa_p in corpus.items():
        c_cfg = AssessmentConfig(
            engagement_id=f"ENG-{name}",
            profile="quick",
            workspace_dir=tmp_path / f"out_{name}",
            db_path=tmp_path / f"out_{name}" / "tirios.db",
            evidence_dir=tmp_path / f"out_{name}" / "ev",
        )
        rep = AssessmentOrchestrator(c_cfg).run_assessment(ipa_path=ipa_p)
        assert rep.app_name == name

