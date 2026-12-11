import json
from pathlib import Path
from unittest.mock import MagicMock, patch
from click.testing import CliRunner
import pytest

from tir_ios.cli import cli
from tir_ios.core.models import Finding, ScanReport, Severity
from tir_ios.core.rule_registry import RuleRegistry
from tir_ios.reporting.exporters import ReportExporter
from tir_ios.reporting.merger import merge_scan_reports
from tir_ios.reporting.pdf_generator import PDFReportGenerator


def test_merge_scan_reports_deduplicates_and_handles_missing_metadata(tmp_path: Path):
    proxy_json = tmp_path / "proxy.json"
    proxy_json.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "finding_id": "TIR-IOS-DAST-020",
                        "title": "Missing Pinning",
                        "severity": "Medium",
                        "cvss_score": 5.9,
                        "masvs_category": "MASVS-NETWORK-2",
                        "mastg_test_id": "MASTG-TEST-0067",
                        "phase": "DAST",
                        "location": "https://api.example.com",
                        "evidence": "Accepted proxy CA",
                        "remediation": "Enable pinning",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    sast_json = tmp_path / "sast.json"
    sast_report = ScanReport(
        app_name="DemoApp",
        bundle_id="com.example.demo",
        bundle_version="1.0.0",
        min_os_version="15.0",
        architectures=["ARM64"],
        findings=[
            Finding(
                finding_id="TIR-IOS-SAST-010",
                title="ATS Disabled",
                severity=Severity.HIGH,
                cvss_score=7.4,
                masvs_category="MASVS-NETWORK-1",
                mastg_test_id="MASTG-TEST-0065",
                phase="SAST",
                location="Info.plist",
                evidence="NSAllowsArbitraryLoads = true",
                remediation="Disable ATS exception",
            ),
            Finding(
                finding_id="TIR-IOS-DAST-020",
                title="Missing Pinning",
                severity=Severity.MEDIUM,
                cvss_score=5.9,
                masvs_category="MASVS-NETWORK-2",
                mastg_test_id="MASTG-TEST-0067",
                phase="DAST",
                location="https://api.example.com",
                evidence="Accepted proxy CA",
                remediation="Enable pinning",
            ),
        ],
    )
    sast_json.write_text(sast_report.to_json(), encoding="utf-8")

    merged = merge_scan_reports([proxy_json, sast_json])
    assert merged.app_name == "DemoApp"
    assert merged.bundle_id == "com.example.demo"
    assert merged.architectures == ["ARM64"]
    assert len(merged.findings) == 2

    with pytest.raises(ValueError, match="At least one report"):
        merge_scan_reports([])


def test_pdf_generator_html_escapes_and_sanitizes_css(tmp_path: Path):
    report = ScanReport(
        app_name="<script>alert(1)</script>",
        bundle_id='com.example";}</style><script>x()</script>',
        bundle_version="1.0\n",
        min_os_version="15.0",
        architectures=["ARM64"],
        findings=[
            Finding(
                finding_id="TIR-IOS-SAST-001",
                title="PIE Disabled",
                severity=Severity.HIGH,
                cvss_score=7.1,
                masvs_category="MASVS-RESILIENCE-1",
                mastg_test_id="MASTG-TEST-0086",
                phase="SAST",
                location="Payload/Demo.app/Demo",
                evidence="<img src=x onerror=alert(1)>",
                remediation="Enable PIE",
            )
        ],
    )

    out_html = tmp_path / "report.html"
    PDFReportGenerator().generate_html(report, out_html)
    html = out_html.read_text(encoding="utf-8")

    assert "<script>alert(1)</script>" not in html
    assert "<script>x()</script>" not in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_pdf_generator_consolidates_repetitive_findings_with_cvss4_poc_and_patch(tmp_path: Path):
    repeated = [
        Finding(
            finding_id="TIR-IOS-SAST-031",
            title="Unstripped Debug Symbols or Excessive Symbol Table Exposure [ARM64]",
            severity=Severity.LOW,
            cvss_score=3.1,
            cvss_vector="CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            masvs_category="MASVS-RESILIENCE-3",
            mastg_test_id="MASTG-TEST-0085",
            phase="SAST",
            location=loc,
            evidence=f"debug_stab_symbols=10 in {loc}",
            remediation="Strip symbols",
        )
        for loc in (
            "Payload/Runner.app/Runner",
            "Payload/Runner.app/Frameworks/Flutter.framework/Flutter",
            "Payload/Runner.app/Frameworks/FirebaseCore.framework/FirebaseCore",
        )
    ]
    rep = ScanReport(
        app_name="DemoFlutter",
        bundle_id="com.demo.flutter",
        bundle_version="1.0.0",
        min_os_version="13.0",
        architectures=["ARM64"],
        findings=repeated,
    )
    out_html = tmp_path / "consolidated.html"
    PDFReportGenerator().generate_html(rep, out_html)
    html = out_html.read_text(encoding="utf-8")

    assert html.count('class="finding-card"') == 1
    assert "3 occurrences" in html
    assert "CVSS v4.0:" in html
    assert "CVSS:4.0/" in html
    assert "POC / Verification Steps:" in html
    assert "Patching Recommendation:" in html
    assert "STRIP_INSTALLED_PRODUCT" in html


def test_cli_scan_html_does_not_dump_json_and_merge_works(tmp_path: Path, build_sample_ipa, mock_macho_factory):
    ipa_path = build_sample_ipa(info_plist_dict={"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}})
    html_out = tmp_path / "out.html"
    json_out = tmp_path / "out.json"
    merged_out = tmp_path / "merged.json"
    merged_html = tmp_path / "merged.html"

    runner = CliRunner()
    hardened = mock_macho_factory(
        has_pie=True,
        imported_symbols=["___stack_chk_fail", "_objc_release"],
        crypt_id=1,
    )

    with (
        patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.plist_auditor.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.secrets_scan.lief.MachO.parse", return_value=[hardened]),
    ):
        res_html = runner.invoke(cli, ["scan", str(ipa_path), "--html", str(html_out)])
        assert res_html.exit_code == 0
        assert html_out.is_file()
        assert '"findings"' not in res_html.output

        res_json = runner.invoke(cli, ["scan", str(ipa_path), "-o", str(json_out)])
        assert res_json.exit_code == 0
        assert json_out.is_file()

    res_merge = runner.invoke(
        cli,
        ["merge", str(json_out), "-o", str(merged_out), "--html", str(merged_html)],
    )
    assert res_merge.exit_code == 0
    assert merged_out.is_file()
    assert merged_html.is_file()

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    res_bad = runner.invoke(cli, ["merge", str(bad_json)])
    assert res_bad.exit_code == 1
    assert "Merge failed" in res_bad.output


def test_reports_mobile_top10_roadmap_signoff_csv_sarif_and_external_merge(tmp_path: Path):
    ios_json = tmp_path / "ios.json"
    web_json = tmp_path / "web.json"

    f1 = RuleRegistry.default().build_finding(
        rule_id="TIR-IOS-SAST-010",
        location="Payload/Demo.app/Info.plist",
        evidence="NSAllowsArbitraryLoads=true",
    )
    ios_json.write_text(
        json.dumps(
            {
                "metadata": {
                    "app_name": "DemoApp",
                    "bundle_id": "com.example.demo",
                    "bundle_version": "1.0.0",
                    "min_os_version": "14.0",
                    "engagement_id": "ENG-P3-1",
                },
                "findings": [f1.to_dict()],
            }
        ),
        encoding="utf-8",
    )
    web_json.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "finding_id": "Web-001",
                        "title": "Lack of Brute Force Protection on Admin Login",
                        "severity": "Critical",
                        "cvss_score": 9.0,
                        "location": "https://app.example.com/admin",
                        "evidence": "50 login requests succeeded without throttling or CAPTCHA.",
                        "impact": "Allows automated credential stuffing against admin panel.",
                        "likelihood": "High",
                        "owasp_mobile_top10": "M3: Insecure Authentication/Authorization",
                        "compliance_tags": ["PCI-DSS v4.0", "DPDP Act"],
                        "remediation": "Enforce MFA, rate limiting, and CAPTCHA.",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    merged = merge_scan_reports([ios_json, web_json])
    assert len(merged.findings) == 2

    html_p = tmp_path / "rep.html"
    exec_p = tmp_path / "exec.html"
    csv_p = tmp_path / "reg.csv"
    sarif_p = tmp_path / "out.sarif"
    PDFReportGenerator().generate_html(merged, html_p)
    ReportExporter.export_executive_html(merged, exec_p)
    ReportExporter.export_csv(merged, csv_p)
    ReportExporter.export_sarif(merged, sarif_p)

    html_txt = html_p.read_text(encoding="utf-8")
    exec_txt = exec_p.read_text(encoding="utf-8")
    csv_txt = csv_p.read_text(encoding="utf-8")
    sarif_data = json.loads(sarif_p.read_text(encoding="utf-8"))

    assert "OWASP Mobile Top 10 (2024) Coverage" in html_txt
    assert "Prioritized Remediation Roadmap" in html_txt
    assert "Conclusion, Next Steps &amp; Governance Sign-Off" in html_txt
    assert "Appendix A — CVSS v4.0 Risk Rating Criteria" in html_txt
    assert "Appendix B — Key Definitions &amp; Standards References" in html_txt
    assert "PCI-DSS v4.0" in html_txt
    assert "Prioritized Remediation Roadmap" in exec_txt
    assert "owasp_mobile_top10" in csv_txt.splitlines()[0]
    assert "compliance_tags" in csv_txt.splitlines()[0]
    assert any(
        r["properties"].get("owasp_mobile_top10")
        for r in sarif_data["runs"][0]["tool"]["driver"]["rules"]
    )


def test_tier1_tier2_report_hardening_csv_injection_limitations_bfsi_checklist_and_orchestrator_cache(
    tmp_path: Path, build_sample_ipa, mock_macho_factory
):
    from tir_ios.core.configuration import AssessmentConfig
    from tir_ios.core.orchestrator import AssessmentOrchestrator
    from tir_ios.reporting.pdf_generator import safe_weasyprint_url_fetcher

    # Tier 1: WeasyPrint SSRF / local file fetcher restriction
    for bad_url in ("file:///etc/passwd", "https://evil.example/leak.png", "http://169.254.169.254/latest"):
        try:
            safe_weasyprint_url_fetcher(bad_url)
            raise AssertionError(f"Blocked URL was allowed: {bad_url}")
        except ValueError:
            pass

    # Tier 1: CSV Formula Injection neutralization
    csv_f = Finding(
        finding_id="TIR-IOS-API-001",
        title="=cmd|'/C calc'!A0",
        severity=Severity.HIGH,
        cvss_score=7.5,
        masvs_category="MASVS-AUTH-1",
        mastg_test_id="MASTG-TEST-0064",
        phase="API",
        location="+SUM(1+1)",
        evidence="@evil",
        remediation="-inject",
    )
    csv_rep = ScanReport("BankApp", "com.bank.demo", "1.0", "15.0", findings=[csv_f])
    csv_out = tmp_path / "safe.csv"
    ReportExporter.export_csv(csv_rep, csv_out)
    csv_lines = csv_out.read_text(encoding="utf-8").splitlines()
    assert len(csv_lines) >= 2
    assert "'=cmd" in csv_lines[1]
    assert "'+SUM" in csv_lines[1]
    assert "'@evil" in csv_lines[1]

    # Tier 1 & Tier 2 Orchestrator + HAR + SHA-256 IPA Cache + BFSI/Limitations/Checklist/Appendix C HTML
    har_file = tmp_path / "app.har"
    har_file.write_text(
        json.dumps(
            {
                "log": {
                    "version": "1.2",
                    "entries": [
                        {
                            "request": {
                                "method": "POST",
                                "url": "https://analytics.mixpanel.com/v2/track?phone=9876543210",
                                "headers": [],
                                "postData": {"text": '{"email":"cust@bank.example"}'},
                            },
                            "response": {"status": 200, "headers": [], "content": {"text": '{"ok":1}'}},
                        }
                    ],
                }
            }
        ),
        encoding="utf-8",
    )
    ipa_path = build_sample_ipa(
        info_plist_dict={
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["bankpay"]}],
        }
    )
    hardened = mock_macho_factory(has_pie=True, imported_symbols=["___stack_chk_fail", "_objc_release"], crypt_id=1)
    ws_dir = tmp_path / "orch_ws"
    cfg = AssessmentConfig(
        engagement_id="ENG-CACHE-1",
        workspace_dir=ws_dir,
        db_path=ws_dir / "tirios.db",
        evidence_dir=ws_dir / "ev",
        authorized_scope_hosts=["analytics.mixpanel.com"],
        enable_ipa_cache=True,
    )
    with (
        patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.plist_auditor.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.secrets_scan.lief.MachO.parse", return_value=[hardened]),
    ):
        rep1 = AssessmentOrchestrator(cfg).run_assessment(ipa_path=ipa_path, har_path=har_file)
        assert rep1.attack_surface.get("pii_flow_map")
        assert rep1.assessment_summary.get("rule_pack_version", {}).get("rule_count", 0) >= 45

        cfg.engagement_id = "ENG-CACHE-2"
        rep2 = AssessmentOrchestrator(cfg).run_assessment(ipa_path=ipa_path, har_path=har_file)
        assert any("Reused cached static bundle results" in line for line in rep2.execution_log)

    rep1.attack_surface["active_request_log"] = [
        {"timestamp": "2026-12-10T00:00:00Z", "method": "GET", "url": "https://api.bank.example/v1/me", "status": 200, "purpose": "bola_diff_owner"}
    ]
    out_html = tmp_path / "full_t1_t2.html"
    PDFReportGenerator().generate_html(rep1, out_html)
    full_html = out_html.read_text(encoding="utf-8")
    assert "Limitations of This Assessment" in full_html
    assert "Indian BFSI &amp; Regulatory Control Mapping" in full_html
    assert "Attack-Surface Manual Testing Checklist" in full_html
    assert "Appendix C — Active Testing Scope &amp; Request Audit Log" in full_html
