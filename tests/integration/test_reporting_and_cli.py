import json
from pathlib import Path
from unittest.mock import MagicMock, patch
from click.testing import CliRunner
import pytest

from tir_ios.cli import cli
from tir_ios.core.models import Finding, ScanReport, Severity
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
