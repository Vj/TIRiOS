"""Multi-format report exporters: JSON, CSV, SBOM, Retest Report, HTML, PDF, Evidence ZIP (Section 8.4)."""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set

from tir_ios.core.models import Finding, ScanReport
from tir_ios.modules.sast.dependency_scanner import DependencyAndSBOMScanner
from tir_ios.reporting.pdf_generator import (
    PDFReportGenerator,
    RISK_RATING_CRITERIA,
    attach_screenshot_data_uris,
    build_remediation_roadmap,
    safe_weasyprint_url_fetcher,
)
from tir_ios.validation.correlator import FindingCorrelator


_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _escape_csv_cell(val: Any) -> Any:
    """Prevents CSV/spreadsheet formula injection on string cells starting with dangerous prefixes."""
    if not isinstance(val, str):
        return val
    if val and val[0] in _FORMULA_PREFIXES:
        return f"'{val}"
    return val


class ReportExporter:
    """Exports TIRiOS assessments across client and machine-readable formats."""

    @staticmethod
    def export_json(report: ScanReport, output_path: Path) -> Path:
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report.to_json(), encoding="utf-8")
        return out

    @staticmethod
    def export_csv(report: ScanReport, output_path: Path) -> Path:
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        fieldnames = [
            "finding_id",
            "fingerprint",
            "title",
            "severity",
            "cvss_version",
            "cvss_score",
            "cvss_vector",
            "occurrence_count",
            "phase",
            "masvs_category",
            "mastg_test_id",
            "maswe_id",
            "cwe",
            "owasp_mobile_top10",
            "compliance_tags",
            "affected_component",
            "affected_symbol",
            "location",
            "affected_locations",
            "affected_version",
            "validation_status",
            "verification_status",
            "lifecycle_status",
            "confidence",
            "confidence_score",
            "retest_status",
            "suppression_reason",
            "suppression_expires_at",
            "evidence",
            "poc",
            "impact",
            "likelihood",
            "remediation",
            "patching_recommendation",
            "references",
        ]
        with open(out, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for finding in report.findings:
                d = finding.to_dict()
                d["affected_locations"] = "; ".join(d.get("affected_locations") or [])
                d["compliance_tags"] = "; ".join(d.get("compliance_tags") or [])
                d["references"] = "; ".join(d.get("references") or [])
                writer.writerow({k: _escape_csv_cell(d.get(k, "")) for k in fieldnames})
        return out

    @staticmethod
    def export_sbom(report: ScanReport, output_path: Path, fmt: str = "cyclonedx") -> Path:
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        if fmt.lower() == "cyclonedx" and report.sbom.get("bomFormat") == "CycloneDX":
            sbom_payload = report.sbom
        else:
            scanner = DependencyAndSBOMScanner()
            inv_frameworks = (report.inventory or {}).get("embedded_frameworks", [])
            scanner.components = [
                {
                    "name": fw.get("name", "Unknown"),
                    "version": fw.get("version", "Unknown"),
                    "type": "framework",
                    "ecosystem": "cocoapods-or-spm",
                    "location": fw.get("path", "Frameworks"),
                }
                for fw in inv_frameworks
            ]
            sbom_payload = scanner.generate_sbom(
                app_name=report.app_name,
                bundle_id=report.bundle_id,
                app_version=report.bundle_version,
                fmt=fmt,
            )
        out.write_text(json.dumps(sbom_payload, indent=2), encoding="utf-8")
        return out

    @staticmethod
    def build_sarif(report: ScanReport) -> Dict[str, Any]:
        """Builds an OASIS SARIF v2.1.0 representation of consolidated assessment findings."""
        consolidated = FindingCorrelator.consolidate_findings(
            [Finding.from_dict(f.to_dict()) for f in report.findings],
            upgrade_cvss4=True,
        )
        level_map = {
            "Critical": "error",
            "High": "error",
            "Medium": "warning",
            "Low": "note",
            "Info": "note",
        }
        rules_by_id: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for f in consolidated:
            if f.finding_id not in rules_by_id:
                rules_by_id[f.finding_id] = {
                    "id": f.finding_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description or f.title},
                    "help": {
                        "text": f.patching_recommendation or f.remediation,
                        "markdown": f"**Patching Recommendation:**\n\n{f.patching_recommendation or f.remediation}",
                    },
                    "defaultConfiguration": {"level": level_map.get(f.severity.value, "warning")},
                    "properties": {
                        "security-severity": f"{float(f.cvss_score):.1f}",
                        "cvss_version": f.cvss_version or "4.0",
                        "cvss_vector": f.cvss_vector,
                        "masvs_category": f.masvs_category,
                        "mastg_test_id": f.mastg_test_id,
                        "maswe_id": f.maswe_id,
                        "cwe": f.cwe,
                        "owasp_mobile_top10": f.owasp_mobile_top10,
                        "compliance_tags": list(f.compliance_tags),
                        "tags": [t for t in ("security", "ios", f.masvs_category, f.owasp_mobile_top10, *f.compliance_tags) if t],
                    },
                }

            locs = f.affected_locations or ([f.location] if f.location else ["Payload"])
            results.append(
                {
                    "ruleId": f.finding_id,
                    "level": level_map.get(f.severity.value, "warning"),
                    "message": {
                        "text": (
                            f"{f.title} ({f.occurrence_count} occurrence(s)). "
                            f"Evidence: {f.evidence}\n"
                            f"Verification POC: {f.poc}"
                        )
                    },
                    "locations": [
                        {"physicalLocation": {"artifactLocation": {"uri": str(loc)}}}
                        for loc in locs[:50]
                    ],
                    "partialFingerprints": {"tirios/v1": f.fingerprint},
                    "properties": {
                        "severity": f.severity.value,
                        "cvss4_score": float(f.cvss_score),
                        "cvss4_vector": f.cvss_vector,
                        "validation_status": f.validation_status,
                        "verification_status": f.verification_status,
                        "lifecycle_status": f.lifecycle_status,
                        "maswe_id": f.maswe_id,
                        "occurrence_count": f.occurrence_count,
                    },
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "TIRiOS",
                            "version": "1.0.0",
                            "informationUri": "https://owasp.org/www-project-mobile-app-security/",
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "invocations": [{"executionSuccessful": True}],
                    "results": results,
                }
            ],
        }

    @staticmethod
    def export_sarif(report: ScanReport, output_path: Path) -> Path:
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(ReportExporter.build_sarif(report), indent=2), encoding="utf-8")
        return out

    @staticmethod
    def export_suppressions(
        report: ScanReport,
        output_path: Path,
        statuses: Optional[Set[str]] = None,
        expires_days: int = 90,
    ) -> Path:
        """Exports triaged False Positive / Accepted Risk / Suppressed findings to a reusable suppressions.json."""
        target_statuses = {s.lower() for s in (statuses or {"false positive", "accepted risk", "suppressed"})}
        expires_at = (datetime.now(timezone.utc) + timedelta(days=max(1, expires_days))).strftime("%Y-%m-%d")
        entries: List[Dict[str, str]] = []

        for f in report.findings:
            lc = (f.lifecycle_status or "").lower()
            vs = (f.validation_status or "").lower()
            if lc in target_statuses or vs in target_statuses:
                status_val = f.lifecycle_status or f.validation_status or "False positive"
                entries.append(
                    {
                        "fingerprint": f.fingerprint,
                        "finding_id": f.finding_id,
                        "title": f.title,
                        "location_regex": re.escape(f.affected_locations[0] if f.affected_locations else f.location),
                        "status": status_val,
                        "reason": f.suppression_reason or f"Exported from engagement {report.engagement_id or 'TIRiOS'}",
                        "expires_at": f.suppression_expires_at or expires_at,
                    }
                )

        payload = {
            "schema_version": "1.0.0",
            "engagement_id": report.engagement_id,
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "suppressions": entries,
        }
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return out

    @staticmethod
    def export_html(report: ScanReport, output_path: Path) -> Path:
        return PDFReportGenerator().generate_html(report, output_path)

    @staticmethod
    def export_pdf(report: ScanReport, output_path: Path) -> Path:
        return PDFReportGenerator().generate_pdf(report, output_path)

    @staticmethod
    def export_retest_json(comparison: Dict[str, Any], output_path: Path) -> Path:
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(comparison, indent=2), encoding="utf-8")
        return out

    @staticmethod
    def render_retest_html(comparison: Dict[str, Any]) -> str:
        from jinja2 import Environment, FileSystemLoader

        tpl_dir = Path(__file__).resolve().parent / "templates"
        env = Environment(loader=FileSystemLoader(str(tpl_dir)), autoescape=True)
        tpl = env.get_template("retest_report.html.j2")
        return tpl.render(comparison=comparison)

    @staticmethod
    def export_retest_html(comparison: Dict[str, Any], output_path: Path) -> Path:
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(ReportExporter.render_retest_html(comparison), encoding="utf-8")
        return out

    @staticmethod
    def export_retest_pdf(comparison: Dict[str, Any], output_path: Path) -> Path:
        from weasyprint import HTML

        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        HTML(string=ReportExporter.render_retest_html(comparison), url_fetcher=safe_weasyprint_url_fetcher).write_pdf(str(out))
        return out

    @staticmethod
    def render_evidence_appendix_html(report: ScanReport) -> str:
        from jinja2 import Environment, FileSystemLoader

        payload = report.to_dict()
        tpl_dir = Path(__file__).resolve().parent / "templates"
        env = Environment(loader=FileSystemLoader(str(tpl_dir)), autoescape=True)
        tpl = env.get_template("evidence_appendix.html.j2")
        ev_items = attach_screenshot_data_uris(payload.get("evidence_items", []))
        return tpl.render(metadata=payload["metadata"], evidence_items=ev_items)

    @staticmethod
    def export_evidence_appendix_html(report: ScanReport, output_path: Path) -> Path:
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(ReportExporter.render_evidence_appendix_html(report), encoding="utf-8")
        return out

    @staticmethod
    def export_evidence_appendix_pdf(report: ScanReport, output_path: Path) -> Path:
        from weasyprint import HTML

        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        HTML(string=ReportExporter.render_evidence_appendix_html(report), url_fetcher=safe_weasyprint_url_fetcher).write_pdf(str(out))
        return out

    @staticmethod
    def render_executive_html(report: ScanReport) -> str:
        from jinja2 import Environment, FileSystemLoader

        consolidated = FindingCorrelator.consolidate_findings(
            [Finding.from_dict(f.to_dict()) for f in report.findings],
            upgrade_cvss4=True,
        )
        payload = report.to_dict()
        findings = [f.to_dict() for f in consolidated]
        severity_counts = {sev: 0 for sev in ("Critical", "High", "Medium", "Low", "Info")}
        for item in findings:
            sev = item.get("severity", "Info")
            if sev in severity_counts:
                severity_counts[sev] += 1

        priority_findings = [f for f in findings if f.get("severity") in {"Critical", "High"}]
        summary = dict(payload.get("assessment_summary", {}) or {})
        assistant = dict(summary.get("assistant_analysis", {}) or {})
        meta_obj = payload["metadata"]
        assistant["executive_narrative"] = (
            f"Assessment of {meta_obj.get('app_name', 'Application')} "
            f"({meta_obj.get('bundle_id', 'Unknown')} v{meta_obj.get('bundle_version', 'Unknown')}) "
            f"identified {len(findings)} consolidated finding(s): "
            f"{severity_counts['Critical']} Critical, {severity_counts['High']} High, "
            f"{severity_counts['Medium']} Medium, {severity_counts['Low']} Low, and {severity_counts['Info']} Info."
        )

        tpl_dir = Path(__file__).resolve().parent / "templates"
        env = Environment(loader=FileSystemLoader(str(tpl_dir)), autoescape=True)
        tpl = env.get_template("executive_report.html.j2")
        return tpl.render(
            metadata=payload["metadata"],
            severity_counts=severity_counts,
            priority_findings=priority_findings,
            remediation_roadmap=build_remediation_roadmap(findings),
            risk_rating_criteria=RISK_RATING_CRITERIA,
            assessment_summary=summary,
            assistant_analysis=assistant,
        )

    @staticmethod
    def export_executive_html(report: ScanReport, output_path: Path) -> Path:
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(ReportExporter.render_executive_html(report), encoding="utf-8")
        return out

    @staticmethod
    def export_executive_pdf(report: ScanReport, output_path: Path) -> Path:
        from weasyprint import HTML

        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        HTML(string=ReportExporter.render_executive_html(report), url_fetcher=safe_weasyprint_url_fetcher).write_pdf(str(out))
        return out

    @staticmethod
    def render_compare_html(comparison: Dict[str, Any]) -> str:
        from jinja2 import Environment, FileSystemLoader

        tpl_dir = Path(__file__).resolve().parent / "templates"
        env = Environment(loader=FileSystemLoader(str(tpl_dir)), autoescape=True)
        tpl = env.get_template("compare_report.html.j2")
        return tpl.render(comparison=comparison)

    @staticmethod
    def export_compare_html(comparison: Dict[str, Any], output_path: Path) -> Path:
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(ReportExporter.render_compare_html(comparison), encoding="utf-8")
        return out
