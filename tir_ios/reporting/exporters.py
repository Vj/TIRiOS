"""Multi-format report exporters: JSON, CSV, SBOM, Retest Report, HTML, PDF, Evidence ZIP (Section 8.4)."""

import csv
import json
from pathlib import Path
from typing import Any, Dict

from tir_ios.core.models import ScanReport
from tir_ios.modules.sast.dependency_scanner import DependencyAndSBOMScanner
from tir_ios.reporting.pdf_generator import PDFReportGenerator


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
            "cvss_score",
            "cvss_vector",
            "phase",
            "masvs_category",
            "mastg_test_id",
            "cwe",
            "affected_component",
            "affected_symbol",
            "location",
            "affected_version",
            "validation_status",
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
        ]
        with open(out, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for finding in report.findings:
                d = finding.to_dict()
                writer.writerow({k: d.get(k, "") for k in fieldnames})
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
        HTML(string=ReportExporter.render_retest_html(comparison)).write_pdf(str(out))
        return out

    @staticmethod
    def render_evidence_appendix_html(report: ScanReport) -> str:
        from jinja2 import Environment, FileSystemLoader

        payload = report.to_dict()
        tpl_dir = Path(__file__).resolve().parent / "templates"
        env = Environment(loader=FileSystemLoader(str(tpl_dir)), autoescape=True)
        tpl = env.get_template("evidence_appendix.html.j2")
        return tpl.render(metadata=payload["metadata"], evidence_items=payload.get("evidence_items", []))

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
        HTML(string=ReportExporter.render_evidence_appendix_html(report)).write_pdf(str(out))
        return out

    @staticmethod
    def render_executive_html(report: ScanReport) -> str:
        from jinja2 import Environment, FileSystemLoader

        payload = report.to_dict()
        findings = payload.get("findings", [])
        severity_counts = {sev: 0 for sev in ("Critical", "High", "Medium", "Low", "Info")}
        for item in findings:
            sev = item.get("severity", "Info")
            if sev in severity_counts:
                severity_counts[sev] += 1

        priority_findings = [f for f in findings if f.get("severity") in {"Critical", "High"}]
        summary = payload.get("assessment_summary", {})
        assistant = summary.get("assistant_analysis", {})

        tpl_dir = Path(__file__).resolve().parent / "templates"
        env = Environment(loader=FileSystemLoader(str(tpl_dir)), autoescape=True)
        tpl = env.get_template("executive_report.html.j2")
        return tpl.render(
            metadata=payload["metadata"],
            severity_counts=severity_counts,
            priority_findings=priority_findings,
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
        HTML(string=ReportExporter.render_executive_html(report)).write_pdf(str(out))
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
