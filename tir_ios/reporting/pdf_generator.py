from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any, Dict, List
from jinja2 import Environment, FileSystemLoader

from tir_ios.core.models import Finding, ScanReport
from tir_ios.validation.correlator import FindingCorrelator


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
MASVS_DOMAINS = (
    ("MASVS-STORAGE", "Data Storage & Sensitive Cache"),
    ("MASVS-CRYPTO", "Cryptography & Key Management"),
    ("MASVS-AUTH", "Authentication & Session Management"),
    ("MASVS-NETWORK", "Network Transport & TLS Pinning"),
    ("MASVS-PLATFORM", "Platform APIs, IPC & Privacy"),
    ("MASVS-CODE", "Code Quality, Memory & Supply Chain"),
    ("MASVS-RESILIENCE", "Binary Hardening & Runtime Resilience"),
    ("MASVS-PRIVACY", "Privacy Permissions & Tracking Manifests"),
)


def attach_screenshot_data_uris(evidence_items: List[Dict[str, Any]], max_bytes: int = 2 * 1024 * 1024) -> List[Dict[str, Any]]:
    """Attaches sanitized base64 data URIs for PNG/JPEG screenshot artifacts without mutating originals."""
    enriched: List[Dict[str, Any]] = []
    for raw_ev in evidence_items:
        ev = dict(raw_ev)
        if ev.get("artifact_type") == "screenshot" and not ev.get("image_data_uri"):
            candidate = ev.get("redacted_file_path") or ev.get("file_path") or ""
            if candidate:
                p = Path(str(candidate))
                if p.is_file() and p.stat().st_size <= max_bytes:
                    data = p.read_bytes()
                    if data.startswith(b"\x89PNG\r\n\x1a\n"):
                        ev["image_data_uri"] = "data:image/png;base64," + base64.b64encode(data).decode("ascii")
                    elif data.startswith(b"\xff\xd8\xff"):
                        ev["image_data_uri"] = "data:image/jpeg;base64," + base64.b64encode(data).decode("ascii")
        enriched.append(ev)
    return enriched


def build_masvs_coverage_matrix(
    findings: List[Dict[str, Any]],
    testcase_results: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Summarizes findings and test-case execution status across the 8 OWASP MASVS v2.0 domains."""
    rows: List[Dict[str, Any]] = []
    for domain_id, label in MASVS_DOMAINS:
        matched = [
            f for f in findings
            if str(f.get("masvs_category", "")).startswith(domain_id)
            or (domain_id == "MASVS-PRIVACY" and str(f.get("finding_id", "")).startswith("TIR-IOS-PRIV-"))
        ]
        highest = "None"
        if matched:
            best = min(matched, key=lambda x: SEVERITY_ORDER.get(x.get("severity", "Info"), 99))
            highest = str(best.get("severity", "Info"))
        domain_tcs = [
            tc for tc in testcase_results
            if domain_id in str((tc.get("owasp_mapping") or {}).get("masvs", ""))
            or (domain_id == "MASVS-PRIVACY" and tc.get("testcase_id") == "TC-IOS-PRIV-001")
        ]
        if matched:
            status = "Findings Detected"
        elif any(tc.get("status") == "Passed" for tc in domain_tcs):
            status = "Passed"
        elif domain_tcs and all(tc.get("status") in {"Not tested", "Blocked by environment", "Not applicable"} for tc in domain_tcs):
            status = "Not Tested / Blocked"
        else:
            status = "Passed" if domain_tcs else "Not Assessed"

        rows.append(
            {
                "domain": domain_id,
                "label": label,
                "findings_count": len(matched),
                "highest_severity": highest,
                "status": status,
            }
        )
    return rows


def _sanitize_css_string(value: str) -> str:
    """Escapes characters that could break out of a CSS string or <style> tag."""
    cleaned = re.sub(r"[\r\n\x00-\x1f]", " ", str(value))
    return cleaned.replace("\\", "\\\\").replace('"', '\\"').replace("<", "")


class PDFReportGenerator:
    def __init__(self, template_dir: Path | None = None):
        tpl_dir = template_dir or (Path(__file__).resolve().parent / "templates")
        self.env = Environment(
            loader=FileSystemLoader(str(tpl_dir)),
            autoescape=True,
        )

    def render_html(self, report: ScanReport) -> str:
        consolidated_objs = FindingCorrelator.consolidate_findings(
            [Finding.from_dict(f.to_dict()) for f in report.findings],
            upgrade_cvss4=True,
        )
        payload: Dict[str, Any] = json.loads(report.to_json())
        findings: List[Dict[str, Any]] = sorted(
            [f.to_dict() for f in consolidated_objs],
            key=lambda item: (SEVERITY_ORDER.get(item.get("severity", "Info"), 99), -float(item.get("cvss_score", 0.0))),
        )

        severity_counts = {sev: 0 for sev in SEVERITY_ORDER}
        for item in findings:
            sev = item.get("severity", "Info")
            if sev in severity_counts:
                severity_counts[sev] += 1

        summary = dict(payload.get("assessment_summary", {}) or {})
        assistant = dict(summary.get("assistant_analysis", {}) or {})
        if assistant:
            meta_obj = payload["metadata"]
            assistant["executive_narrative"] = (
                f"Assessment of {meta_obj.get('app_name', 'Application')} "
                f"({meta_obj.get('bundle_id', 'Unknown')} v{meta_obj.get('bundle_version', 'Unknown')}) "
                f"identified {len(findings)} consolidated finding(s): "
                f"{severity_counts['Critical']} Critical, {severity_counts['High']} High, "
                f"{severity_counts['Medium']} Medium, {severity_counts['Low']} Low, and {severity_counts['Info']} Info."
            )
            assistant["severity_distribution"] = severity_counts
            summary["assistant_analysis"] = assistant

        # Keep evidence appendix focused on one representative item per consolidated finding (or non-finding artifacts)
        raw_evidence = attach_screenshot_data_uris(payload.get("evidence_items", []))
        seen_ev_findings = set()
        filtered_evidence: List[Dict[str, Any]] = []
        for ev in raw_evidence:
            fid = ev.get("finding_id", "")
            if ev.get("artifact_type") != "finding_evidence" or fid not in seen_ev_findings:
                filtered_evidence.append(ev)
                if fid:
                    seen_ev_findings.add(fid)

        meta = payload["metadata"]
        inv = payload.get("inventory", {}) or {}
        tc_results = payload.get("testcase_results", [])
        masvs_matrix = build_masvs_coverage_matrix(findings, tc_results)
        template = self.env.get_template("report.html.j2")
        return template.render(
            metadata=meta,
            detected_frameworks=inv.get("detected_frameworks", []),
            missing_privacy_manifests=inv.get("missing_privacy_manifests", []),
            css_bundle_header=f"{_sanitize_css_string(meta.get('bundle_id', 'Unknown'))} (v{_sanitize_css_string(meta.get('bundle_version', 'Unknown'))})",
            findings=findings,
            severity_counts=severity_counts,
            masvs_matrix=masvs_matrix,
            testcase_results=tc_results,
            permissions=payload.get("permissions", []),
            evidence_items=filtered_evidence,
            assessment_summary=summary,
            sbom=payload.get("sbom", {}),
            generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        )

    def generate_pdf(self, report: ScanReport, output_pdf_path: Path) -> Path:
        from weasyprint import HTML

        out_path = Path(output_pdf_path).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        html_content = self.render_html(report)
        HTML(string=html_content).write_pdf(str(out_path))
        return out_path

    def generate_html(self, report: ScanReport, output_html_path: Path) -> Path:
        out_path = Path(output_html_path).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        html_content = self.render_html(report)
        out_path.write_text(html_content, encoding="utf-8")
        return out_path