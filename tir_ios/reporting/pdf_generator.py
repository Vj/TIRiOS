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
MOBILE_TOP10_CATEGORIES = (
    ("M1", "M1: Improper Credential Usage"),
    ("M2", "M2: Inadequate Supply Chain Security"),
    ("M3", "M3: Insecure Authentication/Authorization"),
    ("M4", "M4: Insufficient Input/Output Validation"),
    ("M5", "M5: Insecure Communication"),
    ("M6", "M6: Inadequate Privacy Controls"),
    ("M7", "M7: Insufficient Binary Protections"),
    ("M8", "M8: Security Misconfiguration"),
    ("M9", "M9: Insecure Data Storage"),
    ("M10", "M10: Insufficient Cryptography"),
)
RISK_RATING_CRITERIA = (
    ("Critical", "9.0 – 10.0", "Immediate compromise of sensitive assets, authentication, or core business/payment integrity."),
    ("High", "7.0 – 8.9", "Significant exposure of session tokens, PII, or broken access controls exploitable without exotic prerequisites."),
    ("Medium", "4.0 – 6.9", "Moderate risk or defense-in-depth weakness requiring local access, user interaction, or chaining."),
    ("Low", "0.1 – 3.9", "Limited direct security impact, reconnaissance surface, or hardening improvement."),
    ("Info", "0.0", "Informational inventory, metadata, or compliance observation for review."),
)
GLOSSARY_DEFINITIONS = (
    ("ATS (App Transport Security)", "iOS policy enforcing HTTPS/TLS 1.2+ with Forward Secrecy unless disabled via NSAppTransportSecurity."),
    ("BOLA / IDOR", "Broken Object Level Authorization — accessing/modifying another user's record by manipulating object identifiers."),
    ("CVSS v4.0", "FIRST Common Vulnerability Scoring System v4.0 rating base exploitability and impact from 0.0 to 10.0."),
    ("DAST", "Dynamic Application Security Testing conducted against a running app on device/simulator or via intercepting proxy."),
    ("Frida", "Dynamic instrumentation toolkit used for runtime hooking, Keychain inspection, and BoringSSL/SecTrust telemetry."),
    ("JWT (JSON Web Token)", "Signed bearer token format; must verify asymmetric signature and never embed unencrypted passwords or PII."),
    ("iOS Keychain", "Hardware-backed encrypted credential store; sensitive secrets must use *ThisDeviceOnly accessibility flags."),
    ("OWASP MASVS / MASTG", "OWASP Mobile Application Security Verification Standard v2.0 and Testing Guide."),
    ("SPKI Pinning", "Pinning server public-key SHA-256 hashes (e.g., via NSPinnedDomains or URLSessionDelegate) to block rogue CAs."),
    ("URLCache (Cache.db)", "NSURLSession HTTP disk cache under Library/Caches/; sensitive endpoints must set Cache-Control: no-store."),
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


def build_mobile_top10_matrix(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Summarizes consolidated findings across OWASP Mobile Top 10 (2024) M1-M10."""
    rows: List[Dict[str, Any]] = []
    for code, full_label in MOBILE_TOP10_CATEGORIES:
        matched = [
            f for f in findings
            if str(f.get("owasp_mobile_top10", "")).startswith(f"{code}:")
            or str(f.get("owasp_mobile_top10", "")).startswith(f"{code} ")
        ]
        highest = "None"
        if matched:
            best = min(matched, key=lambda x: SEVERITY_ORDER.get(x.get("severity", "Info"), 99))
            highest = str(best.get("severity", "Info"))
        rows.append(
            {
                "code": code,
                "category": full_label,
                "findings_count": len(matched),
                "highest_severity": highest,
            }
        )
    return rows


def build_remediation_roadmap(findings: List[Dict[str, Any]], limit: int = 12) -> List[Dict[str, Any]]:
    """Builds a prioritized remediation action table ordered by severity and CVSS score."""
    actionable = [f for f in findings if f.get("severity", "Info") != "Info"]
    ordered = sorted(
        actionable,
        key=lambda item: (SEVERITY_ORDER.get(item.get("severity", "Info"), 99), -float(item.get("cvss_score", 0.0))),
    )
    roadmap: List[Dict[str, Any]] = []
    for idx, f in enumerate(ordered[:limit], start=1):
        sev = str(f.get("severity", "Medium"))
        action = str(f.get("patching_recommendation") or f.get("remediation") or f.get("title") or "").splitlines()[0]
        if len(action) > 160:
            action = action[:157].rstrip() + "..."
        roadmap.append(
            {
                "priority": f"{idx} – {sev}",
                "action_item": action or str(f.get("title", "")),
                "related_findings": str(f.get("finding_id", "")),
                "rationale": str(f.get("impact") or f"Mitigates {f.get('masvs_category', 'security')} exposure."),
            }
        )
    return roadmap


def _sanitize_css_string(value: str) -> str:
    """Escapes characters that could break out of a CSS string or <style> tag."""
    cleaned = re.sub(r"[\r\n\x00-\x1f]", " ", str(value))
    return cleaned.replace("\\", "\\\\").replace('"', '\\"').replace("<", "")


def safe_weasyprint_url_fetcher(url: str, *args: Any, **kwargs: Any) -> Dict[str, Any]:
    """Blocks external network and local file:// fetches during WeasyPrint PDF rendering; allows inline image data URIs only."""
    u = str(url or "").strip()
    if u.startswith(("data:image/png;base64,", "data:image/jpeg;base64,")):
        from weasyprint import default_url_fetcher

        return default_url_fetcher(u, *args, **kwargs)
    raise ValueError(f"Blocked untrusted PDF URL fetch: {u[:80]}")


def build_assessment_limitations(report_payload: Dict[str, Any]) -> List[str]:
    """Generates explicit assessment limitation statements from skipped/blocked modules & test execution matrix."""
    limitations: List[str] = []
    tcs = report_payload.get("testcase_results", []) or []
    not_tested = [tc for tc in tcs if tc.get("status") in {"Not tested", "Blocked by environment", "Error"}]
    if not_tested:
        reasons = sorted({str(tc.get("reason") or tc.get("status") or "") for tc in not_tested if tc.get("reason")})
        limitations.append(
            f"{len(not_tested)} OWASP MASVS/MASTG test case(s) could not be completed automatically"
            + (f" ({'; '.join(reasons[:3])})." if reasons else ".")
        )
    atk = report_payload.get("attack_surface", {}) or {}
    if not atk.get("runtime_observed_urls") and not any(f.get("phase") == "DAST" for f in report_payload.get("findings", [])):
        limitations.append("Live iOS runtime instrumentation (Frida DAST) and device storage diffing were not executed in this run.")
    if not atk.get("api_endpoints"):
        limitations.append("No OpenAPI specification or HTTP capture (Burp XML/HAR/mitmproxy) was provided; API/BOLA findings are limited to static extraction.")
    if not limitations:
        limitations.append("All configured profile test cases executed cleanly within the provided scope and artifacts.")
    return limitations


def build_bfsi_compliance_matrix(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Aggregates findings per Indian BFSI, CERT-In, DPDP, and PCI-DSS regulatory framework tag."""
    frameworks = (
        ("RBI Digital Payment Security Controls", "RBI Master Direction — Mobile Banking, Device Binding & Transaction Controls"),
        ("NPCI Mobile App Security Guidelines", "NPCI UPI / Retail Payment App Hardening & Runtime Integrity"),
        ("SEBI CSCRF", "SEBI Cybersecurity and Cyber Resilience Framework (Regulated Entities)"),
        ("CERT-In Mobile Guidelines", "CERT-In Mobile App Security & Incident Readiness Guidelines"),
        ("DPDP Act", "Digital Personal Data Protection Act — PII Consent, Storage & Tracker Minimisation"),
        ("PCI-DSS v4.0", "PCI-DSS v4.0 Cryptography, Key Management & Secure Transmission"),
    )
    rows: List[Dict[str, Any]] = []
    for tag_prefix, desc in frameworks:
        matched = [
            f for f in findings
            if any(str(tag).startswith(tag_prefix) for tag in (f.get("compliance_tags") or []))
        ]
        highest = "None"
        if matched:
            best = min(matched, key=lambda x: SEVERITY_ORDER.get(x.get("severity", "Info"), 99))
            highest = str(best.get("severity", "Info"))
        rows.append(
            {
                "framework": tag_prefix,
                "description": desc,
                "findings_count": len(matched),
                "highest_severity": highest,
                "related_ids": sorted({str(f.get("finding_id", "")) for f in matched})[:8],
            }
        )
    return rows


def build_manual_checklist(report_payload: Dict[str, Any]) -> List[Dict[str, str]]:
    """Derives actionable manual penetration testing checklist items from discovered attack surfaces."""
    items: List[Dict[str, str]] = []
    inv = report_payload.get("inventory", {}) or {}
    atk = report_payload.get("attack_surface", {}) or {}
    schemes = inv.get("url_schemes") or []
    if schemes:
        items.append({
            "surface": f"Custom URL Schemes ({len(schemes)})",
            "flows_to_test": f"Test open-redirect, auth-token injection, and WebView parameter routing across schemes: {', '.join(schemes[:5])}.",
            "status": "Manual verification required",
        })
    cdump = atk.get("class_dump_surface") or {}
    highlights = (cdump.get("categorized_highlights") or {})
    if highlights.get("auth") or highlights.get("payment"):
        sample_syms = (highlights.get("auth", [])[:3] + highlights.get("payment", [])[:3])
        items.append({
            "surface": "Exposed Obj-C / Swift Auth & Payment Symbols",
            "flows_to_test": f"Manually inspect control flow and bypassability around symbols (advisory aid): {', '.join(sample_syms)}.",
            "status": "Manual verification required",
        })
    tcs = [tc for tc in (report_payload.get("testcase_results") or []) if tc.get("status") == "Not tested"]
    if tcs:
        items.append({
            "surface": f"Pending / Not-Tested Controls ({len(tcs)})",
            "flows_to_test": f"Complete runtime/manual verification for: {', '.join(str(t.get('testcase_id')) for t in tcs[:6])}.",
            "status": "Pending",
        })
    return items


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
        mobile_top10_matrix = build_mobile_top10_matrix(findings)
        bfsi_matrix = build_bfsi_compliance_matrix(findings)
        remediation_roadmap = build_remediation_roadmap(findings)
        limitations = build_assessment_limitations(payload)
        manual_checklist = build_manual_checklist(payload)
        active_request_log = (payload.get("attack_surface") or {}).get("active_request_log", [])
        template = self.env.get_template("report.html.j2")
        return template.render(
            metadata=meta,
            detected_frameworks=inv.get("detected_frameworks", []),
            missing_privacy_manifests=inv.get("missing_privacy_manifests", []),
            css_bundle_header=f"{_sanitize_css_string(meta.get('bundle_id', 'Unknown'))} (v{_sanitize_css_string(meta.get('bundle_version', 'Unknown'))})",
            findings=findings,
            severity_counts=severity_counts,
            masvs_matrix=masvs_matrix,
            mobile_top10_matrix=mobile_top10_matrix,
            bfsi_matrix=bfsi_matrix,
            remediation_roadmap=remediation_roadmap,
            limitations=limitations,
            manual_checklist=manual_checklist,
            active_request_log=active_request_log,
            attack_surface=payload.get("attack_surface", {}),
            risk_rating_criteria=RISK_RATING_CRITERIA,
            glossary_definitions=GLOSSARY_DEFINITIONS,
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
        HTML(string=html_content, url_fetcher=safe_weasyprint_url_fetcher).write_pdf(str(out_path))
        return out_path

    def generate_html(self, report: ScanReport, output_html_path: Path) -> Path:
        out_path = Path(output_html_path).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        html_content = self.render_html(report)
        out_path.write_text(html_content, encoding="utf-8")
        return out_path