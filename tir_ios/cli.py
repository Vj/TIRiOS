from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import time
from typing import Any, Dict, List, Optional
import click

from tir_ios import __version__
from tir_ios.acquisition.app_identifier import ApplicationIdentifier
from tir_ios.core.configuration import AssessmentConfig
from tir_ios.core.exceptions import TIRiOSError
from tir_ios.core.ipa_extractor import IPAExtractionError, IPAWorkspace
from tir_ios.core.models import Finding, ScanReport, VALID_LIFECYCLE_STATUSES
from tir_ios.core.orchestrator import AssessmentOrchestrator
from tir_ios.modules.sast.macho_inspector import MachOInspector
from tir_ios.modules.sast.plist_auditor import PlistAuditor
from tir_ios.modules.sast.secrets_scan import SecretsScanner
from tir_ios.reporting.exporters import ReportExporter
from tir_ios.reporting.merger import merge_scan_reports

_SAFE_ENGAGEMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$")


def _validate_engagement_id(value: str) -> str:
    cleaned = value.strip()
    if not _SAFE_ENGAGEMENT_RE.match(cleaned):
        raise click.BadParameter("Engagement ID must be 1-64 alphanumeric, '.', '_', or '-' characters.")
    return cleaned


@click.group()
@click.version_option(version=__version__, prog_name="TIRiOS")
def cli() -> None:
    """TIRiOS v1.0.0 - Enterprise iOS Security Assessment & Penetration Testing Platform."""


@cli.command("doctor")
@click.option("--json-out", is_flag=True, help="Print diagnostics as JSON.")
def doctor_cmd(json_out: bool) -> None:
    """Check host OS capabilities, dependencies, external tools, and connected devices."""
    info = AssessmentOrchestrator.doctor()
    if json_out:
        click.echo(json.dumps(info, indent=2))
        return

    click.echo(f"TIRiOS v{info['version']} (Python {info['python_version']}, Host: {info['capabilities']['host_os']})")
    click.echo("Dependencies:")
    for pkg, status in info["dependencies"].items():
        click.echo(f"  - {pkg}: {status}")
    click.echo("External Tools:")
    for tool, avail in info["external_tools"].items():
        click.echo(f"  - {tool}: {'available' if avail else 'not found'}")
    click.echo(f"Connected Devices: {len(info['connected_devices'])}")
    for dev in info["connected_devices"]:
        click.echo(f"  - [{dev.get('type')}] {dev.get('device_name')} (iOS {dev.get('ios_version')}) {dev.get('udid')}")


@cli.group("device")
def device_group() -> None:
    """Inspect connected physical iOS devices and simulators."""


@device_group.command("list")
@click.option("--unmasked", is_flag=True, help="Show raw device UDIDs instead of privacy hashes.")
def device_list_cmd(unmasked: bool) -> None:
    """List connected iOS devices and booted macOS simulators."""
    from tir_ios.core.device_bridge import IOSDeviceBridge

    devices = IOSDeviceBridge.list_connected_devices(privacy_mask=not unmasked)
    click.echo(json.dumps(devices, indent=2))


@device_group.command("inspect")
@click.option("--device", "device_id", default=None, help="Target device UDID, masked ID, or name.")
@click.option("--unmasked", is_flag=True, help="Show raw device UDID.")
def device_inspect_cmd(device_id: str | None, unmasked: bool) -> None:
    """Inspect a connected iOS device or Simulator runtime environment (GAP 02)."""
    from tir_ios.core.device_bridge import DeviceConnectionError, IOSDeviceBridge

    try:
        info = IOSDeviceBridge.inspect_device(device_id=device_id, privacy_mask=not unmasked)
        click.echo(json.dumps(info, indent=2))
    except DeviceConnectionError as exc:
        click.echo(f"[!] Device inspection unavailable: {exc}", err=True)
        sys.exit(1)


@device_group.command("capabilities")
@click.option("--device", "device_id", default=None, help="Optional connected device ID to resolve its environment type.")
@click.option(
    "--type",
    "device_type",
    type=click.Choice(["all", "simulator", "non_jailbroken", "jailbroken"], case_sensitive=False),
    default="all",
    show_default=True,
)
def device_capabilities_cmd(device_id: str | None, device_type: str) -> None:
    """Display iOS DAST capabilities supported across Simulator, Non-Jailbroken, and Jailbroken devices (GAP 02)."""
    from tir_ios.core.device_bridge import IOSDeviceBridge

    resolved = None if device_type == "all" else device_type
    if resolved is None and device_id:
        try:
            resolved = IOSDeviceBridge.inspect_device(device_id=device_id).get("environment")
        except Exception:
            resolved = None
    click.echo(json.dumps(IOSDeviceBridge.device_capability_matrix(resolved), indent=2))


@cli.group("runtime")
def runtime_group() -> None:
    """Execute and analyze live runtime instrumentation, logs, and storage behavior (GAP 02)."""


@runtime_group.command("monitor")
@click.option("--engagement-id", required=True, help="Engagement identifier.")
@click.option("--bundle-id", required=True, help="Target application bundle identifier.")
@click.option("--executable", required=True, help="Target CFBundleExecutable name.")
@click.option("--udid", default=None, help="Optional device UDID.")
@click.option("--duration", default=15, show_default=True, type=int, help="Monitoring window in seconds.")
@click.option("--profile", default="non-jailbroken", show_default=True, type=click.Choice(["non-jailbroken", "jailbroken", "comprehensive"]))
@click.option("-o", "--output", "output_dir", type=click.Path(path_type=Path), default=Path("reports"), show_default=True)
def runtime_monitor_cmd(
    engagement_id: str,
    bundle_id: str,
    executable: str,
    udid: str | None,
    duration: int,
    profile: str,
    output_dir: Path,
) -> None:
    """Run live runtime/device monitoring modules for an authorized engagement."""
    try:
        engagement_id = _validate_engagement_id(engagement_id)
        cfg = AssessmentConfig(
            engagement_id=engagement_id,
            profile="custom",
            workspace_dir=output_dir,
            db_path=output_dir / "tirios.db",
            evidence_dir=output_dir / "evidence",
            custom_modules=["acquisition", "dast_storage_and_logs", "frida_runtime"]
            if profile != "non-jailbroken"
            else ["acquisition", "dast_storage_and_logs"],
        )
        report = AssessmentOrchestrator(cfg).run_assessment(
            bundle_id=bundle_id,
            executable=executable,
            dast_duration=duration,
            udid=udid,
        )
        out_json = ReportExporter.export_json(report, output_dir / f"{engagement_id}_runtime_monitor.json")
        click.echo(json.dumps({"engagement_id": engagement_id, "report_path": str(out_json), "summary": report.assessment_summary}, indent=2))
    except (TIRiOSError, ValueError) as exc:
        click.echo(f"[!] Runtime monitor failed: {exc}", err=True)
        sys.exit(1)


@runtime_group.command("analyze")
@click.option("--engagement-id", required=True, help="Engagement identifier stored in SQLite DB.")
@click.option("--db", "db_path", type=click.Path(dir_okay=False, path_type=Path), default=Path("reports/tirios.db"), show_default=True)
@click.option("--container-dir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None, help="Optional pulled sandbox container directory for deep GAP-03 storage analysis.")
@click.option("--keychain-dump", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional JSON keychain dump export.")
@click.option("-o", "--output", type=click.Path(path_type=Path), default=None, help="Optional output analysis JSON path.")
def runtime_analyze_cmd(
    engagement_id: str,
    db_path: Path,
    container_dir: Path | None,
    keychain_dump: Path | None,
    output: Path | None,
) -> None:
    """Analyze runtime storage containers, Keychain dumps, or persisted DAST engagement findings (GAP 02/03)."""
    try:
        from tir_ios.database.store import AssessmentDatabase
        from tir_ios.modules.dast.storage_monitor import SandboxStorageMonitor

        engagement_id = _validate_engagement_id(engagement_id)
        analysis: dict[str, object] = {"engagement_id": engagement_id}

        if container_dir or keychain_dump:
            kc_entries = json.loads(keychain_dump.read_text(encoding="utf-8")) if keychain_dump else None
            mon = SandboxStorageMonitor()
            root = container_dir or db_path.parent
            res = mon.assess_storage_container(root, keychain_entries=kc_entries)
            analysis["storage_assessment"] = {
                "categories_covered": res["categories_covered"],
                "total_locations_inventoried": res["total_locations_inventoried"],
                "total_weaknesses_confirmed": res["total_weaknesses_confirmed"],
                "discovered_locations": res["discovered_locations"],
                "findings": [f.to_dict() for f in res["findings"]],
            }

        if db_path.is_file():
            rep = AssessmentDatabase(db_path).load_engagement_report(engagement_id)
            dast_findings = [f.to_dict() for f in rep.findings if f.phase == "DAST"]
            analysis["persisted_dast_findings_count"] = len(dast_findings)
            analysis["persisted_dast_findings"] = dast_findings
            analysis["device_posture"] = rep.assessment_summary.get("device_posture", {})

        text = json.dumps(analysis, indent=2)
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(text, encoding="utf-8")
            click.echo(f"[+] Runtime analysis written to {output}")
        else:
            click.echo(text)
    except (TIRiOSError, ValueError, json.JSONDecodeError) as exc:
        click.echo(f"[!] Runtime analyze failed: {exc}", err=True)
        sys.exit(1)


@cli.group("evidence")
def evidence_group() -> None:
    """Manage, verify SHA-256 integrity, and export client-redacted evidence packages (GAP 07)."""


@evidence_group.command("list")
@click.option("--engagement-id", required=True, help="Engagement identifier.")
@click.option("--db", "db_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=Path("reports/tirios.db"), show_default=True)
def evidence_list_cmd(engagement_id: str, db_path: Path) -> None:
    """List recorded evidence items and integrity hashes for an engagement."""
    try:
        from tir_ios.database.store import AssessmentDatabase

        engagement_id = _validate_engagement_id(engagement_id)
        rep = AssessmentDatabase(db_path).load_engagement_report(engagement_id)
        click.echo(json.dumps({"engagement_id": engagement_id, "total": len(rep.evidence_items), "items": rep.evidence_items}, indent=2))
    except (TIRiOSError, ValueError) as exc:
        click.echo(f"[!] Evidence listing failed: {exc}", err=True)
        sys.exit(1)


@evidence_group.command("verify")
@click.option("--engagement-id", required=True, help="Engagement identifier.")
@click.option("--db", "db_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=Path("reports/tirios.db"), show_default=True)
@click.option("--zip", "zip_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional Evidence ZIP package to verify instead of DB paths.")
def evidence_verify_cmd(engagement_id: str, db_path: Path, zip_path: Path | None) -> None:
    """Verify SHA-256 chain-of-custody integrity for stored evidence or an Evidence ZIP."""
    try:
        from tir_ios.database.store import AssessmentDatabase
        from tir_ios.evidence.evidence_manager import EvidenceManager

        engagement_id = _validate_engagement_id(engagement_id)
        if zip_path is not None:
            result = EvidenceManager.verify_evidence_zip(zip_path)
        else:
            rep = AssessmentDatabase(db_path).load_engagement_report(engagement_id)
            ev_dir = db_path.parent / "evidence" / engagement_id
            mgr = EvidenceManager.from_items(ev_dir, rep.evidence_items, engagement_id=engagement_id)
            result = mgr.verify_integrity()
        click.echo(json.dumps(result, indent=2))
        if not result.get("verified"):
            sys.exit(1)
    except (TIRiOSError, ValueError) as exc:
        click.echo(f"[!] Evidence verification failed: {exc}", err=True)
        sys.exit(1)


@evidence_group.command("export")
@click.option("--engagement-id", required=True, help="Engagement identifier.")
@click.option("--db", "db_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=Path("reports/tirios.db"), show_default=True)
@click.option("-o", "--output", "zip_path", type=click.Path(path_type=Path), required=True, help="Destination Evidence ZIP path.")
@click.option("--include-raw", is_flag=True, help="Include unredacted originals alongside client-safe redacted copies.")
def evidence_export_cmd(engagement_id: str, db_path: Path, zip_path: Path, include_raw: bool) -> None:
    """Export redacted client-facing Evidence ZIP (preserving unredacted custody originals locally)."""
    try:
        from tir_ios.database.store import AssessmentDatabase
        from tir_ios.evidence.evidence_manager import EvidenceManager

        engagement_id = _validate_engagement_id(engagement_id)
        rep = AssessmentDatabase(db_path).load_engagement_report(engagement_id)
        ev_dir = db_path.parent / "evidence" / engagement_id
        mgr = EvidenceManager.from_items(ev_dir, rep.evidence_items, engagement_id=engagement_id)
        out = mgr.export_evidence_zip(zip_path, include_raw=include_raw)
        click.echo(f"[+] Evidence ZIP exported: {out} ({len(rep.evidence_items)} items)")
    except (TIRiOSError, ValueError) as exc:
        click.echo(f"[!] Evidence export failed: {exc}", err=True)
        sys.exit(1)


@cli.group("sbom")
def sbom_group() -> None:
    """Generate CycloneDX / SPDX SBOMs and supply-chain vulnerability evaluations (GAP 10)."""


@sbom_group.command("generate")
@click.option("--ipa", "ipa_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Target .ipa package.")
@click.option("--source", "source_dir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None, help="Optional Swift/Obj-C project directory with lockfiles.")
@click.option("--format", "fmt", type=click.Choice(["cyclonedx", "spdx"], case_sensitive=False), default="cyclonedx", show_default=True)
@click.option("-o", "--output", "output_path", type=click.Path(path_type=Path), default=None, help="Output SBOM JSON file path.")
@click.option("--app-name", default=None, help="Override application name.")
@click.option("--bundle-id", default=None, help="Override bundle ID.")
@click.option("--version", "app_version", default="Unknown", help="Override version.")
def sbom_generate_cmd(
    ipa_path: Path | None,
    source_dir: Path | None,
    fmt: str,
    output_path: Path | None,
    app_name: str | None,
    bundle_id: str | None,
    app_version: str,
) -> None:
    """Generate a CycloneDX 1.5 or SPDX 2.3 SBOM from embedded frameworks and lockfiles."""
    try:
        from tir_ios.modules.sast.dependency_scanner import DependencyAndSBOMScanner

        if ipa_path is None and source_dir is None:
            raise click.UsageError("Provide at least --ipa or --source.")

        ident = ApplicationIdentifier()
        resolved_name = app_name or "iOSApp"
        resolved_bid = bundle_id or "com.example.app"
        resolved_ver = app_version

        if ipa_path is not None:
            inv = ident.from_ipa(ipa_path)
            resolved_name = app_name or inv.app_name
            resolved_bid = bundle_id or inv.bundle_id
            resolved_ver = app_version if app_version != "Unknown" else inv.version
            with IPAWorkspace(ipa_path) as ws:
                scanner = DependencyAndSBOMScanner(app_dir=ws.app_dir, source_dir=source_dir)
                scanner.run_all()
                sbom = scanner.generate_sbom(resolved_name, resolved_bid, resolved_ver, fmt=fmt.lower())
        else:
            scanner = DependencyAndSBOMScanner(source_dir=source_dir)
            scanner.run_all()
            sbom = scanner.generate_sbom(resolved_name, resolved_bid, resolved_ver, fmt=fmt.lower())

        rendered = json.dumps(sbom, indent=2)
        if output_path:
            out = Path(output_path).resolve()
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(rendered, encoding="utf-8")
            click.echo(f"[+] {fmt.upper()} SBOM written to {out}")
        else:
            click.echo(rendered)
    except (TIRiOSError, IPAExtractionError, ValueError) as exc:
        click.echo(f"[!] SBOM generation failed: {exc}", err=True)
        sys.exit(1)


@cli.group("app")
def app_group() -> None:
    """Acquire and inspect iOS applications and specifications (M01)."""


@app_group.command("inspect")
@click.option("--ipa", "ipa_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None)
@click.option("--bundle", "bundle_dir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None)
@click.option("--source", "source_dir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None)
@click.option("--api-spec", "api_spec", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None)
@click.option("--installed", "installed_bundle_id", default=None, help="Installed app bundle ID on USB device.")
def app_inspect_cmd(
    ipa_path: Path | None,
    bundle_dir: Path | None,
    source_dir: Path | None,
    api_spec: Path | None,
    installed_bundle_id: str | None,
) -> None:
    """Extract application identification metadata, SHA-256, entitlements, and inventory."""
    try:
        identifier = ApplicationIdentifier()
        if ipa_path:
            inv = identifier.from_ipa(ipa_path)
        elif bundle_dir:
            inv = identifier.from_extracted_bundle(bundle_dir)
        elif source_dir:
            inv = identifier.from_source_directory(source_dir)
        elif api_spec:
            inv = identifier.from_api_spec(api_spec)
        elif installed_bundle_id:
            inv = identifier.from_installed_app(installed_bundle_id)
        else:
            raise click.UsageError("Provide one of --ipa, --bundle, --source, --api-spec, or --installed.")
        click.echo(json.dumps(inv.to_dict(), indent=2))
    except TIRiOSError as exc:
        click.echo(f"[!] Inspection failed: {exc}", err=True)
        sys.exit(1)


@cli.command("assess")
@click.option("--ipa", "ipa_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None)
@click.option("--bundle", "bundle_dir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None)
@click.option("--source", "source_dir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None)
@click.option("--api-spec", "api_spec", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None)
@click.option("--installed", "installed_bundle_id", default=None, help="Target bundle ID installed on a USB device.")
@click.option("--api-base-url", "api_base_url", default=None, help="Authorized API base URL for active endpoint checks when --online is set.")
@click.option("--proxy-findings", "proxy_findings", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional proxy_findings.json exported by ProxyTrafficAuditor.")
@click.option("--burp-xml", "burp_xml", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional Burp Suite XML HTTP history export.")
@click.option("--har", "har_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional HTTP Archive (.har v1.2) capture from Proxyman or Charles.")
@click.option("--zap-report", "zap_report", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional OWASP ZAP JSON/XML scan report.")
@click.option("--test-accounts", "test_accounts", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional authorized multi-role test-accounts JSON configuration.")
@click.option("--suppressions", "suppressions_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional false-positive suppression allowlist JSON.")
@click.option("--custom-rules", "custom_rules_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional team-specific YAML or JSON custom rule pack.")
@click.option("--enable-semgrep", is_flag=True, help="Run Semgrep on --source when semgrep CLI is installed.")
@click.option("--resume", "resume_checkpoint", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Resume assessment from a saved checkpoint JSON.")
@click.option("--config", "config_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional AssessmentConfig JSON file.")
@click.option("--bundle-id", default=None, help="Manual bundle ID if no IPA/bundle is provided.")
@click.option("--app-name", default=None, help="Manual app name.")
@click.option("--version", "app_version", default="Unknown", help="Manual application version.")
@click.option("--profile", default="standard", show_default=True, help="Assessment profile (quick, standard, comprehensive, jailbroken, non-jailbroken, api-focused, privacy-focused, retest, custom).")
@click.option("--modules", default="", help="Comma-separated modules when --profile custom.")
@click.option("--engagement-id", default="ENG-IOS-001", show_default=True, help="Engagement identifier.")
@click.option("--client", "client_name", default="Internal Security Assessment", show_default=True)
@click.option("--output", "-o", "output_dir", type=click.Path(path_type=Path), default=Path("reports"), show_default=True, help="Output directory for reports & DB.")
@click.option("--baseline", "baseline_json", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional baseline JSON report for posture comparison.")
@click.option("--offline/--online", "offline_mode", default=True, show_default=True, help="Operate offline without external API/AASA network checks.")
@click.option("--target-domains", default="", help="Comma-separated authorized target domains for AASA verification when --online.")
@click.option("--scope-hosts", "scope_hosts", default="", help="Comma-separated authorized hostnames permitted for live active checks.")
@click.option("--active-authorized", "active_authorized", is_flag=True, help="Explicitly confirm authorization before executing live read-only API/BOLA/Attest/TLS checks.")
@click.option("--no-ipa-cache", "no_ipa_cache", is_flag=True, help="Disable SHA-256 static IPA bundle result caching.")
@click.option("--html/--no-html", default=True, show_default=True, help="Generate HTML report.")
@click.option("--pdf", is_flag=True, help="Generate PDF report (requires WeasyPrint native libs).")
@click.option("--csv", "csv_out", is_flag=True, help="Generate CSV vulnerability register.")
@click.option("--sarif", "sarif_out", is_flag=True, help="Generate SARIF v2.1.0 JSON report for CI/CD code scanning.")
@click.option(
    "--fail-on",
    "fail_on",
    type=click.Choice(["none", "Critical", "High", "Medium", "Low", "Info"], case_sensitive=False),
    default="none",
    show_default=True,
    help="Exit non-zero (code 2) if consolidated findings meet or exceed this severity threshold.",
)
@click.option("--sbom", "sbom_fmt", type=click.Choice(["none", "cyclonedx", "spdx"]), default="cyclonedx", show_default=True)
@click.option("--export-web-targets", "export_web_targets", is_flag=True, help="Export extracted API/Firebase/cloud hosts JSON for web VAPT / TIRtcp.")
@click.option("--evidence-zip", is_flag=True, help="Package collected evidence into a ZIP archive.")
@click.option("--evidence-appendix", is_flag=True, help="Generate standalone HTML/PDF Evidence Appendix report.")
@click.option("--exec-report", is_flag=True, help="Generate standalone Executive Summary HTML/PDF report.")
@click.option("--udid", default=None, help="Target iOS device UDID for dynamic profiles.")
@click.option("--duration", default=30, show_default=True, help="Dynamic monitoring duration in seconds.")
@click.option("--run-proxy", is_flag=True, help="Launch managed mitmdump proxy capture during DAST window.")
@click.option("--proxy-port", default=8080, show_default=True, type=int, help="Port for managed mitmdump proxy.")
def assess_cmd(
    ipa_path: Path | None,
    bundle_dir: Path | None,
    source_dir: Path | None,
    api_spec: Path | None,
    installed_bundle_id: str | None,
    api_base_url: str | None,
    proxy_findings: Path | None,
    burp_xml: Path | None,
    har_path: Path | None,
    zap_report: Path | None,
    test_accounts: Path | None,
    suppressions_path: Path | None,
    custom_rules_path: Path | None,
    enable_semgrep: bool,
    resume_checkpoint: Path | None,
    config_path: Path | None,
    bundle_id: str | None,
    app_name: str | None,
    app_version: str,
    profile: str,
    modules: str,
    engagement_id: str,
    client_name: str,
    output_dir: Path,
    baseline_json: Path | None,
    offline_mode: bool,
    target_domains: str,
    scope_hosts: str,
    active_authorized: bool,
    no_ipa_cache: bool,
    html: bool,
    pdf: bool,
    csv_out: bool,
    sarif_out: bool,
    fail_on: str,
    sbom_fmt: str,
    export_web_targets: bool,
    evidence_zip: bool,
    evidence_appendix: bool,
    exec_report: bool,
    udid: str | None,
    duration: int,
    run_proxy: bool,
    proxy_port: int,
) -> None:
    """Run an end-to-end automated security assessment using a profile."""
    try:
        engagement_id = _validate_engagement_id(engagement_id)
        if not any([ipa_path, bundle_dir, source_dir, api_spec, bundle_id, installed_bundle_id]):
            raise click.UsageError("Provide at least one target (--ipa, --bundle, --source, --api-spec, --installed, or --bundle-id).")

        custom_mods = [m.strip() for m in modules.split(",") if m.strip()] if modules else []
        domains_list = [d.strip() for d in target_domains.split(",") if d.strip()] if target_domains else []
        scope_hosts_list = [h.strip() for h in scope_hosts.split(",") if h.strip()] if scope_hosts else []
        if config_path is not None:
            cfg = AssessmentConfig.from_json_file(config_path)
            cfg.engagement_id = engagement_id or cfg.engagement_id
            cfg.client_name = client_name or cfg.client_name
            cfg.profile = profile or cfg.profile
            cfg.workspace_dir = output_dir
            cfg.db_path = output_dir / "tirios.db"
            cfg.evidence_dir = output_dir / "evidence"
            if custom_mods:
                cfg.custom_modules = custom_mods
            if not offline_mode:
                cfg.offline_mode = False
            if domains_list:
                cfg.target_domains = domains_list
            if scope_hosts_list:
                cfg.authorized_scope_hosts = scope_hosts_list
            if active_authorized:
                cfg.active_testing_authorized = True
            if no_ipa_cache:
                cfg.enable_ipa_cache = False
            if custom_rules_path is not None:
                cfg.custom_rules_path = custom_rules_path
            if enable_semgrep:
                cfg.enable_semgrep = True
        else:
            cfg = AssessmentConfig(
                engagement_id=engagement_id,
                client_name=client_name,
                profile=profile,
                workspace_dir=output_dir,
                db_path=output_dir / "tirios.db",
                evidence_dir=output_dir / "evidence",
                custom_modules=custom_mods,
                offline_mode=offline_mode,
                target_domains=domains_list,
                authorized_scope_hosts=scope_hosts_list,
                active_testing_authorized=active_authorized,
                enable_ipa_cache=not no_ipa_cache,
                custom_rules_path=custom_rules_path,
                enable_semgrep=enable_semgrep,
            )

        prev_report = None
        if baseline_json:
            prev_data = json.loads(baseline_json.read_text(encoding="utf-8"))
            meta = prev_data.get("metadata", {})
            prev_report = ScanReport(
                app_name=meta.get("app_name", "Unknown"),
                bundle_id=meta.get("bundle_id", "Unknown"),
                bundle_version=meta.get("bundle_version", "Unknown"),
                min_os_version=meta.get("min_os_version", "Unknown"),
                findings=[Finding.from_dict(f) for f in prev_data.get("findings", [])],
                engagement_id=meta.get("engagement_id", ""),
            )

        orch = AssessmentOrchestrator(cfg)
        report = orch.run_assessment(
            ipa_path=ipa_path,
            app_dir=bundle_dir,
            source_dir=source_dir,
            api_spec_path=api_spec,
            proxy_findings_path=proxy_findings,
            burp_xml_path=burp_xml,
            har_path=har_path,
            zap_report_path=zap_report,
            test_accounts_path=test_accounts,
            installed_bundle_id=installed_bundle_id,
            api_base_url=api_base_url,
            run_proxy=run_proxy,
            proxy_port=proxy_port,
            suppressions_path=suppressions_path,
            resume_checkpoint=resume_checkpoint,
            bundle_id=bundle_id,
            app_name=app_name,
            version=app_version,
            dast_duration=duration,
            udid=udid,
            previous_report=prev_report,
        )

        output_dir.mkdir(parents=True, exist_ok=True)
        json_path = ReportExporter.export_json(report, output_dir / f"{engagement_id}_report.json")
        click.echo(f"[+] JSON report: {json_path} ({len(report.findings)} findings)")
        if html:
            html_path = ReportExporter.export_html(report, output_dir / f"{engagement_id}_report.html")
            click.echo(f"[+] HTML report: {html_path}")
        if pdf:
            pdf_path = ReportExporter.export_pdf(report, output_dir / f"{engagement_id}_report.pdf")
            click.echo(f"[+] PDF report: {pdf_path}")
        if csv_out:
            csv_path = ReportExporter.export_csv(report, output_dir / f"{engagement_id}_findings.csv")
            click.echo(f"[+] CSV register: {csv_path}")
        if sarif_out:
            sarif_path = ReportExporter.export_sarif(report, output_dir / f"{engagement_id}_report.sarif")
            click.echo(f"[+] SARIF v2.1.0: {sarif_path}")
        if sbom_fmt != "none":
            sbom_path = ReportExporter.export_sbom(report, output_dir / f"{engagement_id}_sbom_{sbom_fmt}.json", fmt=sbom_fmt)
            click.echo(f"[+] SBOM ({sbom_fmt}): {sbom_path}")
        if export_web_targets:
            targets_path = output_dir / f"{engagement_id}_web_targets.json"
            targets_path.write_text(json.dumps(report.attack_surface.get("web_scanner_targets", {}), indent=2), encoding="utf-8")
            click.echo(f"[+] Web/API target manifest: {targets_path}")
        if evidence_zip:
            from tir_ios.evidence.evidence_manager import EvidenceManager

            ev_mgr = EvidenceManager.from_items(
                cfg.evidence_dir / engagement_id,
                report.evidence_items,
                redact=cfg.redact_evidence,
                engagement_id=engagement_id,
            )
            zip_path = ev_mgr.export_evidence_zip(output_dir / f"{engagement_id}_evidence.zip")
            click.echo(f"[+] Evidence ZIP: {zip_path}")
        if evidence_appendix:
            app_path = ReportExporter.export_evidence_appendix_html(report, output_dir / f"{engagement_id}_evidence_appendix.html")
            click.echo(f"[+] Evidence Appendix: {app_path}")
            if pdf:
                app_pdf = ReportExporter.export_evidence_appendix_pdf(report, output_dir / f"{engagement_id}_evidence_appendix.pdf")
                click.echo(f"[+] Evidence Appendix PDF: {app_pdf}")
        if exec_report:
            exec_path = ReportExporter.export_executive_html(report, output_dir / f"{engagement_id}_executive_summary.html")
            click.echo(f"[+] Executive Summary: {exec_path}")
            if pdf:
                exec_pdf = ReportExporter.export_executive_pdf(report, output_dir / f"{engagement_id}_executive_summary.pdf")
                click.echo(f"[+] Executive Summary PDF: {exec_pdf}")
        if prev_report is not None:
            from tir_ios.database.store import AssessmentDatabase
            from tir_ios.validation.retest import RetestComparator

            retest_diff = RetestComparator().compare(prev_report, report)
            retest_json = ReportExporter.export_retest_json(retest_diff, output_dir / f"{engagement_id}_retest_diff.json")
            AssessmentDatabase(cfg.db_path).record_retest(
                baseline_id=prev_report.engagement_id or "BASELINE",
                target_id=report.engagement_id,
                summary=retest_diff["summary"],
                diff_payload=retest_diff,
            )
            click.echo(f"[+] Retest comparison saved: {retest_json}")

        if fail_on.lower() != "none":
            sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
            threshold = sev_rank[fail_on.lower()]
            breached = [
                f for f in report.findings
                if sev_rank.get(f.severity.value.lower(), -1) >= threshold
                and (f.lifecycle_status or "").lower() not in {"false positive", "suppressed", "accepted risk", "fixed"}
            ]
            if breached:
                click.echo(f"[!] CI gate triggered: {len(breached)} finding(s) >= {fail_on}.", err=True)
                sys.exit(2)

    except (TIRiOSError, IPAExtractionError, ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        click.echo(f"[!] Assessment failed: {exc}", err=True)
        sys.exit(1)


@cli.command("report")
@click.option("--engagement-id", required=True, help="Engagement ID stored in SQLite database.")
@click.option("--db", "db_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=Path("reports/tirios.db"), show_default=True)
@click.option("--output", "-o", "output_dir", type=click.Path(path_type=Path), default=Path("reports"), show_default=True)
@click.option("--html/--no-html", default=True, show_default=True)
@click.option("--pdf", is_flag=True)
@click.option("--csv", "csv_out", is_flag=True)
@click.option("--sarif", "sarif_out", is_flag=True, help="Generate SARIF v2.1.0 JSON report.")
@click.option("--sbom", "sbom_fmt", type=click.Choice(["none", "cyclonedx", "spdx"]), default="none", show_default=True)
@click.option("--evidence-appendix", is_flag=True, help="Generate standalone Evidence Appendix report.")
@click.option("--exec-report", is_flag=True, help="Generate standalone Executive Summary report.")
def report_cmd(
    engagement_id: str,
    db_path: Path,
    output_dir: Path,
    html: bool,
    pdf: bool,
    csv_out: bool,
    sarif_out: bool,
    sbom_fmt: str,
    evidence_appendix: bool,
    exec_report: bool,
) -> None:
    """Regenerate JSON, HTML, PDF, CSV, SARIF, SBOM, executive, or appendix reports from a stored engagement in SQLite."""
    try:
        from tir_ios.database.store import AssessmentDatabase

        engagement_id = _validate_engagement_id(engagement_id)
        db = AssessmentDatabase(db_path)
        report = db.load_engagement_report(engagement_id)
        json_path = ReportExporter.export_json(report, output_dir / f"{engagement_id}_report.json")
        click.echo(f"[+] JSON report: {json_path}")
        if html:
            click.echo(f"[+] HTML report: {ReportExporter.export_html(report, output_dir / f'{engagement_id}_report.html')}")
        if pdf:
            click.echo(f"[+] PDF report: {ReportExporter.export_pdf(report, output_dir / f'{engagement_id}_report.pdf')}")
        if csv_out:
            click.echo(f"[+] CSV register: {ReportExporter.export_csv(report, output_dir / f'{engagement_id}_findings.csv')}")
        if sarif_out:
            click.echo(f"[+] SARIF v2.1.0: {ReportExporter.export_sarif(report, output_dir / f'{engagement_id}_report.sarif')}")
        if sbom_fmt != "none":
            click.echo(f"[+] SBOM ({sbom_fmt}): {ReportExporter.export_sbom(report, output_dir / f'{engagement_id}_sbom_{sbom_fmt}.json', fmt=sbom_fmt)}")
        if evidence_appendix:
            click.echo(f"[+] Evidence Appendix: {ReportExporter.export_evidence_appendix_html(report, output_dir / f'{engagement_id}_evidence_appendix.html')}")
            if pdf:
                click.echo(f"[+] Evidence Appendix PDF: {ReportExporter.export_evidence_appendix_pdf(report, output_dir / f'{engagement_id}_evidence_appendix.pdf')}")
        if exec_report:
            click.echo(f"[+] Executive Summary: {ReportExporter.export_executive_html(report, output_dir / f'{engagement_id}_executive_summary.html')}")
            if pdf:
                click.echo(f"[+] Executive Summary PDF: {ReportExporter.export_executive_pdf(report, output_dir / f'{engagement_id}_executive_summary.pdf')}")
    except (TIRiOSError, ValueError) as exc:
        click.echo(f"[!] Report generation failed: {exc}", err=True)
        sys.exit(1)


@cli.command("retest")
@click.option("--baseline", "baseline_path", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--current", "current_path", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("-o", "--output", type=click.Path(path_type=Path), default=None)
@click.option("--html", "html_output", type=click.Path(path_type=Path), default=None, help="Output HTML remediation verification report.")
@click.option("--pdf", "pdf_output", type=click.Path(path_type=Path), default=None, help="Output PDF remediation verification report.")
@click.option("--db", "db_path", type=click.Path(dir_okay=False, path_type=Path), default=None, help="Optional SQLite database path to record retest history.")
def retest_cmd(
    baseline_path: Path,
    current_path: Path,
    output: Path | None,
    html_output: Path | None,
    pdf_output: Path | None,
    db_path: Path | None,
) -> None:
    """Compare baseline and current assessment JSON reports for remediation verification (M20)."""
    from tir_ios.validation.retest import RetestComparator

    def _load(p: Path) -> ScanReport:
        data = json.loads(p.read_text(encoding="utf-8"))
        meta = data.get("metadata", {})
        return ScanReport(
            app_name=meta.get("app_name", "Unknown"),
            bundle_id=meta.get("bundle_id", "Unknown"),
            bundle_version=meta.get("bundle_version", "Unknown"),
            min_os_version=meta.get("min_os_version", "Unknown"),
            engagement_id=meta.get("engagement_id", ""),
            findings=[Finding.from_dict(f) for f in data.get("findings", [])],
        )

    base_rep = _load(baseline_path)
    curr_rep = _load(current_path)
    comparison = RetestComparator().compare(base_rep, curr_rep)
    if db_path is not None and curr_rep.engagement_id:
        from tir_ios.database.store import AssessmentDatabase

        try:
            AssessmentDatabase(db_path).record_retest(
                baseline_id=base_rep.engagement_id or "BASELINE",
                target_id=curr_rep.engagement_id,
                summary=comparison["summary"],
                diff_payload=comparison,
            )
            click.echo(f"[+] Retest comparison persisted to {db_path}")
        except TIRiOSError as exc:
            click.echo(f"[!] Retest DB persistence skipped: {exc}", err=True)

    if output:
        ReportExporter.export_retest_json(comparison, output)
        click.echo(f"[+] Retest comparison written to {output}")
    if html_output:
        ReportExporter.export_retest_html(comparison, html_output)
        click.echo(f"[+] Retest HTML report written to {html_output}")
    if pdf_output:
        ReportExporter.export_retest_pdf(comparison, pdf_output)
        click.echo(f"[+] Retest PDF report written to {pdf_output}")
    if not output and not html_output and not pdf_output:
        click.echo(json.dumps(comparison, indent=2))


@cli.command("triage")
@click.option("--engagement-id", required=True, help="Engagement ID in SQLite database.")
@click.option("--db", "db_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=Path("reports/tirios.db"), show_default=True)
@click.option("--fingerprint", required=True, help="Finding fingerprint to update.")
@click.option(
    "--status",
    required=True,
    type=click.Choice(
        list(VALID_LIFECYCLE_STATUSES) + ["Open", "False Positive", "Partially Fixed"],
        case_sensitive=False,
    ),
    help="New lifecycle / remediation status.",
)
@click.option("--notes", default="", help="Assessor triage notes.")
@click.option("--actor", default="assessor", show_default=True, help="Responsible person updating this status.")
def triage_cmd(engagement_id: str, db_path: Path, fingerprint: str, status: str, notes: str, actor: str) -> None:
    """Update finding validation/remediation lifecycle status in the engagement SQLite database."""
    try:
        from tir_ios.database.store import AssessmentDatabase

        engagement_id = _validate_engagement_id(engagement_id)
        db = AssessmentDatabase(db_path)
        db.update_remediation_status(engagement_id=engagement_id, fingerprint=fingerprint, status=status, notes=notes, actor=actor)
        click.echo(f"[+] Updated finding {fingerprint} in {engagement_id} -> {status} (by {actor})")
    except (TIRiOSError, ValueError) as exc:
        click.echo(f"[!] Triage update failed: {exc}", err=True)
        sys.exit(1)


@cli.group("suppressions")
def suppressions_group() -> None:
    """Manage reusable false-positive and accepted-risk suppression allowlists."""


@suppressions_group.command("export")
@click.option("--engagement-id", required=True, help="Engagement ID in SQLite database.")
@click.option("--db", "db_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=Path("reports/tirios.db"), show_default=True)
@click.option("-o", "--output", "output_path", type=click.Path(path_type=Path), required=True, help="Output suppressions JSON path.")
@click.option("--expires-days", default=90, show_default=True, type=int, help="Default expiry window in days for exported rules.")
def suppressions_export_cmd(engagement_id: str, db_path: Path, output_path: Path, expires_days: int) -> None:
    """Export triaged False Positive, Accepted Risk, and Suppressed findings to suppressions.json."""
    try:
        from tir_ios.database.store import AssessmentDatabase

        engagement_id = _validate_engagement_id(engagement_id)
        report = AssessmentDatabase(db_path).load_engagement_report(engagement_id)
        out = ReportExporter.export_suppressions(report, output_path, expires_days=expires_days)
        click.echo(f"[+] Suppressions allowlist exported: {out}")
    except (TIRiOSError, ValueError) as exc:
        click.echo(f"[!] Suppressions export failed: {exc}", err=True)
        sys.exit(1)


@cli.command("dashboard")
@click.option("--db", "db_path", type=click.Path(dir_okay=False, path_type=Path), default=Path("reports/tirios.db"), show_default=True)
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8765, show_default=True, type=int)
@click.option("--workspace-root", "allowed_root", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None, help="Restrict dashboard target paths to this root directory.")
def dashboard_cmd(db_path: Path, host: str, port: int, allowed_root: Path | None) -> None:
    """Launch the local interactive SQLite assessment and finding triage web dashboard."""
    from tir_ios.dashboard.server import run_dashboard

    run_dashboard(db_path=db_path, host=host, port=port, allowed_root=allowed_root)


@cli.command("compare")
@click.option("--v1", "v1_path", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path), help="Baseline app version JSON report.")
@click.option("--v2", "v2_path", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path), help="Target app version JSON report.")
@click.option("-o", "--output", type=click.Path(path_type=Path), default=None, help="Output posture diff JSON path.")
@click.option("--html", "html_output", type=click.Path(path_type=Path), default=None, help="Output HTML posture comparison report.")
def compare_cmd(v1_path: Path, v2_path: Path, output: Path | None, html_output: Path | None) -> None:
    """Compare application security posture & attack surface across two app versions."""
    from tir_ios.validation.posture import compare_application_posture

    diff = compare_application_posture(v1_path, v2_path)
    text = json.dumps(diff, indent=2)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text, encoding="utf-8")
        click.echo(f"[+] Posture comparison written to {output}")
    if html_output:
        ReportExporter.export_compare_html(diff, html_output)
        click.echo(f"[+] Posture HTML report written to {html_output}")
    if not output and not html_output:
        click.echo(text)


@cli.group("advisories")
def advisories_group() -> None:
    """Manage the offline third-party vulnerability advisory database (M13)."""


@advisories_group.command("update")
@click.option("--source", required=True, help="Local advisory JSON path or HTTPS feed URL.")
@click.option("--target", type=click.Path(dir_okay=False, path_type=Path), default=None, help="Target advisories.json path.")
@click.option("--online", is_flag=True, help="Allow fetching from an HTTPS URL.")
def advisories_update_cmd(source: str, target: Path | None, online: bool) -> None:
    """Update vulnerability advisories with source & timestamp metadata."""
    from tir_ios.modules.sast.dependency_scanner import DependencyAndSBOMScanner

    try:
        updated = DependencyAndSBOMScanner.update_advisory_database(
            source=source,
            target_path=target,
            offline_mode=not online,
        )
        click.echo(
            f"[+] Advisory DB updated ({len(updated['advisories'])} entries, "
            f"source={updated['metadata']['source']}, updated={updated['metadata']['last_updated']})"
        )
    except (TIRiOSError, FileNotFoundError, ValueError) as exc:
        click.echo(f"[!] Advisory update failed: {exc}", err=True)
        sys.exit(1)


def _clean_path_input(raw: str) -> str:
    val = (raw or "").strip()
    if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
        return val[1:-1].strip()
    return val


def _parse_audit_selection(raw: str, total: int = 7) -> List[int]:
    cleaned = (raw or "all").strip().lower()
    if not cleaned or cleaned == "all":
        return list(range(1, total + 1))
    if cleaned in {"s", "skip", "none"}:
        return []
    if cleaned.startswith("all"):
        excluded = {int(tok) for tok in re.findall(r"-(\d+)", cleaned)}
        return [i for i in range(1, total + 1) if i not in excluded]
    selected: List[int] = []
    for part in cleaned.split(","):
        p = part.strip()
        if p.isdigit() and 1 <= int(p) <= total and int(p) not in selected:
            selected.append(int(p))
    return selected


def _prompt_valid_ipa(label: str, optional: bool = False) -> Optional[Path]:
    while True:
        raw = _clean_path_input(click.prompt(label, default="", show_default=False))
        if not raw:
            if optional:
                return None
            click.echo("[!] Target .ipa path is required.", err=True)
            continue
        if optional and raw.lower() in {"s", "skip"}:
            return None
        p = Path(raw).expanduser()
        if p.is_file() and p.suffix.lower() == ".ipa":
            return p
        click.echo(f"[!] Invalid .ipa path: {p}", err=True)


def _run_interactive_script_suite() -> None:
    """Guided step-by-step runner across all 7 modular audit scripts."""
    from datetime import datetime, timezone

    click.echo("\n=== iOS Security Audit Suite (Modular 7-Script Runner) ===")
    target_ipa = _prompt_valid_ipa("[?] Enter Target IPA path")
    assert target_ipa is not None
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    default_out = Path("audit_results") / f"{target_ipa.stem}_{ts}"
    out_raw = _clean_path_input(click.prompt(f"[?] Output directory [{default_out}]", default=str(default_out), show_default=False))
    out_dir = Path(out_raw or default_out).expanduser()

    menu = [
        (1, "Flutter / Dart AOT Audit"),
        (2, "React Native / Hermes / Cordova Audit"),
        (3, "Firebase Configuration Audit"),
        (4, "Offline Sandbox & Keychain Audit"),
        (5, "iOS 17+ PrivacyInfo.xcprivacy Manifest Audit"),
        (6, "Entitlements & Framework Diff (v1 vs v2)"),
        (7, "URL, Cloud Endpoint & DB Recon Extractor"),
    ]
    click.echo("\nSelect tests to run (comma-separated, 'all', 'all -6,7', or 's' to skip):")
    for idx, title in menu:
        click.echo(f"  [{idx}] {title}")

    selected = _parse_audit_selection(click.prompt("[?] Selection [all]", default="all", show_default=False), total=7)
    if not selected:
        click.echo("[*] No tests selected. Exiting.")
        return

    sandbox_dir: Optional[Path] = None
    keychain_json: Optional[Path] = None
    base_ipa: Optional[Path] = None

    if 4 in selected:
        sb_raw = _clean_path_input(click.prompt("[?] [Test 4] Pulled Sandbox Container dir (or 's' to skip)", default="s", show_default=False))
        if sb_raw and sb_raw.lower() not in {"s", "skip"}:
            sb_candidate = Path(sb_raw).expanduser()
            if sb_candidate.is_dir():
                sandbox_dir = sb_candidate
                kc_raw = _clean_path_input(click.prompt("[?] [Test 4] Optional keychain.json path (Enter to skip)", default="", show_default=False))
                if kc_raw and Path(kc_raw).expanduser().is_file():
                    keychain_json = Path(kc_raw).expanduser()
            else:
                click.echo(f"[!] Directory not found ({sb_candidate}); Test 4 will be skipped.", err=True)

    if 6 in selected:
        base_ipa = _prompt_valid_ipa("[?] [Test 6] Baseline/previous IPA path (or 's' to skip)", optional=True)

    skipped = [idx for idx, _ in menu if idx not in selected]
    click.echo("\n--- Summary ---")
    click.echo(f"  Target IPA : {target_ipa}")
    if base_ipa:
        click.echo(f"  Base IPA   : {base_ipa}")
    if sandbox_dir:
        click.echo(f"  Sandbox    : {sandbox_dir}")
    click.echo(f"  Output Dir : {out_dir}")
    click.echo(f"  Running    : Tests {', '.join(map(str, selected))} (Skipped: {skipped or 'None'})")

    if not click.confirm("[?] Proceed?", default=True):
        click.echo("[*] Cancelled.")
        return

    out_dir.mkdir(parents=True, exist_ok=True)
    results_summary: Dict[str, Any] = {"target_ipa": str(target_ipa), "modules": {}}

    from scripts.ios_flutter_audit import audit_flutter_ipa
    from scripts.ios_rn_bundle_audit import audit_rn_bundle_ipa
    from scripts.ios_firebase_config_audit import audit_firebase_config_ipa
    from scripts.ios_sandbox_offline_audit import audit_offline_sandbox
    from scripts.ios_privacy_manifest_audit import audit_ipa_privacy_coverage
    from scripts.ios_entitlements_diff import compare_ipa_builds
    from scripts.ios_recon_extractor import extract_recon

    runners = {
        1: ("flutter_audit.json", lambda: audit_flutter_ipa(target_ipa)),
        2: ("rn_bundle_audit.json", lambda: audit_rn_bundle_ipa(target_ipa)),
        3: ("firebase_audit.json", lambda: audit_firebase_config_ipa(target_ipa)),
        4: ("sandbox_offline_audit.json", lambda: audit_offline_sandbox(sandbox_dir, keychain_json) if sandbox_dir else {"skipped": "No sandbox container directory provided"}),
        5: ("privacy_manifest_audit.json", lambda: audit_ipa_privacy_coverage(target_ipa)),
        6: ("entitlements_diff.json", lambda: compare_ipa_builds(base_ipa, target_ipa) if base_ipa else {"skipped": "No baseline IPA provided"}),
        7: ("recon_extract.json", lambda: extract_recon(target_ipa)),
    }

    for idx in selected:
        fname, fn = runners[idx]
        try:
            res = fn()
            dest = out_dir / fname
            dest.write_text(json.dumps(res, indent=2), encoding="utf-8")
            results_summary["modules"][fname] = {"status": "ok", "output": str(dest)}
            click.echo(f"[+] [Test {idx}] -> {dest}")
        except Exception as exc:
            results_summary["modules"][fname] = {"status": "error", "error": str(exc)}
            click.echo(f"[!] [Test {idx}] failed safely: {exc}", err=True)

    summary_file = out_dir / "audit_suite_summary.json"
    summary_file.write_text(json.dumps(results_summary, indent=2), encoding="utf-8")
    click.echo(f"\n[+] Audit suite finished. Summary: {summary_file}")


@cli.command("interactive")
def interactive_cmd() -> None:
    """Guided interactive assessment wizard or modular 7-script IPA Audit Suite."""
    click.echo("=== TIRiOS v1.0.0 Interactive Runner ===")
    mode = click.prompt(
        "Select workflow mode: [1] Full Platform Assessment (`assess`)  [2] Guided 7-Script IPA Suite",
        type=click.Choice(["1", "2"]),
        default="1",
    )
    if mode == "2":
        _run_interactive_script_suite()
        return

    engagement_id = _validate_engagement_id(click.prompt("Engagement ID", default="ENG-IOS-001"))
    client_name = click.prompt("Client Name", default="Internal Security Assessment")
    ipa_input = _clean_path_input(click.prompt("Path to .ipa file (leave blank if inspecting source/manual)", default=""))
    src_input = _clean_path_input(click.prompt("Path to Swift/Obj-C source directory (optional)", default=""))
    spec_input = _clean_path_input(click.prompt("Path to OpenAPI spec JSON/YAML (optional)", default=""))
    profile = click.prompt(
        "Assessment Profile",
        type=click.Choice(["quick", "standard", "comprehensive", "jailbroken", "non-jailbroken", "api-focused", "privacy-focused", "retest"]),
        default="standard",
    )
    out_dir = Path(click.prompt("Output directory", default="reports"))
    gen_pdf = click.confirm("Generate PDF report?", default=False)
    gen_csv = click.confirm("Generate CSV findings register?", default=True)
    gen_zip = click.confirm("Package Evidence ZIP?", default=False)

    ipa_path = Path(ipa_input.strip()) if ipa_input.strip() else None
    src_dir = Path(src_input.strip()) if src_input.strip() else None
    spec_path = Path(spec_input.strip()) if spec_input.strip() else None
    bundle_id = None
    if ipa_path is None and src_dir is None and spec_path is None:
        bundle_id = click.prompt("Target Bundle ID", default="com.example.target")

    cfg = AssessmentConfig(
        engagement_id=engagement_id,
        client_name=client_name,
        profile=profile,
        workspace_dir=out_dir,
        db_path=out_dir / "tirios.db",
        evidence_dir=out_dir / "evidence",
    )
    report = AssessmentOrchestrator(cfg).run_assessment(
        ipa_path=ipa_path,
        source_dir=src_dir,
        api_spec_path=spec_path,
        bundle_id=bundle_id,
    )
    json_p = ReportExporter.export_json(report, out_dir / f"{engagement_id}_report.json")
    html_p = ReportExporter.export_html(report, out_dir / f"{engagement_id}_report.html")
    click.echo(f"[+] Assessment complete: {len(report.findings)} unique findings.")
    click.echo(f"[+] JSON: {json_p}")
    click.echo(f"[+] HTML: {html_p}")
    if gen_pdf:
        click.echo(f"[+] PDF: {ReportExporter.export_pdf(report, out_dir / f'{engagement_id}_report.pdf')}")
    if gen_csv:
        click.echo(f"[+] CSV: {ReportExporter.export_csv(report, out_dir / f'{engagement_id}_findings.csv')}")
    if gen_zip:
        from tir_ios.evidence.evidence_manager import EvidenceManager

        ev_mgr = EvidenceManager.from_items(
            cfg.evidence_dir / engagement_id,
            report.evidence_items,
            redact=cfg.redact_evidence,
        )
        click.echo(f"[+] Evidence ZIP: {ev_mgr.export_evidence_zip(out_dir / f'{engagement_id}_evidence.zip')}")


# --- Legacy / Direct Backward-Compatible Subcommands (`tir-ios scan`, `dast`, `merge`) ---


@cli.command("scan")
@click.argument("ipa_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("-o", "--output", type=click.Path(path_type=Path), default=None, help="Output JSON report path.")
@click.option("--html", "html_output", type=click.Path(path_type=Path), default=None, help="Output HTML report path.")
@click.option("--pdf", "pdf_output", type=click.Path(path_type=Path), default=None, help="Output PDF report path.")
def scan_ipa(ipa_path: Path, output: Path | None, html_output: Path | None, pdf_output: Path | None) -> None:
    """Run static security checks (SAST) against an iOS .ipa package."""
    try:
        with IPAWorkspace(ipa_path) as ws:
            if not ws.app_dir or not ws.main_binary_path:
                raise IPAExtractionError("Extracted IPA workspace is missing app directory or main binary.")
            info = ws.info_plist

            macho = MachOInspector(ws.main_binary_path)
            plist_auditor = PlistAuditor(ws.app_dir, info, ws.main_binary_path)
            secrets_scanner = SecretsScanner(ws.app_dir, ws.main_binary_path)

            report = ScanReport(
                app_name=info.get("CFBundleDisplayName") or info.get("CFBundleName", "Unknown"),
                bundle_id=info.get("CFBundleIdentifier", "Unknown"),
                bundle_version=info.get("CFBundleShortVersionString", "Unknown"),
                min_os_version=info.get("MinimumOSVersion", "Unknown"),
                architectures=macho.get_architectures(),
                app_sha256=ApplicationIdentifier.sha256_file(ipa_path),
            )

            for finding in macho.run_all():
                report.add_finding(finding)
            for finding in plist_auditor.run_all():
                report.add_finding(finding)
            for finding in secrets_scanner.run_all():
                report.add_finding(finding)

            if output:
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(report.to_json(), encoding="utf-8")
                click.echo(f"[+] JSON report written to {output} ({len(report.findings)} findings)")
            if html_output:
                from tir_ios.reporting.pdf_generator import PDFReportGenerator

                PDFReportGenerator().generate_html(report, html_output)
                click.echo(f"[+] HTML report written to {html_output} ({len(report.findings)} findings)")
            if pdf_output:
                from tir_ios.reporting.pdf_generator import PDFReportGenerator

                PDFReportGenerator().generate_pdf(report, pdf_output)
                click.echo(f"[+] PDF report written to {pdf_output} ({len(report.findings)} findings)")
            if not output and not html_output and not pdf_output:
                click.echo(report.to_json())

    except (IPAExtractionError, ValueError, FileNotFoundError) as exc:
        click.echo(f"[!] Scan failed: {exc}", err=True)
        sys.exit(1)


@cli.command("dast")
@click.argument("bundle_id", type=str)
@click.option("--executable", required=True, help="CFBundleExecutable name for syslog filtering.")
@click.option("--duration", default=60, show_default=True, help="Monitoring window in seconds.")
@click.option("--udid", default=None, help="Target iOS device UDID (defaults to first USB device).")
@click.option("-o", "--output", type=click.Path(path_type=Path), default=None, help="Output DAST JSON report path.")
def run_dast(
    bundle_id: str,
    executable: str,
    duration: int,
    udid: str | None,
    output: Path | None,
) -> None:
    """Run live DAST instrumentation (sandbox diff + syslog leak monitor + Frida runtime checks)."""
    try:
        from tir_ios.core.device_bridge import IOSDeviceBridge
        from tir_ios.modules.dast.frida_runner import FridaRuntimeAuditor
        from tir_ios.modules.dast.resilience_auditor import ResilienceRuntimeAuditor
        from tir_ios.modules.dast.storage_monitor import SandboxStorageMonitor
        from tir_ios.modules.dast.syslog_monitor import SyslogLeakMonitor

        bridge = IOSDeviceBridge(udid=udid)
        summary = bridge.device_summary()
        click.echo(f"[+] Connected to {summary}")

        with SandboxStorageMonitor(bridge, bundle_id=bundle_id) as storage_mon:
            click.echo("[*] Capturing pre-session sandbox baseline...")
            baseline = storage_mon.capture_baseline()
            click.echo(f"[+] Baseline indexed {len(baseline)} sandbox files.")

            syslog_mon = SyslogLeakMonitor(bridge, executable_name=executable)
            frida_auditor = FridaRuntimeAuditor(bundle_id=bundle_id, udid=bridge.udid)
            resilience_auditor = ResilienceRuntimeAuditor(bundle_id=bundle_id, udid=bridge.udid)

            syslog_mon.start()
            frida_auditor.start(spawn=True, resume=False)
            if frida_auditor.session is not None:
                resilience_auditor.attach_to_session(frida_auditor.session)
            else:
                resilience_auditor.start(spawn=False, target=executable)
            frida_auditor.resume()
            click.echo(f"[*] Monitoring {bundle_id} for {duration}s. Exercise app flows on device...")

            time.sleep(duration)

            live_findings = syslog_mon.stop() + frida_auditor.stop() + resilience_auditor.stop()
            click.echo("[*] Analyzing post-session sandbox storage and backup attributes...")
            storage_findings = storage_mon.analyze_post_session()

        report = ScanReport(
            app_name=executable,
            bundle_id=bundle_id,
            bundle_version="Dynamic",
            min_os_version=str(summary.get("ios_version", "Unknown")),
        )
        for f in live_findings + storage_findings:
            report.add_finding(f)

        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(report.to_json(), encoding="utf-8")
            click.echo(f"[+] DAST JSON report written to {output} ({len(report.findings)} findings)")
        else:
            click.echo(report.to_json())

    except Exception as exc:
        click.echo(f"[!] DAST session failed: {exc}", err=True)
        sys.exit(1)


@cli.command("merge")
@click.argument("report_files", nargs=-1, required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("-o", "--output", type=click.Path(path_type=Path), default=None, help="Merged JSON output path.")
@click.option("--html", "html_output", type=click.Path(path_type=Path), default=None, help="Merged HTML report path.")
@click.option("--pdf", "pdf_output", type=click.Path(path_type=Path), default=None, help="Merged PDF report path.")
def merge_reports_cmd(
    report_files: tuple[Path, ...],
    output: Path | None,
    html_output: Path | None,
    pdf_output: Path | None,
) -> None:
    """Merge SAST and DAST JSON reports into a single deduplicated VAPT report."""
    try:
        merged = merge_scan_reports(list(report_files))
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(merged.to_json(), encoding="utf-8")
            click.echo(f"[+] Merged JSON written to {output} ({len(merged.findings)} unique findings)")
        if html_output:
            from tir_ios.reporting.pdf_generator import PDFReportGenerator

            PDFReportGenerator().generate_html(merged, html_output)
            click.echo(f"[+] Combined HTML report written to {html_output}")
        if pdf_output:
            from tir_ios.reporting.pdf_generator import PDFReportGenerator

            PDFReportGenerator().generate_pdf(merged, pdf_output)
            click.echo(f"[+] Combined PDF report written to {pdf_output}")
        if not output and not html_output and not pdf_output:
            click.echo(merged.to_json())
    except (ValueError, KeyError, json.JSONDecodeError) as exc:
        click.echo(f"[!] Merge failed: {exc}", err=True)
        sys.exit(1)


if __name__ == "__main__":
    cli()
