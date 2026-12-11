"""Central Automated Assessment Orchestration Engine (M15)."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import importlib
import json
from pathlib import Path
import platform
import re
import shutil
from typing import Any, Callable, Dict, List, Optional, Set
from urllib.parse import urlparse

from tir_ios import __version__
from tir_ios.acquisition.app_identifier import ApplicationIdentifier, ApplicationInventory
from tir_ios.core.configuration import AssessmentConfig
from tir_ios.core.ipa_extractor import IPAWorkspace, safe_plist_loads
from tir_ios.core.logging_config import configure_logging
from tir_ios.core.models import Finding, ScanReport
from tir_ios.core.rule_registry import RuleRegistry
from tir_ios.database.store import AssessmentDatabase
from tir_ios.evidence.evidence_manager import EvidenceManager
from tir_ios.intelligence.assistant import IntelligentAssessmentAssistant
from tir_ios.modules.api.api_analyzer import APIAnalyzer
from tir_ios.modules.sast.dependency_scanner import DependencyAndSBOMScanner
from tir_ios.modules.sast.macho_inspector import MachOInspector
from tir_ios.modules.sast.permissions_auditor import PermissionsPrivacyAuditor
from tir_ios.modules.sast.plist_auditor import PlistAuditor
from tir_ios.modules.sast.secrets_scan import SecretsScanner
from tir_ios.modules.sast.source_scanner import SourceCodeScanner
from tir_ios.profiles.profiles import environment_capability_matrix, get_profile
from tir_ios.testcases.testcase_library import TestCaseLibrary, TestStatus
from tir_ios.validation.correlator import FindingCorrelator


class AssessmentOrchestrator:
    """
    M15: Coordinates environment discovery, acquisition, parallel static/source/API
    modules, device dynamic checks, evidence collection, correlation, persistence,
    and reporting under a single unified workflow.
    """

    _ENGAGEMENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$")

    def __init__(self, config: Optional[AssessmentConfig] = None):
        self.config = config or AssessmentConfig()
        self.logger = configure_logging()

    @staticmethod
    def doctor() -> Dict[str, Any]:
        """Checks host OS, Python dependencies, external tools, and device interfaces."""
        deps = {}
        for pkg in ("lief", "click", "jinja2", "weasyprint", "pymobiledevice3", "frida", "mitmproxy", "pytest"):
            try:
                importlib.import_module(pkg)
                deps[pkg] = "available"
            except Exception as exc:
                deps[pkg] = f"unavailable ({type(exc).__name__})"

        tools = {
            "mitmdump": bool(shutil.which("mitmdump")),
            "frida_cli": bool(shutil.which("frida")),
            "xcrun": bool(shutil.which("xcrun")) if platform.system() == "Darwin" else False,
        }

        devices: List[Dict[str, Any]] = []
        try:
            from tir_ios.core.device_bridge import IOSDeviceBridge

            devices = IOSDeviceBridge.list_connected_devices(privacy_mask=True)
        except Exception:
            devices = []

        return {
            "tool": "TIRiOS",
            "version": __version__,
            "python_version": platform.python_version(),
            "capabilities": environment_capability_matrix(),
            "dependencies": deps,
            "external_tools": tools,
            "connected_devices": devices,
        }

    def run_assessment(
        self,
        ipa_path: Optional[Path] = None,
        app_dir: Optional[Path] = None,
        source_dir: Optional[Path] = None,
        api_spec_path: Optional[Path] = None,
        proxy_findings_path: Optional[Path] = None,
        burp_xml_path: Optional[Path] = None,
        har_path: Optional[Path] = None,
        zap_report_path: Optional[Path] = None,
        test_accounts_path: Optional[Path] = None,
        installed_bundle_id: Optional[str] = None,
        api_base_url: Optional[str] = None,
        post_logout_snapshot_dir: Optional[Path] = None,
        run_proxy: bool = False,
        proxy_port: int = 8080,
        suppressions_path: Optional[Path] = None,
        resume_checkpoint: Optional[Path] = None,
        bundle_id: Optional[str] = None,
        app_name: Optional[str] = None,
        version: str = "Unknown",
        executable: Optional[str] = None,
        dast_duration: int = 30,
        udid: Optional[str] = None,
        previous_report: Optional[ScanReport] = None,
        progress_callback: Optional[Callable[[str], None]] = None,
    ) -> ScanReport:
        if not self._ENGAGEMENT_ID_RE.match(self.config.engagement_id):
            raise ValueError("Invalid engagement_id: use 1-64 alphanumeric, '.', '_', or '-' characters.")
        self.config.workspace_dir.mkdir(parents=True, exist_ok=True)
        audit_log_path = self.config.workspace_dir / f"{self.config.engagement_id}_audit.log"
        self.logger = configure_logging(log_file=audit_log_path)

        profile = get_profile(self.config.profile, self.config.custom_modules)
        active_modules = list(profile.modules)
        if profile.name == "retest" and previous_report is not None:
            from tir_ios.validation.retest import RetestComparator

            selective = RetestComparator.select_modules_for_retest(previous_report)
            if len(selective) > 1:
                active_modules = selective
        execution_log: List[str] = []

        def log(msg: str) -> None:
            stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
            entry = f"[{stamp}] {msg}"
            execution_log.append(entry)
            self.logger.info(msg)
            if progress_callback:
                progress_callback(msg)

        log(f"Initiating TIRiOS v{__version__} assessment (engagement={self.config.engagement_id}, profile={profile.name})")

        identifier = ApplicationIdentifier()
        inventory = self._acquire_inventory(
            identifier=identifier,
            ipa_path=ipa_path,
            app_dir=app_dir,
            source_dir=source_dir,
            api_spec_path=api_spec_path,
            installed_bundle_id=installed_bundle_id,
            bundle_id=bundle_id,
            app_name=app_name,
            version=version,
        )
        log(f"Acquired target: {inventory.app_name} ({inventory.bundle_id} v{inventory.version}, input={inventory.input_type})")

        executed_modules: Set[str] = set()
        executed_capabilities: Set[str] = set()
        blocked_modules: Dict[str, str] = {}
        error_modules: Dict[str, str] = {}
        not_applicable_modules: Set[str] = set()
        raw_findings: List[Finding] = []
        permissions_data: List[Dict[str, Any]] = []
        sbom_data: Dict[str, Any] = {}
        api_endpoints: List[Dict[str, Any]] = []
        source_to_binary: Dict[str, Any] = {}
        static_resilience_coverage: Dict[str, Any] = {}
        class_dump_surface: Dict[str, Any] = {}
        traffic_analysis: Dict[str, Any] = {}
        candidate_api_templates: List[Dict[str, Any]] = []
        active_request_log: List[Dict[str, Any]] = []
        pii_flow_map: List[Dict[str, Any]] = []
        tls_posture_results: List[Dict[str, Any]] = []

        if resume_checkpoint and Path(resume_checkpoint).is_file():
            cp = json.loads(Path(resume_checkpoint).read_text(encoding="utf-8"))
            cp_sha = cp.get("app_sha256", "")
            if cp_sha and inventory.sha256 and cp_sha != inventory.sha256:
                raise ValueError("Resume checkpoint target SHA-256 does not match the supplied target binary.")
            executed_modules.update(cp.get("executed_modules", []))
            executed_capabilities.update(cp.get("executed_capabilities", []))
            raw_findings.extend(Finding.from_dict(f) for f in cp.get("raw_findings", []))
            permissions_data = cp.get("permissions", [])
            sbom_data = cp.get("sbom", {})
            api_endpoints = cp.get("api_endpoints", [])
            log(f"Resumed checkpoint {resume_checkpoint} ({len(executed_modules)} module(s), {len(raw_findings)} finding(s)).")

        remaining_static_modules = [m for m in active_modules if m not in executed_modules]
        app_pinned_domains: Set[str] = set()

        # Run bundle-based static analysis (with optional SHA-256 IPA bundle cache)
        if ipa_path is not None:
            can_cache = bool(
                self.config.enable_ipa_cache
                and inventory.sha256
                and resume_checkpoint is None
                and source_dir is None
                and not self.config.custom_rules_path
                and not self.config.plugins
            )
            cache_file = (
                self._bundle_cache_path(inventory.sha256, remaining_static_modules)
                if can_cache
                else None
            )
            cached = self._load_bundle_cache(cache_file) if cache_file else None
            if cached is not None:
                bundle_results = cached["bundle_results"]
                app_pinned_domains.update(cached.get("app_pinned_domains", []))
                log(f"Reused cached static bundle results for IPA SHA-256 {inventory.sha256[:12]}...")
            else:
                with IPAWorkspace(ipa_path) as ws:
                    if not ws.app_dir or not ws.main_binary_path:
                        raise RuntimeError("IPA extraction failed to yield app_dir and main_binary_path.")
                    app_pinned_domains.update(self._collect_pinned_domains(ws.info_plist))
                    bundle_results = self._run_bundle_modules(
                        profile_modules=remaining_static_modules,
                        app_dir=ws.app_dir,
                        info_plist=ws.info_plist,
                        main_binary_path=ws.main_binary_path,
                        inventory=inventory,
                        source_dir=source_dir,
                        log=log,
                    )
                    if source_dir and Path(source_dir).is_dir() and ws.main_binary_path.is_file():
                        source_to_binary = SourceCodeScanner.map_source_to_binary(Path(source_dir), ws.main_binary_path)
                if cache_file and not bundle_results.get("blocked"):
                    self._save_bundle_cache(cache_file, bundle_results, app_pinned_domains)
            raw_findings.extend(bundle_results["findings"])
            executed_modules.update(bundle_results["executed"])
            blocked_modules.update(bundle_results["blocked"])
            if bundle_results["permissions"]:
                permissions_data = bundle_results["permissions"]
            if bundle_results["sbom"]:
                sbom_data = bundle_results["sbom"]
            if bundle_results.get("resilience_coverage"):
                static_resilience_coverage = bundle_results["resilience_coverage"]
            if bundle_results.get("class_dump_surface"):
                class_dump_surface = bundle_results["class_dump_surface"]
        elif app_dir is not None:
            plist_file = Path(app_dir) / "Info.plist"
            if not plist_file.is_file():
                raise FileNotFoundError(f"App bundle missing Info.plist: {plist_file}")
            info_plist = safe_plist_loads(plist_file.read_bytes(), str(plist_file.name))
            app_pinned_domains.update(self._collect_pinned_domains(info_plist))
            exe_name = str(info_plist.get("CFBundleExecutable", "")).strip()
            if not exe_name or Path(exe_name).name != exe_name or ".." in exe_name:
                raise ValueError(f"Invalid or missing CFBundleExecutable in Info.plist: '{exe_name}'")
            main_bin = Path(app_dir) / exe_name
            bundle_results = self._run_bundle_modules(
                profile_modules=remaining_static_modules,
                app_dir=Path(app_dir),
                info_plist=info_plist,
                main_binary_path=main_bin,
                inventory=inventory,
                source_dir=source_dir,
                log=log,
            )
            raw_findings.extend(bundle_results["findings"])
            executed_modules.update(bundle_results["executed"])
            blocked_modules.update(bundle_results["blocked"])
            if bundle_results["permissions"]:
                permissions_data = bundle_results["permissions"]
            if bundle_results["sbom"]:
                sbom_data = bundle_results["sbom"]
            if bundle_results.get("resilience_coverage"):
                static_resilience_coverage = bundle_results["resilience_coverage"]
            if bundle_results.get("class_dump_surface"):
                class_dump_surface = bundle_results["class_dump_surface"]
            if source_dir and Path(source_dir).is_dir() and main_bin.is_file():
                source_to_binary = SourceCodeScanner.map_source_to_binary(Path(source_dir), main_bin)
        else:
            for mod in ("macho_inspector", "plist_auditor", "secrets_scanner", "permissions_auditor"):
                if mod in remaining_static_modules:
                    not_applicable_modules.add(mod)

            if "dependency_scanner" in remaining_static_modules:
                if source_dir:
                    dep_scanner = DependencyAndSBOMScanner(
                        source_dir=source_dir,
                        advisory_db_path=self.config.advisory_db_path,
                    )
                    raw_findings.extend(dep_scanner.run_all())
                    sbom_data = dep_scanner.generate_sbom(inventory.app_name, inventory.bundle_id, inventory.version)
                    executed_modules.add("dependency_scanner")
                else:
                    not_applicable_modules.add("dependency_scanner")

        # Source code analysis
        if "source_scanner" in remaining_static_modules:
            if source_dir and Path(source_dir).is_dir():
                try:
                    src_registry = RuleRegistry()
                    src_findings = SourceCodeScanner(
                        Path(source_dir),
                        registry=src_registry,
                        custom_rules_path=self.config.custom_rules_path,
                        enable_semgrep=self.config.enable_semgrep,
                    ).run_all()
                    raw_findings.extend(src_findings)
                    executed_modules.add("source_scanner")
                    log(f"source_scanner completed ({len(src_findings)} finding(s)).")
                except Exception as exc:
                    blocked_modules["source_scanner"] = f"Source scanner failed: {exc}"
            else:
                not_applicable_modules.add("source_scanner")

        # Execute registered AnalyzerPlugin extensions if configured
        if self.config.plugins:
            plugin_reg = RuleRegistry()
            plugin_target = Path(source_dir or app_dir or ipa_path or self.config.workspace_dir)
            for plugin in self.config.plugins:
                try:
                    if plugin.supports(inventory):
                        p_findings = plugin.analyze(plugin_target, inventory, plugin_reg) or []
                        raw_findings.extend(p_findings)
                        executed_modules.add(getattr(plugin, "name", "custom_plugin"))
                        log(f"Plugin '{getattr(plugin, 'name', 'custom_plugin')}' completed ({len(p_findings)} finding(s)).")
                except Exception as exc:
                    error_modules[getattr(plugin, "name", "custom_plugin")] = f"Plugin error: {exc}"

        # API specification & proxy/HAR capture analysis
        scope_hosts = {str(h).strip().lower() for h in self.config.authorized_scope_hosts if str(h).strip()} or None
        has_api_inputs = any([api_spec_path, proxy_findings_path, burp_xml_path, har_path, zap_report_path, api_base_url])
        if "api_analyzer" in remaining_static_modules or (profile.name != "custom" and has_api_inputs and "api_analyzer" not in executed_modules):
            api_analyzer = APIAnalyzer(allowed_scope_hosts=scope_hosts)
            ran_api = False
            accounts_verified_in_scope = False
            if api_spec_path and Path(api_spec_path).is_file():
                try:
                    api_findings = api_analyzer.analyze_openapi_spec(Path(api_spec_path))
                    raw_findings.extend(api_findings)
                    ran_api = True
                    log(f"api_analyzer spec completed ({len(api_findings)} finding(s)).")
                except Exception as exc:
                    blocked_modules["api_analyzer"] = f"API spec analysis failed: {exc}"

            if proxy_findings_path and Path(proxy_findings_path).is_file():
                try:
                    proxy_data = json.loads(Path(proxy_findings_path).read_text(encoding="utf-8"))
                    proxy_items = proxy_data.get("findings", [])
                    for f_dict in proxy_items:
                        raw_findings.append(Finding.from_dict(f_dict))
                    api_analyzer.ingest_observed_endpoints(proxy_data.get("observed_endpoints", []))
                    if proxy_data.get("tls_pinning_tested") or any(
                        f.get("finding_id") == "TIR-IOS-DAST-020" for f in proxy_items
                    ):
                        executed_capabilities.add("tls_pinning")
                    ran_api = True
                    log(f"Ingested proxy capture from {proxy_findings_path}.")
                except Exception as exc:
                    blocked_modules["api_analyzer"] = f"Proxy findings ingestion failed: {exc}"

            if burp_xml_path and Path(burp_xml_path).is_file():
                try:
                    burp_findings = api_analyzer.ingest_burp_xml(
                        Path(burp_xml_path),
                        app_pinned_domains=app_pinned_domains or None,
                    )
                    raw_findings.extend(burp_findings)
                    if any(f.finding_id == "TIR-IOS-DAST-020" for f in burp_findings):
                        executed_capabilities.add("tls_pinning")
                    ran_api = True
                    log(f"Ingested Burp XML capture ({len(burp_findings)} finding(s)).")
                except Exception as exc:
                    error_modules["api_analyzer"] = f"Burp XML ingestion error: {exc}"

            if har_path and Path(har_path).is_file():
                try:
                    har_findings = api_analyzer.ingest_har(
                        Path(har_path),
                        app_pinned_domains=app_pinned_domains or None,
                    )
                    raw_findings.extend(har_findings)
                    if any(f.finding_id == "TIR-IOS-DAST-020" for f in har_findings):
                        executed_capabilities.add("tls_pinning")
                    ran_api = True
                    log(f"Ingested HAR capture ({len(har_findings)} finding(s)).")
                except Exception as exc:
                    error_modules["api_analyzer"] = f"HAR ingestion error: {exc}"

            if zap_report_path and Path(zap_report_path).is_file():
                try:
                    zap_findings = api_analyzer.ingest_zap_report(Path(zap_report_path))
                    raw_findings.extend(zap_findings)
                    ran_api = True
                    log(f"Ingested OWASP ZAP report ({len(zap_findings)} finding(s)).")
                except Exception as exc:
                    error_modules["api_analyzer"] = f"OWASP ZAP ingestion error: {exc}"

            if test_accounts_path and Path(test_accounts_path).is_file():
                try:
                    from tir_ios.modules.api.api_analyzer import AuthorizedTestAccount

                    acct_payload = json.loads(Path(test_accounts_path).read_text(encoding="utf-8"))
                    accounts_verified_in_scope = bool(acct_payload.get("accounts_verified_in_scope", False))
                    if acct_payload.get("scope_hosts") and not api_analyzer.allowed_scope_hosts:
                        api_analyzer.allowed_scope_hosts = {str(h).strip().lower() for h in acct_payload["scope_hosts"] if str(h).strip()}
                    for acct in acct_payload.get("accounts", []):
                        api_analyzer.register_test_account(
                            AuthorizedTestAccount(
                                name=str(acct["name"]),
                                role=str(acct.get("role", "user")),
                                headers=dict(acct.get("headers", {})),
                                owned_record_ids=list(acct.get("owned_record_ids", [])),
                                allowed_endpoints=list(acct.get("allowed_endpoints", [])),
                                denied_endpoints=list(acct.get("denied_endpoints", [])),
                                in_scope_authorized=bool(acct.get("in_scope_authorized", accounts_verified_in_scope)),
                            )
                        )
                except Exception as exc:
                    log(f"Authorized test accounts config skipped: {exc}")

            if api_base_url and not self.config.offline_mode and (api_analyzer.endpoints or api_analyzer.test_accounts):
                if not self.config.active_testing_authorized:
                    log("Active live API checks skipped (set --active-authorized / active_testing_authorized=True to enable read-only probing).")
                else:
                    try:
                        if api_analyzer.endpoints:
                            auth_findings = api_analyzer.run_authorized_checks(api_base_url)
                            raw_findings.extend(auth_findings)
                            log(f"Authorized active API checks completed ({len(auth_findings)} finding(s)).")
                            if static_resilience_coverage.get("present_controls") and "app_attest" in static_resilience_coverage["present_controls"]:
                                attest_findings = api_analyzer.run_app_attest_server_check(
                                    api_base_url,
                                    class_dump_surface=class_dump_surface,
                                )
                                raw_findings.extend(attest_findings)
                                if attest_findings:
                                    log(f"App Attest server enforcement check flagged {len(attest_findings)} route(s).")
                        if api_analyzer.test_accounts:
                            role_findings = api_analyzer.run_role_authorization_matrix(api_base_url)
                            raw_findings.extend(role_findings)
                            log(f"Authorized role authorization matrix completed ({len(role_findings)} finding(s)).")
                            if len(api_analyzer.test_accounts) >= 2:
                                if accounts_verified_in_scope:
                                    differ_res = api_analyzer.run_bola_candidate_differ(
                                        api_base_url,
                                        api_analyzer.test_accounts[0].headers,
                                        api_analyzer.test_accounts[1].headers,
                                        accounts_verified_in_scope=True,
                                    )
                                    raw_findings.extend(differ_res["findings"])
                                else:
                                    log("BOLA candidate differ skipped: set 'accounts_verified_in_scope': true in test-accounts JSON.")
                            bfsi_ep = next(
                                (ep for ep in api_analyzer.endpoints if ep.method.upper() == "GET" and any(k in ep.path.lower() for k in ("upi", "payment", "transfer", "device/verify"))),
                                None,
                            )
                            if bfsi_ep is not None:
                                raw_findings.extend(
                                    api_analyzer.run_device_binding_server_check(
                                        api_base_url,
                                        bfsi_ep.path,
                                        api_analyzer.test_accounts[0].headers,
                                    )
                                )
                        ran_api = True
                    except Exception as exc:
                        log(f"Authorized API checks skipped: {exc}")

            if ran_api:
                api_endpoints = [ep.to_dict() for ep in api_analyzer.endpoints]
                traffic_analysis = api_analyzer.traffic_summary
                candidate_api_templates = api_analyzer.candidate_test_templates or api_analyzer.generate_candidate_test_templates()
                active_request_log.extend(api_analyzer.active_request_log)
                pii_flow_map.extend(api_analyzer.pii_flow_map)
                executed_modules.add("api_analyzer")
            elif "api_analyzer" not in blocked_modules and "api_analyzer" not in error_modules:
                not_applicable_modules.add("api_analyzer")

        # Optional online AASA verification (when online mode + associated domains or --target-domains)
        if not self.config.offline_mode and ("plist_auditor" in executed_modules or "api_analyzer" in executed_modules):
            assoc_domains: List[str] = [str(d).strip() for d in self.config.target_domains if str(d).strip()]
            for entry in (inventory.entitlements or {}).get("com.apple.developer.associated-domains", []) or []:
                s = str(entry)
                if s.startswith("applinks:"):
                    dom = s.split(":", 1)[1].strip()
                    if dom and "*" not in dom and dom not in assoc_domains:
                        assoc_domains.append(dom)
            if assoc_domains:
                aasa_api = APIAnalyzer(allowed_scope_hosts=scope_hosts)
                aasa_checked = False
                for dom in assoc_domains:
                    try:
                        raw_findings.extend(aasa_api.fetch_and_inspect_aasa(dom, offline_mode=False))
                        aasa_checked = True
                    except Exception as exc:
                        log(f"AASA online inspection failed for {dom}: {exc}")
                if aasa_checked:
                    executed_capabilities.add("aasa_validation")
                active_request_log.extend(aasa_api.active_request_log)

        # Optional online Firebase RTDB / Firestore / Storage exposure checks when online + Firebase bundled
        if not self.config.offline_mode and ipa_path is not None and "Firebase" in (inventory.detected_frameworks or []):
            try:
                from scripts.ios_firebase_config_audit import audit_firebase_config_ipa
                from tir_ios.core.models import Severity

                fb_reg = RuleRegistry()
                fb_res = audit_firebase_config_ipa(ipa_path, online_mode=True)
                for fb_hit in fb_res.get("online_findings", []):
                    sev_str = str(fb_hit.get("severity", "High")).capitalize()
                    sev = Severity(sev_str) if sev_str in {s.value for s in Severity} else Severity.HIGH
                    raw_findings.append(
                        fb_reg.build_finding(
                            rule_id=str(fb_hit.get("rule_id", "TIR-IOS-API-001")),
                            location=str(fb_hit.get("location", "GoogleService-Info.plist")),
                            evidence=str(fb_hit.get("evidence", "")),
                            severity_override=sev,
                            validation_status="Confirmed",
                            confidence="High",
                        )
                    )
            except Exception as exc:
                log(f"Online Firebase audit skipped: {exc}")

        # Optional post-logout session cleanup audit
        if post_logout_snapshot_dir and Path(post_logout_snapshot_dir).is_dir():
            from tir_ios.modules.dast.session_auditor import SessionLifecycleAuditor

            sess_findings = SessionLifecycleAuditor().audit_post_logout_storage(Path(post_logout_snapshot_dir))
            raw_findings.extend(sess_findings)
            executed_capabilities.add("session_invalidation")
            executed_modules.add("api_analyzer")
            not_applicable_modules.discard("api_analyzer")

        # Save static-phase checkpoint prior to dynamic device instrumentation
        checkpoint_path = self.config.workspace_dir / f"{self.config.engagement_id}_checkpoint.json"
        self.config.workspace_dir.mkdir(parents=True, exist_ok=True)
        checkpoint_path.write_text(
            json.dumps(
                {
                    "engagement_id": self.config.engagement_id,
                    "app_sha256": inventory.sha256,
                    "bundle_id": inventory.bundle_id,
                    "phase": "pre_dast",
                    "executed_modules": sorted(executed_modules),
                    "executed_capabilities": sorted(executed_capabilities),
                    "raw_findings_count": len(raw_findings),
                    "raw_findings": [f.to_dict() for f in raw_findings],
                    "permissions": permissions_data,
                    "sbom": sbom_data,
                    "api_endpoints": api_endpoints,
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        # Dynamic & runtime modules (device-dependent) + optional managed mitmdump proxy
        proxy_mgr = None
        if run_proxy:
            from tir_ios.modules.dast.proxy_runner import ProxyProcessManager

            if ProxyProcessManager.is_available():
                proxy_mgr = ProxyProcessManager(
                    port=proxy_port,
                    output_json=self.config.workspace_dir / f"{self.config.engagement_id}_proxy.json",
                )
                try:
                    proxy_mgr.start()
                    log(f"Started managed mitmdump proxy on port {proxy_port}.")
                except Exception as exc:
                    proxy_mgr = None
                    log(f"Managed proxy startup skipped: {exc}")
            else:
                log("Managed proxy requested but `mitmdump` binary is not installed.")

        observed_runtime_perms: Set[str] = set()
        observed_runtime_urls: Set[str] = set()
        device_context: Optional[Dict[str, Any]] = None
        screenshot_files: List[Path] = []
        for dast_mod in ("dast_storage_and_logs", "frida_runtime"):
            if dast_mod not in active_modules:
                continue
            dast_res = self._try_run_dast_module(
                module_name=dast_mod,
                bundle_id=inventory.bundle_id,
                executable=executable or inventory.executable_name or inventory.app_name,
                duration=dast_duration,
                udid=udid,
                log=log,
            )
            if dast_res["executed"]:
                executed_modules.add(dast_mod)
                executed_capabilities.update(dast_res.get("capabilities", []))
                raw_findings.extend(dast_res["findings"])
                observed_runtime_perms.update(dast_res.get("observed_permissions", []))
                observed_runtime_urls.update(dast_res.get("observed_urls", []))
                if dast_res.get("device_context"):
                    device_context = dast_res["device_context"]
                if dast_res.get("screenshot_path"):
                    screenshot_files.append(Path(dast_res["screenshot_path"]))
            else:
                blocked_modules[dast_mod] = dast_res["reason"]

        if proxy_mgr is not None:
            proxy_data = proxy_mgr.stop()
            for f_dict in proxy_data.get("findings", []):
                raw_findings.append(Finding.from_dict(f_dict))
            if proxy_data.get("observed_endpoints"):
                live_api = APIAnalyzer(allowed_scope_hosts=scope_hosts)
                live_api.ingest_observed_endpoints(proxy_data["observed_endpoints"])
                api_endpoints.extend(ep.to_dict() for ep in live_api.endpoints)
                pii_flow_map.extend(live_api.pii_flow_map)
            executed_modules.add("api_analyzer")
            executed_capabilities.add("tls_pinning")
            not_applicable_modules.discard("api_analyzer")

        if observed_runtime_perms and permissions_data:
            for perm in permissions_data:
                if perm.get("permission_id") in observed_runtime_perms:
                    perm["declaration_status"] = "Declared & Runtime-Observed"
                    perm["appears_necessary"] = "Justified (Observed in Runtime)"

        recon_hosts = sorted(
            {urlparse(u).netloc for u in list(observed_runtime_urls) + [str(ep.get("url", "")) for ep in api_endpoints] if urlparse(u).netloc}
            | set(d.split(":", 1)[1] for d in (inventory.associated_domains or []) if ":" in str(d))
        )
        if not self.config.offline_mode and self.config.active_testing_authorized and scope_hosts and recon_hosts:
            try:
                tls_api = APIAnalyzer(allowed_scope_hosts=scope_hosts)
                tls_res = tls_api.run_tls_posture_probe(recon_hosts, offline_mode=False)
                raw_findings.extend(tls_res.get("findings", []))
                tls_posture_results = tls_res.get("hosts_probed", [])
                active_request_log.extend(tls_api.active_request_log)
            except Exception as exc:
                log(f"Online TLS posture probe skipped: {exc}")

        # Correlation, suppression allowlist & Evidence linkage
        suppressions = None
        if suppressions_path and Path(suppressions_path).is_file():
            suppressions = json.loads(Path(suppressions_path).read_text(encoding="utf-8")).get("suppressions", [])
        correlator = FindingCorrelator()
        correlated_findings = correlator.correlate(raw_findings, suppressions=suppressions)

        # Evaluate MASVS / MASTG test cases cleanly
        tc_lib = TestCaseLibrary()
        tc_executions = tc_lib.evaluate(
            selected_testcase_ids=set(profile.included_testcases),
            executed_modules=executed_modules,
            blocked_modules=blocked_modules,
            not_applicable_modules=not_applicable_modules,
            findings=correlated_findings,
            executed_capabilities=executed_capabilities,
            error_modules=error_modules,
        )

        # Evidence collection
        ev_mgr = EvidenceManager(
            evidence_dir=self.config.evidence_dir / self.config.engagement_id,
            environment={"host_os": platform.system(), "offline_mode": self.config.offline_mode, "profile": profile.name},
            redact=self.config.redact_evidence,
            engagement_id=self.config.engagement_id,
        )
        for finding in correlated_findings:
            ev_item = ev_mgr.record_text_evidence(
                testcase_id=finding.testcase_id or "TC-GENERIC",
                finding_id=finding.finding_id,
                artifact_type="finding_evidence",
                description=f"{finding.title} at {finding.location}",
                content=f"Location: {finding.location}\nEvidence: {finding.evidence}\nPOC: {finding.poc}",
                filename_hint=f"{finding.finding_id}.txt",
                source=finding.phase or "TIRiOS",
            )
            finding.evidence_ids.append(ev_item.evidence_id)

        for shot_path in screenshot_files:
            if shot_path.is_file():
                dast_fid = next((f.finding_id for f in correlated_findings if f.phase == "DAST"), "TIR-IOS-DAST-SESSION")
                ev_mgr.attach_file_evidence(
                    testcase_id="TC-IOS-STOR-001",
                    finding_id=dast_fid,
                    artifact_type="screenshot",
                    description="Device runtime screenshot captured during DAST",
                    source_file=shot_path,
                    source="DAST",
                )
        ev_integrity = ev_mgr.verify_integrity()
        ev_mgr.save_manifest()

        executed_or_failed = sum(1 for t in tc_executions if t.status in {TestStatus.PASSED, TestStatus.FAILED})
        applicable_total = sum(1 for t in tc_executions if t.status != TestStatus.NOT_APPLICABLE)
        completion_pct = round((executed_or_failed / applicable_total) * 100.0, 1) if applicable_total else 0.0

        report = ScanReport(
            app_name=inventory.app_name,
            bundle_id=inventory.bundle_id,
            bundle_version=inventory.version,
            build_number=inventory.build_number,
            min_os_version=inventory.min_os_version,
            target_os_version=inventory.target_os_version,
            architectures=inventory.architectures,
            findings=correlated_findings,
            engagement_id=self.config.engagement_id,
            client_name=self.config.client_name,
            profile=profile.name,
            app_sha256=inventory.sha256,
            team_id=inventory.team_id,
            inventory=inventory.to_dict(),
            permissions=permissions_data,
            sbom=sbom_data,
            testcase_results=[t.to_dict() for t in tc_executions],
            evidence_items=[e.to_dict() for e in ev_mgr.list_items()],
            attack_surface={"api_endpoints": api_endpoints},
            execution_log=execution_log,
            assessment_summary={
                "total_testcases": len(tc_executions),
                "passed_tests": sum(1 for t in tc_executions if t.status == TestStatus.PASSED),
                "failed_tests": sum(1 for t in tc_executions if t.status == TestStatus.FAILED),
                "blocked_tests": sum(1 for t in tc_executions if t.status == TestStatus.BLOCKED_BY_ENV),
                "error_tests": sum(1 for t in tc_executions if t.status == TestStatus.ERROR),
                "not_tested": sum(1 for t in tc_executions if t.status == TestStatus.NOT_TESTED),
                "not_applicable": sum(1 for t in tc_executions if t.status == TestStatus.NOT_APPLICABLE),
                "completion_percentage": completion_pct,
                "excluded_by_profile": profile.excluded_testcases,
                "evidence_integrity": ev_integrity,
                "rule_pack_version": {**RuleRegistry().metadata, "rule_count": len(RuleRegistry().rules)},
                "config_flags": {
                    "offline_mode": self.config.offline_mode,
                    "active_testing_authorized": self.config.active_testing_authorized,
                    "authorized_scope_hosts": list(self.config.authorized_scope_hosts),
                    "enable_ipa_cache": self.config.enable_ipa_cache,
                },
            },
        )

        assistant = IntelligentAssessmentAssistant(enable_external_ai=self.config.enable_external_ai)
        ai_summary = assistant.analyze(report, previous_report=previous_report)
        report.attack_surface = ai_summary["attack_surface"]
        report.attack_surface["api_endpoints"] = api_endpoints
        if source_to_binary:
            report.attack_surface["source_to_binary_mapping"] = source_to_binary
        if static_resilience_coverage:
            report.attack_surface["static_resilience_coverage"] = static_resilience_coverage
        if class_dump_surface:
            report.attack_surface["class_dump_surface"] = class_dump_surface
        if traffic_analysis:
            report.attack_surface["traffic_analysis"] = traffic_analysis
        if candidate_api_templates:
            report.attack_surface["candidate_api_test_templates"] = candidate_api_templates
        if observed_runtime_urls:
            report.attack_surface["runtime_observed_urls"] = sorted(observed_runtime_urls)
        if active_request_log:
            report.attack_surface["active_request_log"] = active_request_log
        if pii_flow_map:
            report.attack_surface["pii_flow_map"] = pii_flow_map
        if tls_posture_results:
            report.attack_surface["tls_posture"] = tls_posture_results
        if recon_hosts:
            report.attack_surface["web_scanner_targets"] = {
                "hosts": recon_hosts,
                "url_schemes": list(inventory.url_schemes or []),
                "associated_domains": list(inventory.associated_domains or []),
            }
        report.assessment_summary["assistant_analysis"] = ai_summary
        if device_context is not None:
            from tir_ios.modules.dast.device_security import DeviceSecurityAssessor

            report.assessment_summary["device_context"] = device_context
            report.assessment_summary["device_posture"] = DeviceSecurityAssessor.assess_compromised_posture(
                [f.to_dict() for f in correlated_findings],
                jailbroken=(device_context.get("jailbreak_status") == "Jailbroken"),
            )

        # Persist to SQLite database
        db = AssessmentDatabase(self.config.db_path)
        db.save_assessment(
            report,
            config_dict={"profile": profile.name, "offline_mode": self.config.offline_mode},
            device_info=device_context,
        )
        log(f"Saved engagement '{report.engagement_id}' to {self.config.db_path}")

        return report

    def _acquire_inventory(
        self,
        identifier: ApplicationIdentifier,
        ipa_path: Optional[Path],
        app_dir: Optional[Path],
        source_dir: Optional[Path],
        api_spec_path: Optional[Path],
        installed_bundle_id: Optional[str],
        bundle_id: Optional[str],
        app_name: Optional[str],
        version: str,
    ) -> ApplicationInventory:
        if ipa_path is not None:
            return identifier.from_ipa(ipa_path)
        if app_dir is not None:
            return identifier.from_extracted_bundle(app_dir)
        if source_dir is not None:
            return identifier.from_source_directory(source_dir)
        if api_spec_path is not None:
            return identifier.from_api_spec(api_spec_path)
        if installed_bundle_id is not None:
            return identifier.from_installed_app(installed_bundle_id)
        return identifier.from_manual(
            bundle_id=bundle_id or "com.unknown.app",
            app_name=app_name or "UnknownApp",
            version=version,
        )

    @staticmethod
    def _collect_pinned_domains(info_plist: Dict[str, Any]) -> Set[str]:
        """Collects pinned hostnames declared via ATS NSPinnedDomains and TrustKit TSKConfiguration."""
        domains: Set[str] = set()
        ats = info_plist.get("NSAppTransportSecurity")
        if isinstance(ats, dict) and isinstance(ats.get("NSPinnedDomains"), dict):
            domains.update(str(k) for k in ats["NSPinnedDomains"].keys())
        tsk = info_plist.get("TSKConfiguration")
        if isinstance(tsk, dict) and isinstance(tsk.get("TSKPinnedDomains"), dict):
            domains.update(str(k) for k in tsk["TSKPinnedDomains"].keys())
        return domains

    def _bundle_cache_path(self, ipa_sha256: str, modules: List[str]) -> Path:
        raw_key = f"{ipa_sha256}|offline={self.config.offline_mode}|adv={self.config.advisory_db_path}|mods={','.join(sorted(modules))}"
        digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:24]
        return self.config.workspace_dir / ".ipa_cache" / f"{digest}.json"

    @staticmethod
    def _load_bundle_cache(cache_file: Path) -> Optional[Dict[str, Any]]:
        if not cache_file.is_file():
            return None
        try:
            payload = json.loads(cache_file.read_text(encoding="utf-8"))
            br = payload.get("bundle_results") or {}
            return {
                "app_pinned_domains": payload.get("app_pinned_domains", []),
                "bundle_results": {
                    "findings": [Finding.from_dict(f) for f in br.get("findings", [])],
                    "executed": set(br.get("executed", [])),
                    "blocked": dict(br.get("blocked", {})),
                    "permissions": list(br.get("permissions", [])),
                    "sbom": dict(br.get("sbom", {})),
                    "resilience_coverage": dict(br.get("resilience_coverage", {})),
                    "class_dump_surface": dict(br.get("class_dump_surface", {})),
                },
            }
        except Exception:
            return None

    @staticmethod
    def _save_bundle_cache(cache_file: Path, bundle_results: Dict[str, Any], pinned_domains: Set[str]) -> None:
        try:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(
                json.dumps(
                    {
                        "app_pinned_domains": sorted(pinned_domains),
                        "bundle_results": {
                            "findings": [f.to_dict() for f in bundle_results.get("findings", [])],
                            "executed": sorted(bundle_results.get("executed", set())),
                            "blocked": dict(bundle_results.get("blocked", {})),
                            "permissions": list(bundle_results.get("permissions", [])),
                            "sbom": dict(bundle_results.get("sbom", {})),
                            "resilience_coverage": dict(bundle_results.get("resilience_coverage", {})),
                            "class_dump_surface": dict(bundle_results.get("class_dump_surface", {})),
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
        except Exception:
            pass

    def _run_bundle_modules(
        self,
        profile_modules: List[str],
        app_dir: Path,
        info_plist: Dict[str, Any],
        main_binary_path: Path,
        inventory: ApplicationInventory,
        source_dir: Optional[Path],
        log: Callable[[str], None],
    ) -> Dict[str, Any]:
        findings: List[Finding] = []
        executed: Set[str] = set()
        blocked: Dict[str, str] = {}
        permissions: List[Dict[str, Any]] = []
        sbom: Dict[str, Any] = {}
        resilience_coverage: Dict[str, Any] = {}
        class_dump_surface: Dict[str, Any] = {}

        tasks: Dict[str, Callable[[], Any]] = {}
        if "macho_inspector" in profile_modules and main_binary_path.is_file():
            def _run_macho() -> Dict[str, Any]:
                insp = MachOInspector(main_binary_path)
                return {
                    "findings": MachOInspector.inspect_bundle_binaries(app_dir, main_binary_path),
                    "resilience_coverage": insp.get_resilience_coverage(),
                    "class_dump_surface": insp.extract_class_dump_surface(),
                }
            tasks["macho_inspector"] = _run_macho
        if "plist_auditor" in profile_modules:
            tasks["plist_auditor"] = lambda: PlistAuditor(app_dir, info_plist, main_binary_path).run_all()
        if "secrets_scanner" in profile_modules:
            tasks["secrets_scanner"] = lambda: SecretsScanner(app_dir, main_binary_path).run_all()
        if "permissions_auditor" in profile_modules:
            def _run_perms() -> Dict[str, Any]:
                aud = PermissionsPrivacyAuditor(
                    app_dir,
                    info_plist,
                    frameworks=inventory.embedded_frameworks,
                    main_binary_path=main_binary_path,
                )
                return {"findings": aud.run_all(), "records": [r.to_dict() for r in aud.build_inventory()]}
            tasks["permissions_auditor"] = _run_perms
        if "dependency_scanner" in profile_modules:
            def _run_deps() -> Dict[str, Any]:
                dep = DependencyAndSBOMScanner(
                    app_dir=app_dir,
                    source_dir=source_dir,
                    advisory_db_path=self.config.advisory_db_path,
                )
                res_findings = dep.run_all(
                    offline_mode=self.config.offline_mode,
                    query_osv=not self.config.offline_mode,
                )
                res_sbom = dep.generate_sbom(inventory.app_name, inventory.bundle_id, inventory.version)
                return {"findings": res_findings, "sbom": res_sbom}
            tasks["dependency_scanner"] = _run_deps

        with ThreadPoolExecutor(max_workers=min(4, max(1, len(tasks)))) as pool:
            future_map = {pool.submit(fn): name for name, fn in tasks.items()}
            for fut in as_completed(future_map):
                name = future_map[fut]
                try:
                    res = fut.result()
                    executed.add(name)
                    if isinstance(res, dict):
                        findings.extend(res.get("findings", []))
                        if "records" in res:
                            permissions = res["records"]
                        if "sbom" in res:
                            sbom = res["sbom"]
                        if "resilience_coverage" in res:
                            resilience_coverage = res["resilience_coverage"]
                        if "class_dump_surface" in res:
                            class_dump_surface = res["class_dump_surface"]
                    else:
                        findings.extend(res)
                    log(f"{name} completed.")
                except Exception as exc:
                    blocked[name] = f"Module execution error: {exc}"
                    log(f"{name} failed: {exc}")

        return {
            "findings": findings,
            "executed": executed,
            "blocked": blocked,
            "permissions": permissions,
            "sbom": sbom,
            "resilience_coverage": resilience_coverage,
            "class_dump_surface": class_dump_surface,
        }

    def _try_run_dast_module(
        self,
        module_name: str,
        bundle_id: str,
        executable: str,
        duration: int,
        udid: Optional[str],
        log: Callable[[str], None],
    ) -> Dict[str, Any]:
        if bundle_id in {"Unknown", "com.unknown.app"} or bundle_id.startswith(("source.", "api.")):
            return {"executed": False, "findings": [], "reason": "No target iOS bundle_id available for device instrumentation."}

        try:
            from tir_ios.core.device_bridge import IOSDeviceBridge

            bridge = IOSDeviceBridge(udid=udid)
        except Exception as exc:
            # macOS iOS Simulator fallback for log/screenshot DAST when no USB hardware is attached
            if module_name == "dast_storage_and_logs":
                from tir_ios.modules.dast.simulator import IOSSimulatorBridge

                if IOSSimulatorBridge.is_supported():
                    try:
                        sim = IOSSimulatorBridge()
                        booted = sim.list_booted()
                        if booted:
                            sim_udid = booted[0]["udid"]
                            shot = sim.capture_screenshot(
                                sim_udid,
                                self.config.evidence_dir / self.config.engagement_id / f"{executable}_sim.png",
                            )
                            log_lines = sim.collect_logs(sim_udid, executable)
                            from tir_ios.modules.dast.syslog_monitor import SyslogLeakMonitor

                            mon = SyslogLeakMonitor(bridge=None, executable_name=executable)  # type: ignore[arg-type]
                            for ln in log_lines:
                                mon._inspect_line(ln)
                            with mon._lock:
                                sim_findings = list(mon._findings)
                            return {
                                "executed": True,
                                "findings": sim_findings,
                                "screenshot_path": shot,
                                "reason": "",
                            }
                    except Exception:
                        pass
            return {"executed": False, "findings": [], "reason": f"iOS device interface unavailable: {exc}"}

        if module_name == "dast_storage_and_logs":
            try:
                import time
                from tir_ios.modules.dast.storage_monitor import SandboxStorageMonitor
                from tir_ios.modules.dast.syslog_monitor import SyslogLeakMonitor

                with SandboxStorageMonitor(bridge, bundle_id=bundle_id) as storage_mon:
                    storage_mon.capture_baseline()
                    syslog_mon = SyslogLeakMonitor(bridge, executable_name=executable)
                    syslog_mon.start()
                    time.sleep(min(max(duration, 1), 300))
                    findings = syslog_mon.stop() + storage_mon.analyze_post_session()
                log(f"dast_storage_and_logs completed ({len(findings)} finding(s)).")
                return {"executed": True, "findings": findings, "reason": ""}
            except Exception as exc:
                return {"executed": False, "findings": [], "reason": f"Storage/syslog DAST blocked: {exc}"}

        if module_name == "frida_runtime":
            try:
                import time
                from tir_ios.modules.dast.crash_collector import CrashAndScreenshotCollector
                from tir_ios.modules.dast.device_security import DeviceSecurityAssessor
                from tir_ios.modules.dast.frida_runner import FridaRuntimeAuditor
                from tir_ios.modules.dast.resilience_auditor import ResilienceRuntimeAuditor

                frida_aud = FridaRuntimeAuditor(bundle_id=bundle_id, udid=bridge.udid)
                net_agent_path = Path(__file__).resolve().parent.parent / "modules" / "dast" / "agents" / "network_observer.js"
                net_aud = FridaRuntimeAuditor(bundle_id=bundle_id, udid=bridge.udid, agent_path=net_agent_path)
                res_aud = ResilienceRuntimeAuditor(bundle_id=bundle_id, udid=bridge.udid)
                frida_aud.start(spawn=True, resume=False)
                if frida_aud.session is not None:
                    res_aud.attach_to_session(frida_aud.session)
                    if net_agent_path.is_file():
                        net_aud.attach_to_session(frida_aud.session)
                frida_aud.resume()
                time.sleep(min(max(duration, 1), 300))
                findings = frida_aud.stop() + net_aud.stop() + res_aud.stop()
                collector_res = CrashAndScreenshotCollector().collect_from_device(
                    bridge=bridge,
                    process_name=executable,
                    output_dir=self.config.evidence_dir / self.config.engagement_id,
                )
                findings.extend(collector_res["findings"])
                dev_ctx = DeviceSecurityAssessor().build_device_record(bridge.device_summary(privacy_mask=True))
                caps: List[str] = ["crash_collection"]
                if frida_aud.saw_tls_trust_eval or net_aud.saw_tls_trust_eval:
                    caps.append("tls_pinning")
                log(f"frida_runtime completed ({len(findings)} finding(s)).")
                return {
                    "executed": True,
                    "findings": findings,
                    "capabilities": caps,
                    "observed_permissions": list(frida_aud.observed_permissions | net_aud.observed_permissions),
                    "observed_urls": list(frida_aud.observed_urls | net_aud.observed_urls),
                    "device_context": dev_ctx,
                    "screenshot_path": collector_res.get("screenshot_path"),
                    "reason": "",
                }
            except Exception as exc:
                return {"executed": False, "findings": [], "reason": f"Frida runtime instrumentation blocked: {exc}"}

        return {"executed": False, "findings": [], "reason": "Unsupported dynamic module."}
