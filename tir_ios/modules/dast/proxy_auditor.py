from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import re
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import unquote

from tir_ios.core.models import Finding, Severity
from tir_ios.core.rule_registry import RuleRegistry
from tir_ios.modules.api.api_analyzer import (
    AUTH_PLAINTEXT_BODY_RE,
    APIAnalyzer,
)

logger = logging.getLogger(__name__)


QUERY_LEAK_PATTERNS: Dict[str, Tuple[re.Pattern[str], Severity | None]] = {
    "JWT Token in URL Query": (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        Severity.HIGH,
    ),
    "Secret / Token Parameter in URL Query": (
        re.compile(r"(?i)^(?:password|passwd|pwd|secret|token|access_token|refresh_token|api_key|apikey|session_id)$"),
        Severity.MEDIUM,
    ),
    "Email / PII in URL Query": (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        Severity.LOW,
    ),
}

# Ignore Apple OS background telemetry domains during app proxy capture
APPLE_SYSTEM_DOMAINS = (
    ".apple.com",
    ".icloud.com",
    ".mzstatic.com",
    ".push.apple.com",
)


class ProxyTrafficAuditor:
    """
    Passive mitmproxy addon that records TLS pinning acceptance (TIR-IOS-DAST-020)
    and sensitive parameters exposed in URL query strings (TIR-IOS-DAST-021).
    """

    def __init__(
        self,
        output_json_path: Path | None = None,
        registry: RuleRegistry | None = None,
        target_domains: Optional[Iterable[str]] = None,
    ):
        self.output_json_path = Path(output_json_path) if output_json_path else None
        self.registry = registry or RuleRegistry.default()
        self.target_domains = tuple(d.lower().lstrip(".") for d in target_domains) if target_domains else None
        self._findings: List[Finding] = []
        self._seen: Set[Tuple[str, str, str]] = set()
        self._observed_endpoints: List[Dict[str, str]] = []
        self._seen_endpoints: Set[Tuple[str, str, str, str]] = set()

    # --- mitmproxy Addon Event Hooks ---

    def tls_established_client(self, data: object) -> None:
        """
        Triggered when the mobile client completes a TLS handshake with mitmproxy's
        interception CA—indicating certificate/public-key pinning is not enforced
        for that destination SNI host.
        """
        try:
            context = getattr(data, "context", None)
            client_conn = getattr(context, "client", None)
            sni = getattr(client_conn, "sni", None) or ""
            if not sni or not self._is_in_scope(sni):
                return

            self._add_unique(
                rule_id="TIR-IOS-DAST-020",
                location=f"TLS Handshake -> https://{sni}",
                evidence=(
                    f"Target app accepted proxy-issued TLS certificate for '{sni}' "
                    "without triggering certificate or SPKI public-key pinning failure."
                ),
            )
        except Exception as exc:
            logger.debug("tls_established_client inspection failed: %s", exc)

    def request(self, flow: object) -> None:
        """Inspects outgoing HTTP(S) request URLs and query parameters for data exposure."""
        try:
            req = getattr(flow, "request", None)
            if req is None:
                return

            host = getattr(req, "pretty_host", "") or ""
            if not host or not self._is_in_scope(host):
                return

            scheme = getattr(req, "scheme", "https")
            method = str(getattr(req, "method", "GET")).upper()
            path = getattr(req, "path", "/").split("?")[0]
            endpoint = f"{scheme}://{host}{path}"

            ep_key = (method, scheme, host, path)
            if ep_key not in self._seen_endpoints:
                self._seen_endpoints.add(ep_key)
                headers = getattr(req, "headers", {}) or {}
                has_auth = any(str(k).lower() in {"authorization", "x-api-key", "cookie"} for k in headers.keys())
                has_cookie = any(str(k).lower() == "cookie" for k in headers.keys())
                query = getattr(req, "query", None)
                param_names = sorted(str(k) for k in query.keys()) if query else []
                self._observed_endpoints.append(
                    {
                        "method": method,
                        "scheme": scheme,
                        "host": host,
                        "path": path,
                        "url": endpoint,
                        "auth_header_present": str(has_auth).lower(),
                        "has_cookie": str(has_cookie).lower(),
                        "parameters": ",".join(param_names),
                        "is_auth_flow": str(any(t in path.lower() for t in ("/login", "/signin", "/token", "/oauth", "/auth", "/logout"))).lower(),
                    }
                )

            # 1. Check for unencrypted cleartext HTTP requests
            if scheme.lower() == "http":
                self._add_unique(
                    rule_id="TIR-IOS-DAST-021",
                    location=endpoint,
                    evidence=f"Cleartext HTTP request transmitted to {endpoint}.",
                    title_suffix="(Cleartext HTTP Transmission)",
                    severity_override=Severity.HIGH,
                )

            # 2. Check URL query keys and values for tokens, credentials, or PII
            query = getattr(req, "query", None)
            if query:
                for key, val in query.items():
                    decoded_val = unquote(str(val))
                    self._inspect_query_param(endpoint, str(key), decoded_val)

            # 3. Check headers and request body for JWTs, Firebase API keys, and cleartext HTTP credentials
            headers_obj = getattr(req, "headers", None) or {}
            req_headers = {str(k): str(v) for k, v in headers_obj.items()} if hasattr(headers_obj, "items") else {}
            req_body = str(getattr(req, "text", "") or "")[:8192]
            if req_headers or req_body:
                api_helper = APIAnalyzer(self.registry)
                hdr_blob = "\n".join(f"{k}: {v}" for k, v in req_headers.items())
                for f in api_helper.extract_and_inspect_jwts(f"{hdr_blob}\n{req_body}", location=f"{method} {endpoint}"):
                    self._add_finding_instance(f)
                if scheme.lower() == "http" and req_body:
                    cred_keys = sorted({m.group(1).lower() for m in AUTH_PLAINTEXT_BODY_RE.finditer(req_body)})
                    if cred_keys:
                        self._add_unique(
                            rule_id="TIR-IOS-DAST-021",
                            location=endpoint,
                            evidence=f"Credentials/OTP field(s) ({', '.join(cred_keys)}) transmitted in cleartext HTTP body.",
                            title_suffix="(Plaintext Credential / OTP Over HTTP)",
                            severity_override=Severity.HIGH,
                        )
        except Exception as exc:
            logger.debug("request inspection failed: %s", exc)

    def response(self, flow: object) -> None:
        """Inspects HTTP(S) responses via APIAnalyzer plus insecure redirect detection."""
        try:
            req = getattr(flow, "request", None)
            resp = getattr(flow, "response", None)
            if req is None or resp is None:
                return

            host = getattr(req, "pretty_host", "") or ""
            if not host or not self._is_in_scope(host):
                return

            method = str(getattr(req, "method", "GET")).upper()
            scheme = getattr(req, "scheme", "https")
            path = getattr(req, "path", "/").split("?")[0]
            endpoint = f"{scheme}://{host}{path}"
            status_code = int(getattr(resp, "status_code", 200))
            headers = {str(k): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()}
            headers_lower = {k.lower(): v for k, v in headers.items()}

            location_hdr = headers_lower.get("location", "")
            if 300 <= status_code < 400 and location_hdr.lower().startswith("http://"):
                self._add_unique(
                    rule_id="TIR-IOS-DAST-021",
                    location=endpoint,
                    evidence=f"HTTP {status_code} redirect downgrades to cleartext Location: {location_hdr}",
                    title_suffix="(Insecure HTTP Redirect)",
                    severity_override=Severity.HIGH,
                )

            req_headers_obj = getattr(req, "headers", None) or {}
            req_headers = {str(k): str(v) for k, v in req_headers_obj.items()} if hasattr(req_headers_obj, "items") else {}
            req_body = str(getattr(req, "text", "") or "")[:8192]
            resp_body = str(getattr(resp, "text", "") or "")[:8192]
            api_findings = APIAnalyzer(self.registry).inspect_http_exchange(
                method=method,
                url=endpoint,
                response_status=status_code,
                response_headers=headers,
                response_body=resp_body,
                request_headers=req_headers,
                request_body=req_body,
            )
            for f in api_findings:
                # inspect_http_exchange prefixes location with METHOD ; keep clean endpoint for ProxyTrafficAuditor
                f.location = endpoint
                f.affected_component = endpoint
                f.affected_locations = [endpoint]
                self._add_finding_instance(f)
        except Exception as exc:
            logger.debug("response inspection failed: %s", exc)

    def done(self) -> None:
        """Flushes collected findings to JSON when mitmproxy exits."""
        if self.output_json_path:
            self.export_findings(self.output_json_path)

    # --- Inspection & Export Helpers ---

    def _inspect_query_param(self, endpoint: str, key: str, value: str) -> None:
        if not value:
            return

        # Match sensitive parameter names (e.g., ?access_token=...)
        key_pattern, key_sev = QUERY_LEAK_PATTERNS["Secret / Token Parameter in URL Query"]
        if key_pattern.match(key):
            self._add_unique(
                rule_id="TIR-IOS-DAST-021",
                location=endpoint,
                evidence=f"Sensitive query parameter '{key}={self._redact(value)}' exposed in URL.",
                title_suffix=f"(Parameter: {key})",
                severity_override=key_sev,
            )
            return

        # Match JWTs or PII values regardless of parameter name
        for label in ("JWT Token in URL Query", "Email / PII in URL Query"):
            val_pattern, val_sev = QUERY_LEAK_PATTERNS[label]
            if val_pattern.search(value):
                self._add_unique(
                    rule_id="TIR-IOS-DAST-021",
                    location=endpoint,
                    evidence=f"{label} detected in query parameter '{key}={self._redact(value)}'.",
                    title_suffix=f"({label})",
                    severity_override=val_sev,
                )

    def get_findings(self) -> List[Finding]:
        return list(self._findings)

    def get_observed_endpoints(self) -> List[Dict[str, str]]:
        return list(self._observed_endpoints)

    def export_findings(self, out_path: Path) -> None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "metadata": {
                "app_name": "ProxyTrafficCapture",
                "bundle_id": "Unknown",
                "bundle_version": "Dynamic",
                "min_os_version": "Unknown",
                "architectures": [],
                "total_findings": len(self._findings),
            },
            "observed_endpoints": self._observed_endpoints,
            "traffic_summary": {
                "total_unique_endpoints": len(self._observed_endpoints),
                "auth_flows": [e["url"] for e in self._observed_endpoints if e.get("is_auth_flow") == "true"],
                "cookies_observed": [e["url"] for e in self._observed_endpoints if e.get("has_cookie") == "true"],
            },
            "findings": [f.to_dict() for f in self._findings],
        }
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def _add_finding_instance(self, finding: Finding) -> None:
        fp = (finding.finding_id, finding.location, finding.evidence)
        if fp in self._seen:
            return
        self._seen.add(fp)
        self._findings.append(finding)

    def _add_unique(
        self,
        rule_id: str,
        location: str,
        evidence: str,
        title_suffix: str = "",
        severity_override: Severity | None = None,
    ) -> None:
        fp = (rule_id, location, evidence)
        if fp in self._seen:
            return
        self._seen.add(fp)
        self._findings.append(
            self.registry.build_finding(
                rule_id=rule_id,
                location=location,
                evidence=evidence,
                title_suffix=title_suffix,
                severity_override=severity_override,
            )
        )

    def _is_in_scope(self, host: str) -> bool:
        if self._is_apple_domain(host):
            return False
        if not self.target_domains:
            return True
        lower = host.lower().strip(".")
        return any(lower == d or lower.endswith(f".{d}") for d in self.target_domains)

    @staticmethod
    def _is_apple_domain(host: str) -> bool:
        lower = host.lower().strip(".")
        return any(lower == d.lstrip(".") or lower.endswith(d) for d in APPLE_SYSTEM_DOMAINS)

    @staticmethod
    def _redact(value: str) -> str:
        if len(value) <= 8:
            return value[:2] + "****"
        return f"{value[:4]}...{value[-4:]}"


# Entry point when invoked directly via `mitmdump -s tir_ios/modules/dast/proxy_auditor.py`
addons = [ProxyTrafficAuditor(output_json_path=Path(os.environ.get("TIRIOS_PROXY_OUTPUT", "proxy_findings.json")))]