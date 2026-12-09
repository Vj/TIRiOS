"""API Security & Network Endpoint Analyzer (M08)."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field, asdict
import json
from pathlib import Path
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen
import xml.etree.ElementTree as ET

from tir_ios.core.exceptions import AcquisitionError, ToolUnavailableError
from tir_ios.core.models import Finding, Severity
from tir_ios.core.rule_registry import RuleRegistry
from tir_ios.modules.api.yaml_loader import load_spec_file


HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
SENSITIVE_RESPONSE_KEYS = {"password", "passwordhash", "secret", "secretkey", "privatekey", "ssn", "stacktrace", "traceback"}
MASS_ASSIGNMENT_KEYS = {"role", "roles", "isadmin", "is_admin", "admin", "balance", "permissions", "privilege"}
BOLA_PATH_PATTERN = re.compile(r"\{(?:id|user_?id|account_?id|order_?id|profile_?id)\}", re.IGNORECASE)


@dataclass
class DiscoveredEndpoint:
    method: str
    path: str
    auth_required: bool
    source: str
    parameters: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AuthorizedTestAccount:
    """Represents a controlled test user/role exclusively authorized for RBAC/BOLA verification."""
    name: str
    role: str
    headers: Dict[str, str]
    owned_record_ids: List[str] = field(default_factory=list)
    allowed_endpoints: List[str] = field(default_factory=list)
    denied_endpoints: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "role": self.role,
            "owned_record_ids": list(self.owned_record_ids),
            "allowed_endpoints": list(self.allowed_endpoints),
            "denied_endpoints": list(self.denied_endpoints),
        }


class APIAnalyzer:
    """
    M08: Imports OpenAPI/Swagger specs & Burp/ZAP/proxy captures, discovers endpoints,
    maps traffic to candidate tests, detects auth/JWT/CORS/BOLA/mass-assignment/rate-limit
    issues, and executes safe authorized multi-role API verification checks.
    """

    def __init__(self, registry: RuleRegistry | None = None):
        self.registry = registry or RuleRegistry.default()
        self.endpoints: List[DiscoveredEndpoint] = []
        self.test_accounts: List[AuthorizedTestAccount] = []
        self.candidate_test_templates: List[Dict[str, Any]] = []
        self.traffic_summary: Dict[str, Any] = {}
        self.executed_active_tests: List[str] = []

    def register_test_account(self, account: AuthorizedTestAccount) -> None:
        self.test_accounts.append(account)

    def analyze_openapi_spec(self, spec_path: Path) -> List[Finding]:
        spec_file = Path(spec_path)
        data = load_spec_file(spec_file)
        findings: List[Finding] = []
        loc_prefix = spec_file.name

        # 1. Server URL transport checks
        servers = data.get("servers", [])
        if isinstance(servers, list):
            for srv in servers:
                url = str(srv.get("url", "")) if isinstance(srv, dict) else ""
                if url.lower().startswith("http://"):
                    findings.append(
                        self.registry.build_finding(
                            rule_id="TIR-IOS-API-002",
                            location=f"{loc_prefix} -> servers",
                            evidence=f"Cleartext HTTP server configured in OpenAPI spec: {url}",
                            title_suffix="(Cleartext Server URL)",
                            severity_override=Severity.HIGH,
                        )
                    )

        # Swagger 2.0 schemes check
        schemes = data.get("schemes", [])
        if isinstance(schemes, list) and "http" in [str(s).lower() for s in schemes]:
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-002",
                    location=f"{loc_prefix} -> schemes",
                    evidence=f"Swagger spec permits cleartext scheme: {schemes}",
                    title_suffix="(HTTP Scheme Permitted)",
                )
            )

        global_security = bool(data.get("security"))
        paths = data.get("paths", {})
        if isinstance(paths, dict):
            for path, path_item in paths.items():
                if not isinstance(path_item, dict):
                    continue

                if any(doc in path.lower() for doc in ("/swagger", "/api-docs", "/openapi")):
                    findings.append(
                        self.registry.build_finding(
                            rule_id="TIR-IOS-API-002",
                            location=f"{loc_prefix} -> {path}",
                            evidence=f"API documentation route '{path}' exposed in specification.",
                            title_suffix="(Exposed API Documentation)",
                        )
                    )

                for method, op in path_item.items():
                    if method.lower() not in HTTP_METHODS or not isinstance(op, dict):
                        continue

                    op_sec = op.get("security")
                    auth_required = bool(op_sec) if op_sec is not None else global_security
                    params = [
                        str(p.get("name", ""))
                        for p in op.get("parameters", [])
                        if isinstance(p, dict)
                    ]
                    self.endpoints.append(
                        DiscoveredEndpoint(
                            method=method.upper(),
                            path=path,
                            auth_required=auth_required,
                            source=f"openapi:{loc_prefix}",
                            parameters=params,
                        )
                    )

                    # Missing auth on non-login/public endpoint
                    is_public_auth_route = any(k in path.lower() for k in ("/login", "/signin", "/register", "/health", "/public"))
                    if not auth_required and not is_public_auth_route:
                        findings.append(
                            self.registry.build_finding(
                                rule_id="TIR-IOS-API-001",
                                location=f"{method.upper()} {path}",
                                evidence=f"Operation '{method.upper()} {path}' declares no security scheme.",
                                title_suffix=f"({method.upper()} {path})",
                            )
                        )

                    # BOLA / IDOR path indicator
                    if BOLA_PATH_PATTERN.search(path):
                        findings.append(
                            self.registry.build_finding(
                                rule_id="TIR-IOS-API-003",
                                location=f"{method.upper()} {path}",
                                evidence=f"Object identifier path parameter detected in '{path}'; verify server-side ownership enforcement (BOLA/IDOR).",
                                title_suffix="(BOLA / IDOR Surface)",
                            )
                        )

                    # Mass assignment & excessive exposure inside inline schema properties
                    req_props, resp_props = self._extract_schema_properties(op)
                    mass_hits = [p for p in req_props if p.lower() in MASS_ASSIGNMENT_KEYS]
                    if mass_hits and method.lower() in {"post", "put", "patch"}:
                        findings.append(
                            self.registry.build_finding(
                                rule_id="TIR-IOS-API-003",
                                location=f"{method.upper()} {path}",
                                evidence=f"Privileged request body properties accepted: {', '.join(sorted(set(mass_hits)))}",
                                title_suffix="(Mass Assignment Indicator)",
                            )
                        )

                    resp_hits = [p for p in resp_props if p.lower() in SENSITIVE_RESPONSE_KEYS]
                    if resp_hits:
                        findings.append(
                            self.registry.build_finding(
                                rule_id="TIR-IOS-API-005",
                                location=f"{method.upper()} {path}",
                                evidence=f"Sensitive response properties declared in schema: {', '.join(sorted(set(resp_hits)))}",
                            )
                        )

        return findings

    def inspect_jwt_token(self, token: str, location: str = "API Authorization Header") -> List[Finding]:
        findings: List[Finding] = []
        parts = token.split(".")
        if len(parts) != 3:
            return findings
        try:
            header = json.loads(self._b64url_decode(parts[0]))
            claims = json.loads(self._b64url_decode(parts[1]))
        except Exception:
            return findings

        alg = str(header.get("alg", ""))
        issues: List[str] = []
        if alg.lower() == "none":
            issues.append("JWT header uses insecure alg='none'")
        if "exp" not in claims:
            issues.append("JWT payload lacks 'exp' expiration claim")

        if issues:
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-004",
                    location=location,
                    evidence="; ".join(issues),
                    title_suffix="(Weak JWT Configuration)",
                    severity_override=Severity.HIGH if "none" in alg.lower() else Severity.MEDIUM,
                )
            )
        return findings

    def inspect_http_exchange(
        self,
        method: str,
        url: str,
        response_status: int,
        response_headers: Dict[str, str],
        response_body: str = "",
    ) -> List[Finding]:
        findings: List[Finding] = []
        headers_lower = {k.lower(): v for k, v in response_headers.items()}

        if headers_lower.get("access-control-allow-origin") == "*":
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-004",
                    location=f"{method.upper()} {url}",
                    evidence="Response sets Access-Control-Allow-Origin: *",
                    title_suffix="(Permissive CORS)",
                )
            )

        if url.lower().startswith("https://") and response_status < 400 and "strict-transport-security" not in headers_lower:
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-004",
                    location=f"{method.upper()} {url}",
                    evidence="HTTPS API response omits Strict-Transport-Security (HSTS) header.",
                    title_suffix="(Missing HSTS Header)",
                    severity_override=Severity.LOW,
                )
            )

        if any(tok in url.lower() for tok in ("/login", "/token", "/auth", "/session", "/profile")) and response_status == 200:
            cache_ctrl = headers_lower.get("cache-control", "").lower()
            if "no-store" not in cache_ctrl:
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-API-004",
                        location=f"{method.upper()} {url}",
                        evidence=f"Sensitive endpoint lacks 'Cache-Control: no-store' (got '{cache_ctrl or 'unset'}').",
                        title_suffix="(Missing Cache-Control: no-store)",
                        severity_override=Severity.LOW,
                    )
                )

        body_lower = response_body.lower()
        if any(marker in body_lower for marker in ("traceback (most recent call last)", "stacktrace", "sqlstate[", "nsinternalinconsistencyexception")):
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-005",
                    location=f"{method.upper()} {url}",
                    evidence=f"Verbose stack trace / internal error returned (HTTP {response_status}).",
                    title_suffix="(Verbose Error Disclosure)",
                )
            )
        return findings

    def inspect_oauth_url(self, auth_url: str, location: str = "OAuth Authorization Flow") -> List[Finding]:
        """Audits OAuth 2.0 mobile authorization URLs for missing PKCE, state CSRF token, or insecure redirects."""
        findings: List[Finding] = []
        parsed = urlparse(auth_url)
        params = {k.lower(): v[0] for k, v in parse_qs(parsed.query).items() if v}
        if not params or ("client_id" not in params and "response_type" not in params):
            return findings

        issues: List[str] = []
        if "state" not in params:
            issues.append("missing 'state' CSRF parameter")
        if "code_challenge" not in params:
            issues.append("missing PKCE 'code_challenge'")
        if params.get("response_type", "").lower() == "token":
            issues.append("uses deprecated implicit grant (response_type=token)")
        redirect_uri = params.get("redirect_uri", "")
        if redirect_uri.lower().startswith("http://"):
            issues.append(f"cleartext HTTP redirect_uri ({redirect_uri})")

        if issues:
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-004",
                    location=location,
                    evidence=f"OAuth authorization URL issues: {'; '.join(issues)}",
                    title_suffix="(OAuth Mobile Security Weakness)",
                )
            )
        return findings

    def inspect_aasa_document(self, domain: str, aasa_payload: Dict[str, Any] | str) -> List[Finding]:
        """Validates Apple App Site Association (AASA) Universal Links path scoping (M11 / P13)."""
        findings: List[Finding] = []
        data = json.loads(aasa_payload) if isinstance(aasa_payload, str) else aasa_payload
        applinks = data.get("applinks", {})
        details = applinks.get("details", []) if isinstance(applinks, dict) else []

        overbroad = False
        for entry in details if isinstance(details, list) else []:
            if not isinstance(entry, dict):
                continue
            paths = entry.get("paths", [])
            if isinstance(paths, list) and any(str(p).strip() in {"*", "/*"} for p in paths):
                overbroad = True
            comps = entry.get("components", [])
            if isinstance(comps, list) and any(isinstance(c, dict) and c.get("/") in {"*", "/*"} for c in comps):
                overbroad = True

        if overbroad:
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-032",
                    location=f"https://{domain}/.well-known/apple-app-site-association",
                    evidence=f"AASA Universal Links for '{domain}' allows unrestricted wildcard path '*' / '/*'.",
                    title_suffix=f"(Wildcard AASA Path for {domain})",
                )
            )
        return findings

    def fetch_and_inspect_aasa(
        self,
        domain: str,
        offline_mode: bool = True,
        requester: Optional[Callable[[str, str, Dict[str, str]], Tuple[int, Dict[str, str], str]]] = None,
    ) -> List[Finding]:
        """Fetches and inspects AASA Universal Links manifest when online mode is enabled."""
        if offline_mode:
            raise ToolUnavailableError("Online AASA validation skipped/blocked in offline mode.")
        send_req = requester or self._default_requester
        url = f"https://{domain}/.well-known/apple-app-site-association"
        status, _, body = send_req("GET", url, {})
        if status >= 400 or not body.strip():
            return [
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-032",
                    location=url,
                    evidence=f"AASA Universal Links manifest unavailable at {url} (HTTP {status}).",
                    title_suffix=f"(Missing AASA for {domain})",
                    severity_override=Severity.LOW,
                )
            ]
        return self.inspect_aasa_document(domain, body)

    def ingest_burp_xml(self, burp_xml_path: Path) -> List[Finding]:
        """
        Parses a Burp Suite XML HTTP history export safely (blocking DTD/XXE) to
        discover endpoints and audit HTTP/CORS/OAuth/error-disclosure weaknesses.
        """
        xml_file = Path(burp_xml_path)
        raw_xml = xml_file.read_text(encoding="utf-8", errors="ignore")
        if re.search(r"<!(?:DOCTYPE|ENTITY)", raw_xml, re.IGNORECASE):
            raise AcquisitionError("Rejected XML file containing DOCTYPE/ENTITY declarations.")

        try:
            root = ET.fromstring(raw_xml)
        except ET.ParseError as exc:
            raise AcquisitionError(f"Invalid Burp XML export '{xml_file.name}': {exc}") from exc

        findings: List[Finding] = []
        observed: List[Dict[str, Any]] = []
        for item in root.findall(".//item"):
            url_str = (item.findtext("url") or "").strip()
            method = (item.findtext("method") or "GET").upper()
            status_text = item.findtext("status") or "200"
            try:
                status_code = int(status_text)
            except ValueError:
                status_code = 200

            parsed = urlparse(url_str)
            host = parsed.hostname or (item.findtext("host") or "")
            path = parsed.path or "/"
            scheme = (parsed.scheme or "https").lower()

            if scheme == "http" and url_str:
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-DAST-021",
                        location=f"{scheme}://{host}{path}",
                        evidence=f"Cleartext HTTP request recorded in Burp export: {method} {scheme}://{host}{path}",
                        title_suffix="(Cleartext HTTP in Burp Capture)",
                        severity_override=Severity.HIGH,
                    )
                )

            req_el = item.find("request")
            req_text = self._decode_burp_payload(req_el)
            req_headers, req_body = self._split_http_headers_body(req_text)
            req_hdr_lower = {k.lower(): v for k, v in req_headers.items()}
            has_auth = "authorization" in req_hdr_lower or "x-api-key" in req_hdr_lower
            params = list(parse_qs(parsed.query).keys())
            if req_body.strip().startswith("{"):
                try:
                    params.extend(str(k) for k in json.loads(req_body).keys())
                except Exception:
                    pass
            if "cookie" in req_hdr_lower:
                params.append("Cookie")

            observed.append(
                {
                    "method": method,
                    "host": host,
                    "path": path,
                    "scheme": scheme,
                    "status_code": status_code,
                    "auth_header_present": str(has_auth).lower(),
                    "parameters": sorted(set(params)),
                    "request_headers": list(req_headers.keys()),
                    "cookies": req_hdr_lower.get("cookie", ""),
                }
            )
            findings.extend(self.inspect_oauth_url(url_str, location=f"Burp Capture -> {host}{path}"))

            resp_el = item.find("response")
            resp_text = self._decode_burp_payload(resp_el)
            resp_headers, resp_body = self._split_http_headers_body(resp_text)
            findings.extend(
                self.inspect_http_exchange(method, f"{scheme}://{host}{path}", status_code, resp_headers, resp_body)
            )

        self.ingest_observed_endpoints(observed)
        self.traffic_summary = self.analyze_traffic_corpus(observed)
        return findings

    def ingest_zap_report(self, zap_path: Path) -> List[Finding]:
        """Safely ingests OWASP ZAP JSON or XXE-protected XML reports and builds candidate API tests."""
        p = Path(zap_path)
        raw = p.read_text(encoding="utf-8", errors="ignore")
        findings: List[Finding] = []
        observed: List[Dict[str, Any]] = []

        if p.suffix.lower() == ".json" or raw.lstrip().startswith("{"):
            data = json.loads(raw)
            sites = data.get("site", [])
            if isinstance(sites, dict):
                sites = [sites]
            for site in sites:
                for alert in site.get("alerts", []):
                    title = str(alert.get("name") or alert.get("alert") or "ZAP Alert")
                    for inst in alert.get("instances", []):
                        uri = str(inst.get("uri") or "")
                        method = str(inst.get("method") or "GET").upper()
                        parsed = urlparse(uri)
                        host = parsed.hostname or ""
                        path = parsed.path or "/"
                        params = list(parse_qs(parsed.query).keys())
                        if inst.get("param"):
                            params.append(str(inst["param"]))
                        observed.append(
                            {
                                "method": method,
                                "host": host,
                                "path": path,
                                "scheme": (parsed.scheme or "https").lower(),
                                "parameters": sorted(set(params)),
                                "auth_header_present": "true",
                            }
                        )
                        if (parsed.scheme or "").lower() == "http" and uri:
                            findings.append(
                                self.registry.build_finding(
                                    rule_id="TIR-IOS-DAST-021",
                                    location=uri,
                                    evidence=f"Cleartext HTTP recorded in ZAP report ({title}): {method} {uri}",
                                    severity_override=Severity.HIGH,
                                )
                            )
                        elif uri:
                            findings.append(
                                self.registry.build_finding(
                                    rule_id="TIR-IOS-API-004",
                                    location=f"{method} {uri}",
                                    evidence=f"OWASP ZAP finding '{title}': {alert.get('desc', '')[:200]}",
                                    title_suffix=f"(ZAP: {title})",
                                )
                            )
        else:
            if re.search(r"<!(?:DOCTYPE|ENTITY)", raw, re.IGNORECASE):
                raise AcquisitionError("Rejected ZAP XML file containing DOCTYPE/ENTITY declarations.")
            try:
                root = ET.fromstring(raw)
            except ET.ParseError as exc:
                raise AcquisitionError(f"Invalid ZAP XML file '{p.name}': {exc}") from exc

            for item in root.findall(".//alertitem"):
                alert_name = (item.findtext("alert") or item.findtext("name") or "ZAP Alert").strip()
                for inst in item.findall(".//instance"):
                    uri = (inst.findtext("uri") or "").strip()
                    method = (inst.findtext("method") or "GET").upper()
                    param = (inst.findtext("param") or "").strip()
                    parsed = urlparse(uri)
                    params = list(parse_qs(parsed.query).keys()) + ([param] if param else [])
                    observed.append(
                        {
                            "method": method,
                            "host": parsed.hostname or "",
                            "path": parsed.path or "/",
                            "scheme": (parsed.scheme or "https").lower(),
                            "parameters": sorted(set(params)),
                            "auth_header_present": "true",
                        }
                    )
                    if (parsed.scheme or "").lower() == "http" and uri:
                        findings.append(
                            self.registry.build_finding(
                                rule_id="TIR-IOS-DAST-021",
                                location=uri,
                                evidence=f"Cleartext HTTP in ZAP XML ({alert_name}): {method} {uri}",
                                severity_override=Severity.HIGH,
                            )
                        )

        if observed:
            self.ingest_observed_endpoints(observed)
            self.traffic_summary = self.analyze_traffic_corpus(observed)
        return findings

    def analyze_traffic_corpus(
        self,
        exchanges: List[Dict[str, Any]],
        app_components: Optional[Dict[str, List[str]]] = None,
    ) -> Dict[str, Any]:
        """
        Deduplicates captured requests, groups API endpoints, extracts parameters/cookies,
        identifies authentication flows, maps traffic to components/MASVS test cases,
        and generates reusable candidate API security test templates (GAP 05).
        """
        deduped: Dict[Tuple[str, str, str, Tuple[str, ...]], Dict[str, Any]] = {}
        groups: Dict[str, List[str]] = {}
        auth_flows: List[str] = []
        tokens_seen: List[str] = []

        for item in exchanges:
            method = str(item.get("method", "GET")).upper()
            host = str(item.get("host", "unknown"))
            path = str(item.get("path", "/"))
            params = sorted(str(p) for p in item.get("parameters", []))
            key = (method, host, path, tuple(params))
            if key in deduped:
                continue

            is_auth = any(tok in path.lower() for tok in ("/login", "/signin", "/token", "/oauth", "/auth", "/refresh", "/logout", "/otp"))
            if is_auth:
                auth_flows.append(f"{method} {host}{path}")
            if item.get("cookies"):
                tokens_seen.append(f"Cookie@{path}")
            if str(item.get("auth_header_present", "")).lower() == "true":
                tokens_seen.append(f"AuthHeader@{path}")

            seg = "/" + (path.lstrip("/").split("/")[0] if path.strip("/") else "")
            groups.setdefault(f"{host}{seg}", []).append(f"{method} {path}")

            mapped_tc = ["TC-IOS-API-001"]
            if is_auth:
                mapped_tc.append("TC-IOS-SESS-001")
            if str(item.get("scheme", "https")).lower() == "https":
                mapped_tc.append("TC-IOS-NET-002")

            deduped[key] = {
                "method": method,
                "host": host,
                "path": path,
                "parameters": params,
                "is_auth_flow": is_auth,
                "mapped_testcases": mapped_tc,
                "component_links": (app_components or {}).get(path, []),
            }

        self.candidate_test_templates = self.generate_candidate_test_templates(list(deduped.values()))
        return {
            "raw_requests": len(exchanges),
            "unique_requests": len(deduped),
            "duplicates_removed": max(0, len(exchanges) - len(deduped)),
            "endpoint_groups": {k: sorted(set(v)) for k, v in groups.items()},
            "auth_flows": sorted(set(auth_flows)),
            "token_and_cookie_indicators": sorted(set(tokens_seen)),
            "candidate_test_templates_count": len(self.candidate_test_templates),
            "candidate_test_templates": self.candidate_test_templates,
        }

    @staticmethod
    def compare_http_exchanges(req_a: Dict[str, Any], req_b: Dict[str, Any]) -> Dict[str, Any]:
        """Compares two HTTP request/response records to identify auth or response differential leakage."""
        body_a = str(req_a.get("body", ""))
        body_b = str(req_b.get("body", ""))
        hdrs_a = set(k.lower() for k in (req_a.get("headers") or {}).keys())
        hdrs_b = set(k.lower() for k in (req_b.get("headers") or {}).keys())
        return {
            "status_a": req_a.get("status"),
            "status_b": req_b.get("status"),
            "status_changed": req_a.get("status") != req_b.get("status"),
            "body_length_delta": len(body_b) - len(body_a),
            "identical_response_body": body_a == body_b,
            "headers_only_in_a": sorted(hdrs_a - hdrs_b),
            "headers_only_in_b": sorted(hdrs_b - hdrs_a),
        }

    def generate_candidate_test_templates(
        self, unique_requests: Optional[List[Dict[str, Any]]] = None
    ) -> List[Dict[str, Any]]:
        """Generates reusable API security test templates directly from discovered endpoints/traffic."""
        templates: List[Dict[str, Any]] = []
        source_items = unique_requests if unique_requests is not None else [
            {"method": ep.method, "path": ep.path, "parameters": ep.parameters, "is_auth_flow": any(t in ep.path.lower() for t in ("/login", "/token", "/auth", "/logout"))}
            for ep in self.endpoints
        ]
        seen: Set[Tuple[str, str, str]] = set()
        for item in source_items:
            method = item["method"]
            path = item["path"]
            base_checks = [("unauthenticated_baseline", method, "Verify 401/403 when Authorization/Cookie headers are stripped.")]
            if re.search(r"\{[^}]+\}|/\d+(?:/|$)", path) or any("id" in p.lower() for p in item.get("parameters", [])):
                base_checks.append(("bola_idor_swap", method, "Swap object identifier against a second authorized test account record."))
            if item.get("is_auth_flow"):
                base_checks.append(("rate_limit_check", method, "Send bounded threshold requests to confirm HTTP 429 or throttling headers."))
                base_checks.append(("session_logout_replay", "GET", "Replay captured token after logout against protected endpoint."))
            if method in {"POST", "PUT", "PATCH"}:
                base_checks.append(("mass_assignment_probe", method, "Submit restricted fields (e.g., role/is_admin) on authorized test payload."))
            base_checks.append(("http_method_audit", "OPTIONS", "Verify unexpected PUT/DELETE/TRACE verbs are rejected with 405."))

            for test_kind, test_method, assertion in base_checks:
                key = (test_kind, test_method, path)
                if key in seen:
                    continue
                seen.add(key)
                templates.append(
                    {
                        "template_id": f"TPL-{test_kind.upper()}-{len(templates)+1:03d}",
                        "test_type": test_kind,
                        "method": test_method,
                        "path": path,
                        "parameters": item.get("parameters", []),
                        "expected_assertion": assertion,
                        "requires_authorized_test_account": test_kind in {"bola_idor_swap", "mass_assignment_probe", "session_logout_replay"},
                    }
                )
        return templates

    def run_input_validation_checks(
        self,
        base_url: str,
        endpoint_path: str,
        auth_headers: Optional[Dict[str, str]] = None,
        requester: Optional[Callable[[str, str, Dict[str, str]], Tuple[int, Dict[str, str], str]]] = None,
    ) -> List[Finding]:
        """
        Executes safe boundary/malformed-input validation probes (P08/P09) against an
        authorized endpoint to detect unhandled 500 errors or stack-trace leakage.
        """
        send_req = requester or self._default_requester
        findings: List[Finding] = []
        probe_urls = [
            f"{base_url.rstrip('/')}/{endpoint_path.lstrip('/')}?id=-1",
            f"{base_url.rstrip('/')}/{endpoint_path.lstrip('/')}?limit=999999999",
        ]
        headers = dict(auth_headers or {})
        for url in probe_urls:
            try:
                status, resp_hdrs, body = send_req("GET", url, headers)
            except Exception:
                continue
            if status >= 500:
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-API-005",
                        location=f"GET {url}",
                        evidence=f"Boundary probe triggered unhandled HTTP {status} server error.",
                        title_suffix="(Unhandled Error on Boundary Input)",
                        validation_status="Confirmed",
                        confidence="High",
                    )
                )
            findings.extend(self.inspect_http_exchange("GET", url, status, resp_hdrs, body))
        return findings

    @staticmethod
    def _decode_burp_payload(el: Optional[ET.Element]) -> str:
        if el is None or not el.text:
            return ""
        if el.attrib.get("base64", "").lower() == "true":
            try:
                return base64.b64decode(el.text.strip()).decode("utf-8", errors="ignore")
            except Exception:
                return ""
        return el.text

    @staticmethod
    def _split_http_headers_body(raw_http: str) -> Tuple[Dict[str, str], str]:
        parts = re.split(r"\r?\n\r?\n", raw_http, maxsplit=1)
        header_block = parts[0] if parts else ""
        body = parts[1] if len(parts) > 1 else ""
        headers: Dict[str, str] = {}
        for line in header_block.splitlines()[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip()] = v.strip()
        return headers, body

    def ingest_observed_endpoints(self, observed: List[Dict[str, Any]]) -> None:
        """Imports endpoints discovered during proxy traffic capture."""
        existing = {(ep.method, ep.path) for ep in self.endpoints}
        for item in observed:
            method = str(item.get("method", "GET")).upper()
            path = str(item.get("path", "/"))
            raw_p = item.get("parameters", [])
            if isinstance(raw_p, str):
                params = [s.strip() for s in raw_p.split(",") if s.strip()]
            else:
                params = [str(p) for p in raw_p]
            if (method, path) not in existing:
                existing.add((method, path))
                self.endpoints.append(
                    DiscoveredEndpoint(
                        method=method,
                        path=path,
                        auth_required=str(item.get("auth_header_present", "true")).lower() == "true",
                        source=f"proxy:{item.get('host', 'unknown')}",
                        parameters=params,
                    )
                )

    def run_bola_check(
        self,
        base_url: str,
        endpoint_template: str,
        test_record_id: str,
        owner_headers: Dict[str, str],
        other_user_headers: Dict[str, str],
        method: str = "GET",
        requester: Optional[Callable[[str, str, Dict[str, str]], Tuple[int, Dict[str, str], str]]] = None,
    ) -> List[Finding]:
        """
        Tests object-level authorization (BOLA/IDOR) strictly using explicitly provided
        authorized test accounts and a controlled test_record_id.
        """
        send_req = requester or self._default_requester
        resolved_path = re.sub(r"\{[^}]+\}", str(test_record_id), endpoint_template)
        full_url = f"{base_url.rstrip('/')}/{resolved_path.lstrip('/')}"
        findings: List[Finding] = []

        owner_status, _, owner_body = send_req(method.upper(), full_url, owner_headers)
        if owner_status not in (200, 201):
            return findings

        other_status, _, other_body = send_req(method.upper(), full_url, other_user_headers)
        if other_status in (200, 201) and other_body.strip():
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-003",
                    location=f"{method.upper()} {full_url}",
                    evidence=(
                        f"Cross-account access succeeded for controlled test record '{test_record_id}': "
                        f"owner HTTP {owner_status}, secondary test account HTTP {other_status}."
                    ),
                    title_suffix="(Confirmed BOLA / IDOR)",
                    severity_override=Severity.HIGH,
                    validation_status="Confirmed",
                    confidence="High",
                )
            )
        return findings

    def run_authorized_checks(
        self,
        base_url: str,
        endpoints: Optional[List[DiscoveredEndpoint]] = None,
        requester: Optional[Callable[[str, str, Dict[str, str]], Tuple[int, Dict[str, str], str]]] = None,
    ) -> List[Finding]:
        """
        Executes safe, authorized unauthenticated-baseline checks against explicitly provided
        test endpoints (never probing third-party or unauthorized data).
        """
        findings: List[Finding] = []
        targets = endpoints if endpoints is not None else self.endpoints
        send_req = requester or self._default_requester

        for ep in targets:
            if "{" in ep.path:
                continue  # Do not guess arbitrary object IDs without explicit test records
            full_url = f"{base_url.rstrip('/')}/{ep.path.lstrip('/')}"
            try:
                status, headers, body = send_req(ep.method, full_url, {})
            except Exception:
                continue

            if ep.auth_required and status in (200, 201, 204):
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-API-001",
                        location=f"{ep.method} {full_url}",
                        evidence=f"Endpoint marked authenticated returned HTTP {status} without credentials.",
                        title_suffix="(Unauthenticated Access Confirmed)",
                        validation_status="Confirmed",
                        confidence="High",
                    )
                )
            findings.extend(self.inspect_http_exchange(ep.method, full_url, status, headers, body))

        self.executed_active_tests.append("unauthenticated_baseline")
        return findings

    def run_role_authorization_matrix(
        self,
        base_url: str,
        requester: Optional[Callable[[str, str, Dict[str, str]], Tuple[int, Dict[str, str], str]]] = None,
    ) -> List[Finding]:
        """
        GAP 04: Compares permitted vs denied operations across explicitly registered
        authorized test roles and controlled test record IDs only.
        """
        findings: List[Finding] = []
        if not self.test_accounts:
            return findings
        send_req = requester or self._default_requester
        self.executed_active_tests.append("role_authorization_matrix")

        for acct in self.test_accounts:
            for ep_path in acct.denied_endpoints:
                full_url = f"{base_url.rstrip('/')}/{ep_path.lstrip('/')}"
                try:
                    status, _, _ = send_req("GET", full_url, acct.headers)
                except Exception:
                    continue
                if status in (200, 201, 204):
                    findings.append(
                        self.registry.build_finding(
                            rule_id="TIR-IOS-API-003",
                            location=f"GET {full_url}",
                            evidence=(
                                f"Role '{acct.role}' ({acct.name}) accessed restricted endpoint {ep_path} "
                                f"with HTTP {status} (expected 401/403)."
                            ),
                            title_suffix=f"(Broken Function Level Auth - {acct.role})",
                            severity_override=Severity.HIGH,
                            validation_status="Confirmed",
                            confidence="High",
                        )
                    )

        # Controlled BOLA check across two distinct test accounts with explicit owned_record_ids
        if len(self.test_accounts) >= 2:
            primary = self.test_accounts[0]
            secondary = self.test_accounts[1]
            for ep in self.endpoints:
                if BOLA_PATH_PATTERN.search(ep.path):
                    for rec_id in primary.owned_record_ids:
                        findings.extend(
                            self.run_bola_check(
                                base_url=base_url,
                                endpoint_template=ep.path,
                                test_record_id=rec_id,
                                owner_headers=primary.headers,
                                other_user_headers=secondary.headers,
                                method=ep.method,
                                requester=send_req,
                            )
                        )
        return findings

    def run_http_method_checks(
        self,
        base_url: str,
        endpoint_path: str,
        auth_headers: Optional[Dict[str, str]] = None,
        disallowed_methods: Tuple[str, ...] = ("TRACE", "PUT", "DELETE"),
        requester: Optional[Callable[[str, str, Dict[str, str]], Tuple[int, Dict[str, str], str]]] = None,
    ) -> List[Finding]:
        """Audits whether unexpected HTTP methods are enabled on an authorized endpoint."""
        send_req = requester or self._default_requester
        full_url = f"{base_url.rstrip('/')}/{endpoint_path.lstrip('/')}"
        headers = dict(auth_headers or {})
        findings: List[Finding] = []
        self.executed_active_tests.append("http_method_audit")
        for verb in disallowed_methods:
            try:
                status, _, _ = send_req(verb, full_url, headers)
            except Exception:
                continue
            if status in (200, 201, 204):
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-API-004",
                        location=f"{verb} {full_url}",
                        evidence=f"Unexpected HTTP verb {verb} returned HTTP {status} instead of 405 Method Not Allowed.",
                        title_suffix=f"(Permitted HTTP {verb})",
                        validation_status="Confirmed",
                        confidence="High",
                    )
                )
        return findings

    def run_mass_assignment_check(
        self,
        base_url: str,
        endpoint_path: str,
        auth_headers: Optional[Dict[str, str]] = None,
        sensitive_fields: Tuple[str, ...] = ("role", "is_admin", "balance"),
        method: str = "PATCH",
        requester: Optional[Callable[[str, str, Dict[str, str]], Tuple[int, Dict[str, str], str]]] = None,
    ) -> List[Finding]:
        """Tests mass assignment strictly against an explicitly authorized test record endpoint."""
        send_req = requester or self._default_requester
        full_url = f"{base_url.rstrip('/')}/{endpoint_path.lstrip('/')}"
        findings: List[Finding] = []
        self.executed_active_tests.append("mass_assignment")
        headers = {**dict(auth_headers or {}), "X-TIRiOS-Probe-Fields": ",".join(sensitive_fields)}
        try:
            status, _, body = send_req(method.upper(), full_url, headers)
        except Exception:
            return findings
        lower_body = body.lower()
        reflected = [f for f in sensitive_fields if f'"{f.lower()}"' in lower_body]
        if status in (200, 201) and reflected:
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-003",
                    location=f"{method.upper()} {full_url}",
                    evidence=f"Server accepted {method.upper()} mass-assignment probe and reflected privileged field(s): {', '.join(reflected)}.",
                    title_suffix="(Confirmed Mass Assignment)",
                    severity_override=Severity.HIGH,
                    validation_status="Confirmed",
                    confidence="High",
                )
            )
        return findings

    def run_rate_limit_check(
        self,
        base_url: str,
        endpoint_path: str,
        auth_headers: Optional[Dict[str, str]] = None,
        attempts: int = 5,
        requester: Optional[Callable[[str, str, Dict[str, str]], Tuple[int, Dict[str, str], str]]] = None,
    ) -> List[Finding]:
        """Executes a bounded rate-limit verification on an authorized authentication/API test route."""
        send_req = requester or self._default_requester
        full_url = f"{base_url.rstrip('/')}/{endpoint_path.lstrip('/')}"
        headers = dict(auth_headers or {})
        self.executed_active_tests.append("rate_limit_check")
        saw_throttle = False
        statuses: List[int] = []
        for _ in range(min(max(attempts, 1), 10)):
            try:
                status, resp_hdrs, _ = send_req("POST", full_url, headers)
            except Exception:
                continue
            statuses.append(status)
            hdrs_l = {k.lower() for k in resp_hdrs.keys()}
            if status == 429 or any(h in hdrs_l for h in ("x-ratelimit-limit", "ratelimit-limit", "retry-after")):
                saw_throttle = True
                break

        if statuses and not saw_throttle:
            return [
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-004",
                    location=f"POST {full_url}",
                    evidence=f"Sent {len(statuses)} consecutive test requests without HTTP 429 or rate-limit headers (statuses={statuses}).",
                    title_suffix="(Missing Active Rate Limiting)",
                    validation_status="Confirmed",
                    confidence="High",
                )
            ]
        return []

    def compare_api_specs(self, v1_spec_path: Path, v2_spec_path: Path) -> Dict[str, Any]:
        """Compares two OpenAPI/Swagger specifications across routes and authentication posture."""
        def _collect(p: Path) -> Dict[str, bool]:
            data = load_spec_file(Path(p))
            global_sec = bool(data.get("security"))
            routes: Dict[str, bool] = {}
            for path_key, path_item in (data.get("paths") or {}).items():
                if not isinstance(path_item, dict):
                    continue
                for method_key, op in path_item.items():
                    if method_key.lower() in HTTP_METHODS and isinstance(op, dict):
                        op_sec = op.get("security")
                        is_auth = global_sec if op_sec is None else bool(op_sec)
                        routes[f"{method_key.upper()} {path_key}"] = is_auth
            return routes

        r1 = _collect(v1_spec_path)
        r2 = _collect(v2_spec_path)
        auth_regressions = [
            ep for ep in sorted(set(r1) & set(r2)) if r1[ep] and not r2[ep]
        ]
        return {
            "v1_endpoints": len(r1),
            "v2_endpoints": len(r2),
            "added_endpoints": sorted(set(r2) - set(r1)),
            "removed_endpoints": sorted(set(r1) - set(r2)),
            "auth_requirement_regressions": auth_regressions,
        }

    @staticmethod
    def _default_requester(method: str, url: str, headers: Dict[str, str]) -> Tuple[int, Dict[str, str], str]:
        req = Request(url, method=method.upper(), headers=headers)
        try:
            with urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read(8192).decode("utf-8", errors="ignore")
        except HTTPError as err:
            return err.code, dict(err.headers or {}), err.read(4096).decode("utf-8", errors="ignore")
        except URLError as err:
            raise ConnectionError(str(err)) from err

    @staticmethod
    def _b64url_decode(segment: str) -> bytes:
        padded = segment + "=" * (-len(segment) % 4)
        return base64.urlsafe_b64decode(padded.encode("ascii"))

    @staticmethod
    def _extract_schema_properties(op: Dict[str, Any]) -> Tuple[List[str], List[str]]:
        req_props: List[str] = []
        resp_props: List[str] = []
        req_body = op.get("requestBody", {})
        if isinstance(req_body, dict):
            for media in (req_body.get("content") or {}).values():
                if isinstance(media, dict):
                    schema = media.get("schema", {})
                    if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                        req_props.extend(schema["properties"].keys())

        for resp in (op.get("responses") or {}).values():
            if isinstance(resp, dict):
                for media in (resp.get("content") or {}).values():
                    if isinstance(media, dict):
                        schema = media.get("schema", {})
                        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                            resp_props.extend(schema["properties"].keys())
        return req_props, resp_props
