"""API Security & Network Endpoint Analyzer (M08)."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from difflib import SequenceMatcher
import json
from pathlib import Path
import re
import socket
import ssl
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen
try:
    import defusedxml.ElementTree as ET
except ImportError:
    import xml.etree.ElementTree as ET

from tir_ios.core.exceptions import AcquisitionError, ToolUnavailableError
from tir_ios.core.models import Finding, Severity
from tir_ios.core.rule_registry import RuleRegistry
from tir_ios.modules.api.yaml_loader import load_spec_file


HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
SENSITIVE_RESPONSE_KEYS = {
    "password",
    "passwordhash",
    "passwd",
    "pwd",
    "secret",
    "secretkey",
    "privatekey",
    "ssn",
    "stacktrace",
    "traceback",
    "otp",
}
SENSITIVE_JWT_CLAIM_KEYS = {"password", "passwd", "pwd", "secret", "private_key", "api_key", "otp", "pin", "ssn"}
PII_JWT_CLAIM_KEYS = {"email", "phone", "phone_no", "phone_number", "mobile", "dob", "pan", "aadhaar", "address"}
MASS_ASSIGNMENT_KEYS = {"role", "roles", "isadmin", "is_admin", "admin", "balance", "permissions", "privilege"}
BUSINESS_LOGIC_TAMPER_KEYS = {
    "product_id",
    "variant_id",
    "sku",
    "item_id",
    "quantity",
    "qty",
    "price",
    "amount",
    "discount",
    "coupon",
    "total",
    "subtotal",
    "address_id",
    "save_as",
    "currency",
}
BOLA_PATH_PATTERN = re.compile(r"\{(?:id|user_?id|account_?id|order_?id|profile_?id)\}", re.IGNORECASE)
JWT_TOKEN_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-])")
AWS_ARN_RE = re.compile(r"\barn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{0,12}:[^\s\"'<>]{2,120}", re.IGNORECASE)
CLOUD_DISCLOSURE_HEADER_PREFIXES = ("x-amz-meta-", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")
APPLE_SYSTEM_HOST_SUFFIXES = (".apple.com", ".icloud.com", ".mzstatic.com", ".push.apple.com")
SENSITIVE_CACHE_ROUTE_TOKENS = (
    "/login",
    "/token",
    "/auth",
    "/session",
    "/profile",
    "/otp",
    "/verify",
    "/order",
    "/cart",
    "/checkout",
    "/address",
    "/user",
    "/account",
    "/payment",
)
RATE_LIMIT_ROUTE_TOKENS = ("/login", "/signin", "/token", "/otp", "/verify", "/auth")
AUTH_PLAINTEXT_BODY_RE = re.compile(
    r'(?i)(?:"|\b)(password|passwd|pwd|otp|pin|cvv|card_number)["\']?\s*[:=]\s*["\']?([^"\'\s&,}{]{2,64})'
)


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
    in_scope_authorized: bool = True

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

    def __init__(
        self,
        registry: RuleRegistry | None = None,
        allowed_scope_hosts: Optional[List[str]] = None,
    ):
        self.registry = registry or RuleRegistry.default()
        self.endpoints: List[DiscoveredEndpoint] = []
        self.test_accounts: List[AuthorizedTestAccount] = []
        self.candidate_test_templates: List[Dict[str, Any]] = []
        self.traffic_summary: Dict[str, Any] = {}
        self.executed_active_tests: List[str] = []
        self.allowed_scope_hosts: Set[str] = {h.strip().lower() for h in (allowed_scope_hosts or []) if h and h.strip()}
        self.active_request_log: List[Dict[str, Any]] = []
        self.observed_attestation_routes: Set[str] = set()
        self.pii_flow_map: List[Dict[str, Any]] = []

    @staticmethod
    def _parse_safe_xml(raw_xml: str, source_name: str = "XML"):
        if re.search(r"<!(?:DOCTYPE|ENTITY)", raw_xml, re.IGNORECASE):
            raise AcquisitionError(f"Rejected {source_name} file containing DOCTYPE/ENTITY declarations.")
        try:
            return ET.fromstring(raw_xml)
        except Exception as exc:
            raise AcquisitionError(f"Invalid XML export '{source_name}': {exc}") from exc

    def _send_audited_request(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        requester: Optional[Callable[[str, str, Dict[str, str]], Tuple[int, Dict[str, str], str]]] = None,
        purpose: str = "active_check",
    ) -> Tuple[int, Dict[str, str], str]:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if self.allowed_scope_hosts and host not in self.allowed_scope_hosts:
            raise AcquisitionError(
                f"Blocked out-of-scope active request to host '{host}' (allowed scope: {sorted(self.allowed_scope_hosts)})."
            )
        if len(self.active_request_log) >= 200:
            raise AcquisitionError("Active testing request guardrail cap reached (max 200 requests per session).")
        if requester is None:
            time.sleep(0.05)  # Gentle rate cap for live endpoints
        send_req = requester or self._default_requester
        status, resp_hdrs, body = send_req(method.upper(), url, headers)
        self.active_request_log.append(
            {
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "method": method.upper(),
                "url": url,
                "status": int(status),
                "purpose": purpose,
            }
        )
        return status, resp_hdrs, body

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

                    # Mass assignment, business logic tampering & excessive exposure inside inline schema properties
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
                    biz_hits = [p for p in req_props if p.lower() in BUSINESS_LOGIC_TAMPER_KEYS]
                    if biz_hits and method.lower() in {"post", "put", "patch"}:
                        findings.append(
                            self.registry.build_finding(
                                rule_id="TIR-IOS-API-003",
                                location=f"{method.upper()} {path}",
                                evidence=f"Client-controllable commerce/workflow fields accepted ({', '.join(sorted(set(biz_hits)))}); verify server-side price/SKU enforcement.",
                                title_suffix="(Business Logic / Pricing Tampering Surface)",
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

        if isinstance(claims, dict):
            secret_keys = sorted(k for k in claims.keys() if str(k).lower() in SENSITIVE_JWT_CLAIM_KEYS and claims.get(k) not in (None, ""))
            pii_keys = sorted(k for k in claims.keys() if str(k).lower() in PII_JWT_CLAIM_KEYS and claims.get(k) not in (None, ""))
            exposed_claims = secret_keys + pii_keys
            if exposed_claims:
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-API-005",
                        location=location,
                        evidence=(
                            "Decoded Base64 JWT payload contains sensitive unencrypted claim(s): "
                            f"{', '.join(exposed_claims)}."
                        ),
                        title_suffix="(Sensitive Data in JWT Payload)",
                        severity_override=Severity.HIGH if secret_keys else Severity.MEDIUM,
                    )
                )
        return findings

    def extract_and_inspect_jwts(
        self,
        text: str,
        location: str,
        seen_tokens: Optional[Set[Tuple[str, str]]] = None,
    ) -> List[Finding]:
        """Extracts Bearer/JSON JWT tokens from HTTP payloads/headers and inspects each unique token."""
        if not text:
            return []
        findings: List[Finding] = []
        tracker = seen_tokens if seen_tokens is not None else set()
        for match in JWT_TOKEN_RE.finditer(text):
            tok = match.group(0)
            key = (location, tok[:32])
            if key in tracker:
                continue
            tracker.add(key)
            findings.extend(self.inspect_jwt_token(tok, location=location))
        return findings

    @staticmethod
    def _mask_token(val: str) -> str:
        s = str(val or "")
        if len(s) <= 8:
            return s[:2] + "****"
        return f"{s[:4]}...{s[-4:]}"

    @staticmethod
    def _find_sensitive_json_keys(payload_text: str) -> List[str]:
        stripped = (payload_text or "").strip()
        if not stripped or not stripped.startswith(("{", "[")):
            return []
        try:
            obj = json.loads(stripped)
        except Exception:
            return []

        found: Set[str] = set()

        def _walk(node: Any, depth: int = 0) -> None:
            if depth > 4:
                return
            if isinstance(node, dict):
                for k, v in node.items():
                    kl = str(k).lower()
                    if kl in SENSITIVE_RESPONSE_KEYS and v not in (None, "", False):
                        found.add(str(k))
                    _walk(v, depth + 1)
            elif isinstance(node, list):
                for item in node[:10]:
                    _walk(item, depth + 1)

        _walk(obj)
        return sorted(found)

    def inspect_http_exchange(
        self,
        method: str,
        url: str,
        response_status: int,
        response_headers: Dict[str, str],
        response_body: str = "",
        request_headers: Optional[Dict[str, str]] = None,
        request_body: str = "",
    ) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{method.upper()} {url}"
        headers_lower = {k.lower(): str(v) for k, v in response_headers.items()}
        req_headers_lower = {k.lower(): str(v) for k, v in (request_headers or {}).items()}
        parsed = urlparse(url)
        path = parsed.path or "/"
        path_lower = path.lower()

        if headers_lower.get("access-control-allow-origin") == "*":
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-004",
                    location=loc,
                    evidence="Response sets Access-Control-Allow-Origin: *",
                    title_suffix="(Permissive CORS)",
                )
            )

        if url.lower().startswith("https://") and response_status < 400 and "strict-transport-security" not in headers_lower:
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-004",
                    location=loc,
                    evidence="HTTPS API response omits Strict-Transport-Security (HSTS) header.",
                    title_suffix="(Missing HSTS Header)",
                    severity_override=Severity.LOW,
                )
            )

        if any(tok in path_lower for tok in SENSITIVE_CACHE_ROUTE_TOKENS) and response_status == 200:
            cache_ctrl = headers_lower.get("cache-control", "").lower()
            if "no-store" not in cache_ctrl:
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-API-004",
                        location=loc,
                        evidence=f"Sensitive endpoint lacks 'Cache-Control: no-store' (got '{cache_ctrl or 'unset'}').",
                        title_suffix="(Missing Cache-Control: no-store)",
                        severity_override=Severity.LOW,
                    )
                )

        if any(tok in path_lower for tok in RATE_LIMIT_ROUTE_TOKENS) and response_status in (200, 401, 403):
            rate_headers = {"x-ratelimit-limit", "ratelimit-limit", "retry-after", "x-rate-limit-limit"}
            if not rate_headers.intersection(headers_lower.keys()):
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-API-004",
                        location=loc,
                        evidence=f"Auth endpoint '{path}' responded HTTP {response_status} without standard rate-limit headers.",
                        title_suffix="(Missing Rate-Limit Headers)",
                    )
                )

        set_cookie = headers_lower.get("set-cookie", "")
        if set_cookie and url.lower().startswith("https://"):
            sc_l = set_cookie.lower()
            if "httponly" not in sc_l or "secure" not in sc_l:
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-API-004",
                        location=loc,
                        evidence=f"Set-Cookie header missing HttpOnly or Secure attribute: {set_cookie[:80]}",
                        title_suffix="(Insecure Cookie Attributes)",
                        severity_override=Severity.LOW,
                    )
                )

        body_lower = (response_body or "").lower()
        if any(marker in body_lower for marker in ("traceback (most recent call last)", "stacktrace", "sqlstate[", "nsinternalinconsistencyexception")):
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-005",
                    location=loc,
                    evidence=f"Verbose stack trace / internal error returned (HTTP {response_status}).",
                    title_suffix="(Verbose Error Disclosure)",
                )
            )

        # Cloud / build metadata header & ARN disclosure (e.g., AWS CodeBuild, Server banners, HTML error pages on API routes)
        cloud_hdrs = [
            f"{hk}: {hv[:60]}"
            for hk, hv in headers_lower.items()
            if hk.startswith(CLOUD_DISCLOSURE_HEADER_PREFIXES)
            or (hk == "server" and "/" in hv)
            or AWS_ARN_RE.search(hv)
        ]
        arn_matches = AWS_ARN_RE.findall(response_body or "")
        is_html_api_error = (
            response_status >= 400
            and "/api" in path_lower
            and ("text/html" in headers_lower.get("content-type", "").lower() or "<html" in body_lower[:256])
        )
        if cloud_hdrs or arn_matches or is_html_api_error:
            ev_parts: List[str] = []
            if cloud_hdrs:
                ev_parts.append(f"Infrastructure headers: {'; '.join(cloud_hdrs[:4])}")
            if arn_matches:
                ev_parts.append(f"AWS ARN disclosed: {arn_matches[0]}")
            if is_html_api_error:
                ev_parts.append(f"API endpoint returned HTML error page on HTTP {response_status}")
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-005",
                    location=loc,
                    evidence="; ".join(ev_parts),
                    title_suffix="(Cloud / Infrastructure Metadata Disclosure)",
                    severity_override=Severity.LOW,
                )
            )

        # Sensitive credential/OTP fields returned inside API response body
        sens_resp = self._find_sensitive_json_keys(response_body)
        if sens_resp:
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-005",
                    location=loc,
                    evidence=f"API response JSON exposes sensitive key(s): {', '.join(sens_resp)}.",
                    title_suffix="(Sensitive Credential / OTP in Response)",
                    severity_override=Severity.HIGH if any(k in {"password", "passwd", "pwd", "secret", "privatekey", "secretkey"} for k in sens_resp) else Severity.MEDIUM,
                )
            )

        # Plaintext credentials/OTP sent in HTTP request body over cleartext HTTP
        if request_body and url.lower().startswith("http://"):
            cred_keys = sorted({m.group(1).lower() for m in AUTH_PLAINTEXT_BODY_RE.finditer(request_body)})
            if cred_keys:
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-DAST-021",
                        location=loc,
                        evidence=f"Credentials/OTP field(s) ({', '.join(cred_keys)}) transmitted in cleartext HTTP request body.",
                        title_suffix="(Plaintext Credential / OTP Over HTTP)",
                        severity_override=Severity.HIGH,
                    )
                )

        # Firebase X-Goog-Api-Key / Firebase Web Config exposure in traffic
        goog_key = req_headers_lower.get("x-goog-api-key") or headers_lower.get("x-goog-api-key")
        if goog_key or "firebaseinstallations.googleapis.com" in url.lower() or "identitytoolkit.googleapis.com" in url.lower():
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-005",
                    location=loc,
                    evidence=(
                        f"Firebase/Google API traffic observed ({f'X-Goog-Api-Key={self._mask_token(goog_key)}' if goog_key else path}); "
                        "verify Bundle ID restriction, App Check, and Firestore/RTDB security rules."
                    ),
                    title_suffix="(Firebase API Key / Config Exposure in Traffic)",
                    severity_override=Severity.LOW,
                )
            )

        # Record client routes actually sending App Attest / DeviceCheck headers
        if any(h in req_headers_lower for h in ("x-apple-app-attest", "x-devicecheck-token", "x-app-assertion")):
            self.observed_attestation_routes.add(path.lower())

        # GraphQL introspection / schema exposure detection
        if "graphql" in path_lower and ("__schema" in (response_body or "") or "__type" in (response_body or "")):
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-002",
                    location=loc,
                    evidence="GraphQL introspection schema metadata (`__schema` / `__type`) returned in HTTP response.",
                    title_suffix="(GraphQL Introspection Enabled)",
                    severity_override=Severity.MEDIUM,
                )
            )

        # PII-to-third-party tracker egress mapping (DPDP / GDPR evidence)
        host_l = (urlparse(url).hostname or "").lower()
        tracker_domains = ("mixpanel.", "appsflyer.", "amplitude.", "segment.", "branch.io", "facebook.", "doubleclick.", "google-analytics.", "clevertap.", "moengage.")
        if any(td in host_l for td in tracker_domains):
            pii_markers = ("email", "phone", "mobile", "idfa", "advertising_id", "device_id", "udid", "pan", "aadhaar", "latitude", "longitude")
            req_blob = f"{urlparse(url).query} {request_body or ''}".lower()
            found_pii = sorted({pm for pm in pii_markers if re.search(rf"\b{pm}\b", req_blob)})
            if found_pii:
                self.pii_flow_map.append({"destination_host": host_l, "path": path, "pii_fields": found_pii})
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-PRIV-002",
                        location=f"Tracker Egress -> {host_l}{path}",
                        evidence=f"PII field(s) ({', '.join(found_pii)}) sent to third-party analytics/ad domain '{host_l}'.",
                        title_suffix="(PII Shared With Tracker SDK)",
                        severity_override=Severity.MEDIUM,
                    )
                )

        # Response-to-request mass-assignment / privilege-echo candidate discovery
        if response_body and response_status in (200, 201) and response_body.lstrip().startswith("{"):
            try:
                resp_obj = json.loads(response_body)
                if isinstance(resp_obj, dict):
                    echo_keys = sorted(k for k in resp_obj.keys() if str(k).lower() in MASS_ASSIGNMENT_KEYS)
                    if echo_keys:
                        self.candidate_test_templates.append(
                            {
                                "template_id": f"TPL-ECHO-MASS-ASSIGN-{len(self.candidate_test_templates)+1:03d}",
                                "test_type": "mass_assignment_probe",
                                "method": "PATCH",
                                "path": path,
                                "parameters": echo_keys,
                                "expected_assertion": f"Attempt modifying echoed privileged field(s): {', '.join(echo_keys)}.",
                                "requires_authorized_test_account": True,
                            }
                        )
            except Exception:
                pass

        # Automatic JWT inspection across request headers/body and response headers/body
        jwt_seen: Set[Tuple[str, str]] = set()
        for src_label, blob in (
            (f"{loc} [Request Headers]", "\n".join(f"{k}: {v}" for k, v in req_headers_lower.items())),
            (f"{loc} [Request Body]", request_body or ""),
            (f"{loc} [Response Headers]", "\n".join(f"{k}: {v}" for k, v in headers_lower.items())),
            (f"{loc} [Response Body]", response_body or ""),
        ):
            findings.extend(self.extract_and_inspect_jwts(blob, location=src_label, seen_tokens=jwt_seen))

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
        url = f"https://{domain}/.well-known/apple-app-site-association"
        status, _, body = self._send_audited_request("GET", url, {}, requester=requester, purpose="aasa_validation")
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

    def ingest_burp_xml(
        self,
        burp_xml_path: Path,
        app_pinned_domains: Optional[Set[str]] = None,
    ) -> List[Finding]:
        """
        Parses a Burp Suite XML HTTP history export safely (blocking DTD/XXE) to
        discover endpoints and audit HTTP/CORS/OAuth/JWT/cloud-header/SSL-pinning weaknesses.
        """
        xml_file = Path(burp_xml_path)
        raw_xml = xml_file.read_text(encoding="utf-8", errors="ignore")
        root = self._parse_safe_xml(raw_xml, source_name=xml_file.name)

        findings: List[Finding] = []
        observed: List[Dict[str, Any]] = []
        decrypted_https_hosts: Set[str] = set()
        pinned_lower = {d.lower().lstrip(".") for d in (app_pinned_domains or set())}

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

            if scheme == "https" and host and not any(host.lower().endswith(s) for s in APPLE_SYSTEM_HOST_SUFFIXES):
                decrypted_https_hosts.add(host)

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
                self.inspect_http_exchange(
                    method,
                    f"{scheme}://{host}{path}",
                    status_code,
                    resp_headers,
                    resp_body,
                    request_headers=req_headers,
                    request_body=req_body,
                )
            )

        for https_host in sorted(decrypted_https_hosts):
            hl = https_host.lower()
            is_pinned_in_plist = any(hl == p or hl.endswith(f".{p}") for p in pinned_lower)
            pin_note = (
                "Domain is absent from Info.plist NSPinnedDomains."
                if not is_pinned_in_plist
                else "Domain appears in NSPinnedDomains, yet Burp Suite decrypted live HTTPS requests."
            )
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-DAST-020",
                    location=f"TLS Handshake -> https://{https_host}",
                    evidence=f"Decrypted HTTPS traffic for '{https_host}' was captured in Burp Suite XML. {pin_note}",
                    title_suffix="(Burp Proxy Decryption Succeeded)",
                )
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
            root = self._parse_safe_xml(raw, source_name=p.name)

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

    def ingest_har(
        self,
        har_path: Path,
        app_pinned_domains: Optional[Set[str]] = None,
    ) -> List[Finding]:
        """Ingests an HTTP Archive (.har v1.2) capture from Proxyman, Charles, or browsers."""
        har_data = json.loads(Path(har_path).read_text(encoding="utf-8", errors="ignore"))
        entries = ((har_data.get("log") or {}).get("entries") or []) if isinstance(har_data, dict) else []
        findings: List[Finding] = []
        observed: List[Dict[str, Any]] = []
        decrypted_https_hosts: Set[str] = set()
        pinned_lower = {d.lower().lstrip(".") for d in (app_pinned_domains or set())}

        for entry in entries:
            req = entry.get("request") or {}
            resp = entry.get("response") or {}
            url_str = str(req.get("url") or "").strip()
            method = str(req.get("method") or "GET").upper()
            status_code = int(resp.get("status") or 200)
            parsed = urlparse(url_str)
            host = parsed.hostname or ""
            path = parsed.path or "/"
            scheme = (parsed.scheme or "https").lower()

            if scheme == "https" and host and not any(host.lower().endswith(s) for s in APPLE_SYSTEM_HOST_SUFFIXES):
                decrypted_https_hosts.add(host)
            elif scheme == "http" and url_str:
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-DAST-021",
                        location=f"{scheme}://{host}{path}",
                        evidence=f"Cleartext HTTP request recorded in HAR capture: {method} {url_str}",
                        title_suffix="(Cleartext HTTP in HAR Capture)",
                        severity_override=Severity.HIGH,
                    )
                )

            req_hdrs = {str(h.get("name", "")): str(h.get("value", "")) for h in (req.get("headers") or []) if isinstance(h, dict)}
            req_hdr_l = {k.lower(): v for k, v in req_hdrs.items()}
            req_body = str(((req.get("postData") or {}).get("text")) or "")
            resp_hdrs = {str(h.get("name", "")): str(h.get("value", "")) for h in (resp.get("headers") or []) if isinstance(h, dict)}
            resp_body = str(((resp.get("content") or {}).get("text")) or "")
            params = list(parse_qs(parsed.query).keys())
            observed.append(
                {
                    "method": method,
                    "host": host,
                    "path": path,
                    "scheme": scheme,
                    "status_code": status_code,
                    "auth_header_present": str("authorization" in req_hdr_l or "x-api-key" in req_hdr_l).lower(),
                    "parameters": sorted(set(params)),
                    "request_headers": list(req_hdrs.keys()),
                    "cookies": req_hdr_l.get("cookie", ""),
                }
            )
            findings.extend(self.inspect_oauth_url(url_str, location=f"HAR Capture -> {host}{path}"))
            findings.extend(
                self.inspect_http_exchange(
                    method,
                    url_str,
                    status_code,
                    resp_hdrs,
                    resp_body,
                    request_headers=req_hdrs,
                    request_body=req_body,
                )
            )

        for https_host in sorted(decrypted_https_hosts):
            hl = https_host.lower()
            is_pinned = any(hl == p or hl.endswith(f".{p}") for p in pinned_lower)
            if is_pinned:
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-DAST-020",
                        location=f"TLS Handshake -> https://{https_host}",
                        evidence=f"Pinned domain '{https_host}' was decrypted cleanly in HAR capture.",
                        title_suffix="(HAR Proxy Decryption on Pinned Domain)",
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

        legacy_versions = {
            m.group(1).lower()
            for ex in exchanges
            for m in [re.match(r"^/(v\d+)/", str(ex.get("path", "")))]
            if m
        }
        existing_echo = [
            t for t in self.candidate_test_templates if str(t.get("template_id", "")).startswith("TPL-ECHO-")
        ]
        self.candidate_test_templates = self.generate_candidate_test_templates(list(deduped.values())) + existing_echo
        return {
            "raw_requests": len(exchanges),
            "unique_requests": len(deduped),
            "duplicates_removed": max(0, len(exchanges) - len(deduped)),
            "endpoint_groups": {k: sorted(set(v)) for k, v in groups.items()},
            "api_versions_observed": sorted(legacy_versions),
            "legacy_api_versions_detected": len(legacy_versions) > 1,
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
            param_names_l = {str(p).lower() for p in item.get("parameters", [])}
            if param_names_l.intersection(BUSINESS_LOGIC_TAMPER_KEYS) or any(
                k in path.lower() for k in ("/cart", "/checkout", "/order", "/address", "/payment", "/upgrade", "/item")
            ):
                base_checks.append(
                    (
                        "business_logic_tampering",
                        method,
                        "Modify product_id, variant_id, quantity, price, or address_id in authorized payload to verify server-side pricing and ownership checks.",
                    )
                )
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
                        "requires_authorized_test_account": test_kind in {"bola_idor_swap", "mass_assignment_probe", "business_logic_tampering", "session_logout_replay"},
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
        resolved_path = re.sub(r"\{[^}]+\}", str(test_record_id), endpoint_template)
        full_url = f"{base_url.rstrip('/')}/{resolved_path.lstrip('/')}"
        findings: List[Finding] = []

        owner_status, _, owner_body = self._send_audited_request(method.upper(), full_url, owner_headers, requester=requester, purpose="bola_owner")
        if owner_status not in (200, 201):
            return findings

        other_status, _, other_body = self._send_audited_request(method.upper(), full_url, other_user_headers, requester=requester, purpose="bola_other_user")
        diff_res = self._compare_bola_bodies(owner_body, other_body)
        if other_status in (200, 201) and diff_res["is_cross_account_exposure"]:
            findings.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-003",
                    location=f"{method.upper()} {full_url}",
                    evidence=(
                        f"Cross-account access succeeded for controlled test record '{test_record_id}': "
                        f"owner HTTP {owner_status}, secondary test account HTTP {other_status} "
                        f"(similarity={diff_res['similarity']:.2f}, reason={diff_res['reason']})."
                    ),
                    title_suffix="(Confirmed BOLA / IDOR)",
                    severity_override=Severity.HIGH,
                    validation_status="Confirmed",
                    confidence="High",
                )
            )
        return findings

    @staticmethod
    def _compare_bola_bodies(owner_body: str, other_body: str) -> Dict[str, Any]:
        """Quality Gate 1: Requires user-specific ownership identifier/PII match rather than generic/public similarity alone."""
        a = (owner_body or "").strip()
        b = (other_body or "").strip()
        if not b:
            return {"is_cross_account_exposure": False, "similarity": 0.0, "reason": "empty_response", "matched_keys": []}
        low_b = b.lower()
        if any(err in low_b for err in ('"unauthorized"', '"forbidden"', '"access denied"', '"permission denied"')):
            return {"is_cross_account_exposure": False, "similarity": 0.0, "reason": "denial_message", "matched_keys": []}
        if low_b in {'{"ok": true}', '{"ok":true}', "ok", "true"}:
            return {"is_cross_account_exposure": False, "similarity": 0.0, "reason": "trivial_ack", "matched_keys": []}

        ratio = SequenceMatcher(None, a[:2048], b[:2048]).ratio() if a else 0.0
        shared_pii_keys: List[str] = []
        try:
            ja = json.loads(a) if a else {}
            jb = json.loads(b)
            if isinstance(ja, dict) and isinstance(jb, dict):
                ownership_keys = {
                    "id", "user", "user_id", "userid", "email", "phone", "mobile",
                    "account", "account_id", "ssn", "pan", "balance", "name",
                    "username", "owner", "customer_id", "order_id", "upi_id",
                }
                for k in ownership_keys:
                    if k in ja and k in jb and ja[k] == jb[k] and ja[k] not in (None, "", []):
                        shared_pii_keys.append(k)
        except Exception:
            pass

        exposed = bool(shared_pii_keys)
        reason = f"matched_user_identifiers={','.join(shared_pii_keys)}" if shared_pii_keys else f"no_user_identifier_match(similarity={ratio:.2f})"
        return {"is_cross_account_exposure": exposed, "similarity": ratio, "reason": reason, "matched_keys": shared_pii_keys}

    def run_bola_candidate_differ(
        self,
        base_url: str,
        owner_headers: Dict[str, str],
        other_user_headers: Dict[str, str],
        candidate_urls: Optional[List[str]] = None,
        accounts_verified_in_scope: bool = True,
        requester: Optional[Callable[[str, str, Dict[str, str]], Tuple[int, Dict[str, str], str]]] = None,
    ) -> Dict[str, Any]:
        """Replays read-only GET requests across two tester-owned accounts with strict user-identifier diffing."""
        if not accounts_verified_in_scope:
            raise AcquisitionError("BOLA differ requires explicit confirmation that both test accounts belong to the tester/scope.")
        urls_to_check: List[str] = list(candidate_urls or [])
        if not urls_to_check:
            for ep in self.endpoints:
                if ep.method.upper() == "GET" and "{" not in ep.path:
                    urls_to_check.append(f"{base_url.rstrip('/')}/{ep.path.lstrip('/')}")

        findings: List[Finding] = []
        candidates: List[Dict[str, Any]] = []
        for url in urls_to_check[:50]:
            try:
                st_a, _, body_a = self._send_audited_request("GET", url, owner_headers, requester=requester, purpose="bola_diff_owner")
                if st_a not in (200, 201) or not body_a.strip():
                    continue
                st_b, _, body_b = self._send_audited_request("GET", url, other_user_headers, requester=requester, purpose="bola_diff_secondary")
            except AcquisitionError:
                raise
            except Exception:
                continue
            diff = self._compare_bola_bodies(body_a, body_b)
            is_vuln = st_b in (200, 201) and diff["is_cross_account_exposure"]
            candidates.append({"url": url, "account_a_status": st_a, "account_b_status": st_b, **diff, "flagged": is_vuln})
            if is_vuln:
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-API-003",
                        location=f"GET {url}",
                        evidence=(
                            f"Read-only cross-account replay returned matching user-specific identifiers "
                            f"(Account A HTTP {st_a}, Account B HTTP {st_b}, {diff['reason']})."
                        ),
                        title_suffix="(Cross-Account BOLA / IDOR Replay)",
                        severity_override=Severity.HIGH,
                        validation_status="Confirmed",
                        confidence="High",
                    )
                )
        self.executed_active_tests.append("bola_candidate_differ")
        return {"findings": findings, "candidates": candidates}

    def run_app_attest_server_check(
        self,
        base_url: str,
        endpoints: Optional[List[DiscoveredEndpoint]] = None,
        client_attestation_routes: Optional[Set[str]] = None,
        class_dump_surface: Optional[Dict[str, Any]] = None,
        requester: Optional[Callable[[str, str, Dict[str, str]], Tuple[int, Dict[str, str], str]]] = None,
    ) -> List[Finding]:
        """Quality Gate 2: Only tests routes where client traffic or App Attest route telemetry shows assertions are expected."""
        targets = endpoints if endpoints is not None else self.endpoints
        expected_routes = {r.lower() for r in (client_attestation_routes or set())} | {r.lower() for r in self.observed_attestation_routes}
        has_client_attest_evidence = bool(expected_routes) or bool(
            class_dump_surface and "attest" in json.dumps(class_dump_surface).lower()
        )
        if not has_client_attest_evidence:
            return []

        findings: List[Finding] = []
        for ep in targets:
            if "{" in ep.path:
                continue
            ep_l = ep.path.lower()
            if expected_routes:
                if not any(ep_l == r or ep_l.endswith(r) for r in expected_routes):
                    continue
            elif not any(tok in ep_l for tok in ("attest", "devicecheck")):
                continue
            full_url = f"{base_url.rstrip('/')}/{ep.path.lstrip('/')}"
            try:
                status, _, body = self._send_audited_request(
                    ep.method.upper(),
                    full_url,
                    {"X-Apple-App-Attest": "invalid_assertion_probe", "X-DeviceCheck-Token": "invalid_dc_probe"},
                    requester=requester,
                    purpose="app_attest_server_validation",
                )
            except AcquisitionError:
                raise
            except Exception:
                continue
            if status in (200, 201, 204) and not any(k in (body or "").lower() for k in ("attest", "devicecheck", "assertion", "integrity")):
                findings.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-API-001",
                        location=f"{ep.method.upper()} {full_url}",
                        evidence=(
                            f"Client-attested route accepted HTTP {status} when supplied invalid "
                            "X-Apple-App-Attest / X-DeviceCheck-Token assertion headers."
                        ),
                        title_suffix="(Backend Missing App Attest / DeviceCheck Verification)",
                        severity_override=Severity.HIGH,
                        validation_status="Confirmed",
                        confidence="High",
                    )
                )
        self.executed_active_tests.append("app_attest_server_validation")
        return findings

    def run_device_binding_server_check(
        self,
        base_url: str,
        endpoint_path: str,
        valid_headers: Dict[str, str],
        requester: Optional[Callable[[str, str, Dict[str, str]], Tuple[int, Dict[str, str], str]]] = None,
    ) -> List[Finding]:
        """BFSI Check: Verifies whether UPI/banking APIs reject requests with altered or stripped Device/SIM binding headers."""
        full_url = f"{base_url.rstrip('/')}/{endpoint_path.lstrip('/')}"
        mutated = {k: v for k, v in valid_headers.items() if k.lower() not in {"x-device-id", "x-device-fingerprint", "x-sim-id", "x-sim-serial"}}
        mutated["X-Device-Id"] = "TIRIOS_UNREGISTERED_DEVICE_000"
        status, _, _ = self._send_audited_request("GET", full_url, mutated, requester=requester, purpose="bfsi_device_binding")
        self.executed_active_tests.append("bfsi_device_binding_check")
        if status in (200, 201, 204):
            return [
                self.registry.build_finding(
                    rule_id="TIR-IOS-API-001",
                    location=f"GET {full_url}",
                    evidence=f"Endpoint returned HTTP {status} when X-Device-Id / SIM binding header was altered to an unregistered device ID.",
                    title_suffix="(Missing Server-Side Device / SIM Binding)",
                    severity_override=Severity.HIGH,
                    validation_status="Confirmed",
                    confidence="High",
                )
            ]
        return []

    def run_tls_posture_probe(
        self,
        hosts: List[str],
        offline_mode: bool = True,
        probe_fn: Optional[Callable[[str, int], Tuple[str, str]]] = None,
    ) -> Dict[str, Any]:
        """Online read-only TLS posture probe recording negotiated TLS version & cipher per extracted host."""
        if offline_mode:
            raise ToolUnavailableError("Online TLS posture probe blocked in offline mode.")
        results: List[Dict[str, Any]] = []
        findings: List[Finding] = []
        for raw_host in hosts[:30]:
            host = raw_host.split(":")[0].strip()
            if not host or (self.allowed_scope_hosts and host.lower() not in self.allowed_scope_hosts):
                continue
            try:
                if probe_fn is not None:
                    tls_ver, cipher_name = probe_fn(host, 443)
                else:
                    ctx = ssl.create_default_context()
                    with socket.create_connection((host, 443), timeout=4) as sock:
                        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                            tls_ver = ssock.version() or "Unknown"
                            c = ssock.cipher()
                            cipher_name = c[0] if c else "Unknown"
                self.active_request_log.append(
                    {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "method": "TLS", "url": f"https://{host}:443", "status": 200, "purpose": f"tls_posture({tls_ver})"}
                )
                results.append({"host": host, "tls_version": tls_ver, "cipher": cipher_name})
                if tls_ver in {"TLSv1", "TLSv1.0", "TLSv1.1"} or any(w in cipher_name.upper() for w in ("RC4", "3DES", "NULL")):
                    findings.append(
                        self.registry.build_finding(
                            rule_id="TIR-IOS-API-002",
                            location=f"https://{host}:443",
                            evidence=f"Host negotiated deprecated TLS configuration: version={tls_ver}, cipher={cipher_name}.",
                            title_suffix=f"(Weak Server TLS: {tls_ver})",
                            severity_override=Severity.HIGH,
                        )
                    )
            except Exception as exc:
                results.append({"host": host, "error": str(exc)})
        return {"hosts_probed": results, "findings": findings}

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
