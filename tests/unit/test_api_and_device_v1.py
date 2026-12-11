import base64
import json
from pathlib import Path

from tir_ios.modules.api.api_analyzer import APIAnalyzer
from tir_ios.modules.dast.device_security import DeviceSecurityAssessor


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def test_api_analyzer_openapi_jwt_cors_and_authorized_checks(tmp_path: Path):
    spec = tmp_path / "openapi.json"
    spec.write_text(
        json.dumps(
            {
                "openapi": "3.0.0",
                "servers": [{"url": "http://api.example.com"}],
                "paths": {
                    "/swagger/index.html": {"get": {"responses": {"200": {"description": "docs"}}}},
                    "/users/{userId}": {
                        "put": {
                            "requestBody": {
                                "content": {
                                    "application/json": {
                                        "schema": {"properties": {"name": {"type": "string"}, "isAdmin": {"type": "boolean"}}}
                                    }
                                }
                            },
                            "responses": {
                                "200": {
                                    "description": "ok",
                                    "content": {
                                        "application/json": {
                                            "schema": {"properties": {"passwordHash": {"type": "string"}}}
                                        }
                                    },
                                }
                            },
                        }
                    },
                    "/admin/settings": {
                        "get": {"security": [{"bearerAuth": []}], "responses": {"200": {"description": "ok"}}}
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    analyzer = APIAnalyzer()
    findings = analyzer.analyze_openapi_spec(spec)
    ids = {f.finding_id for f in findings}
    assert {"TIR-IOS-API-001", "TIR-IOS-API-002", "TIR-IOS-API-003", "TIR-IOS-API-005"}.issubset(ids)

    weak_jwt = f"{_b64({'alg': 'none'})}.{_b64({'sub': '123'})}.sig"
    jwt_findings = analyzer.inspect_jwt_token(weak_jwt)
    assert len(jwt_findings) == 1 and jwt_findings[0].finding_id == "TIR-IOS-API-004"

    def fake_requester(method, url, headers):
        return 200, {"Access-Control-Allow-Origin": "*"}, "Traceback (most recent call last): error"

    runtime_findings = analyzer.run_authorized_checks("https://api.example.com", requester=fake_requester)
    assert any(f.finding_id == "TIR-IOS-API-001" and f.validation_status == "Confirmed" for f in runtime_findings)
    assert any(f.finding_id == "TIR-IOS-API-004" for f in runtime_findings)
    assert any(f.finding_id == "TIR-IOS-API-005" for f in runtime_findings)


def test_device_security_assessor_masks_udid_and_contextualizes_jailbreak():
    assessor = DeviceSecurityAssessor()
    record = assessor.build_device_record(
        {"udid": "00008110-001234567890ABCD", "product_type": "iPhone14,2", "ios_version": "17.4", "build_version": "21E219"},
        jailbreak_status="Jailbroken",
    )
    assert record["privacy_device_id"].startswith("sha256:")
    assert "00008110" not in record["privacy_device_id"]

    posture = assessor.assess_compromised_posture([], jailbroken=True)
    assert posture["jailbroken_environment"] is True
    assert "not an application defect" in posture["note"]


def test_burp_jwt_cloud_headers_otp_pinning_business_logic_and_osv(tmp_path: Path):
    from types import SimpleNamespace
    from tir_ios.modules.dast.proxy_auditor import ProxyTrafficAuditor
    from tir_ios.modules.sast.dependency_scanner import DependencyAndSBOMScanner

    sensitive_jwt = f"{_b64({'alg': 'none'})}.{_b64({'email': 'u@example.com', 'password': 'Password123', 'role': 'admin'})}."
    req_raw = base64.b64encode(
        (
            "POST /api/v1/cart/verifyOtp HTTP/1.1\r\n"
            "Host: api.shop.example\r\n"
            f"Authorization: Bearer {sensitive_jwt}\r\n"
            "X-Goog-Api-Key: AIzaDummyTrafficKey1234567890123456\r\n\r\n"
            '{"product_id": 10, "variant_id": 22, "quantity": 1, "otp": "1234"}'
        ).encode()
    ).decode()
    resp_raw = base64.b64encode(
        (
            "HTTP/1.1 403 Forbidden\r\n"
            "Content-Type: text/html\r\n"
            "X-Amz-Meta-Codebuild-Buildarn: arn:aws:codebuild:ap-south-1:123456789012:build/demo\r\n"
            "Server: nginx/1.18.0\r\n\r\n"
            "<html><body>403 Forbidden</body></html>"
        ).encode()
    ).decode()

    burp_xml = tmp_path / "burp.xml"
    burp_xml.write_text(
        f"""<items>
  <item>
    <url>https://api.shop.example/api/v1/cart/verifyOtp</url>
    <host>api.shop.example</host>
    <method>POST</method>
    <status>403</status>
    <request base64="true">{req_raw}</request>
    <response base64="true">{resp_raw}</response>
  </item>
</items>""",
        encoding="utf-8",
    )

    api = APIAnalyzer()
    findings = api.ingest_burp_xml(burp_xml, app_pinned_domains={"other.example"})
    titles = "\n".join(f.title for f in findings)
    evidences = "\n".join(f.evidence for f in findings)

    assert "Weak JWT Configuration" in titles
    assert "Sensitive Data in JWT Payload" in titles
    assert "Cloud / Infrastructure Metadata Disclosure" in titles
    assert "Firebase API Key / Config Exposure in Traffic" in titles
    assert "Burp Proxy Decryption Succeeded" in titles
    assert "Password123" not in evidences
    assert "AIzaDummyTrafficKey" not in evidences
    assert any(t["test_type"] == "business_logic_tampering" for t in api.traffic_summary["candidate_test_templates"])

    proxy = ProxyTrafficAuditor()
    flow = SimpleNamespace(
        request=SimpleNamespace(
            method="POST",
            scheme="https",
            pretty_host="api.shop.example",
            path="/v1/verifyOtp",
            headers={"Authorization": f"Bearer {sensitive_jwt}"},
            query={},
            text='{"phone":"9999999999"}',
        ),
        response=SimpleNamespace(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text='{"otp":"4321","access_token":"tok123"}',
        ),
    )
    proxy.request(flow)
    proxy.response(flow)
    p_titles = "\n".join(f.title for f in proxy.get_findings())
    assert "Sensitive Data in JWT Payload" in p_titles
    assert "Sensitive Credential / OTP in Response" in p_titles
    assert "Missing Cache-Control: no-store" in p_titles

    dep = DependencyAndSBOMScanner()
    osv_findings = dep.query_osv_vulnerabilities(
        components=[{"name": "Alamofire", "version": "5.0.0", "location": "Podfile.lock"}],
        offline_mode=False,
        requester=lambda payload: {"results": [{"vulns": [{"id": "GHSA-demo-1234", "summary": "TLS bypass"}]}]},
    )
    assert len(osv_findings) == 1 and "GHSA-demo-1234" in osv_findings[0].evidence

    # BOLA/IDOR candidate differ & App Attest server-side enforcement check
    api.analyze_openapi_spec(tmp_path / "dummy.json") if False else None
    from tir_ios.modules.api.api_analyzer import DiscoveredEndpoint
    api.endpoints.extend([
        DiscoveredEndpoint(method="GET", path="/v1/account/profile", auth_required=True, source="burp", parameters=[]),
        DiscoveredEndpoint(method="GET", path="/v1/health/ack", auth_required=False, source="burp", parameters=[]),
        DiscoveredEndpoint(method="POST", path="/v1/auth/verifyOtp", auth_required=True, source="burp", parameters=[]),
    ])

    def _bola_req(method, url, headers):
        if "/account/profile" in url:
            return 200, {}, '{"user_id":"u_1001","email":"victim@example.com","balance":500}'
        if "/health/ack" in url:
            return 200, {}, '{"ok": true}'
        if "/auth/verifyOtp" in url and "X-Apple-App-Attest" in headers:
            return 200, {}, '{"status":"otp_sent"}'
        return 404, {}, ""

    diff_res = api.run_bola_candidate_differ(
        "https://api.shop.example",
        owner_headers={"Authorization": "Bearer userA"},
        other_user_headers={"Authorization": "Bearer userB"},
        requester=_bola_req,
    )
    assert len(diff_res["findings"]) == 1
    assert "/account/profile" in diff_res["findings"][0].location
    assert any(not c["flagged"] and "/health/ack" in c["url"] for c in diff_res["candidates"])

    no_ev = api.run_app_attest_server_check("https://api.shop.example", requester=_bola_req)
    assert no_ev == []

    attest_findings = api.run_app_attest_server_check(
        "https://api.shop.example",
        client_attestation_routes={"/v1/auth/verifyOtp"},
        requester=_bola_req,
    )
    assert len(attest_findings) == 1
    assert "App Attest" in attest_findings[0].title


def test_tier1_tier2_api_guardrails_har_graphql_pii_bfsi_and_quality_gates(tmp_path: Path):
    from tir_ios.core.exceptions import AcquisitionError, ToolUnavailableError
    from tir_ios.modules.api.api_analyzer import DiscoveredEndpoint
    from tir_ios.modules.dast.session_auditor import SessionLifecycleAuditor

    # Quality Gate 1: Reject identical public catalog responses lacking user-specific identifiers
    api = APIAnalyzer(allowed_scope_hosts={"api.bank.example"})
    api.endpoints.extend([
        DiscoveredEndpoint(method="GET", path="/v1/public/catalog", auth_required=False, source="har", parameters=[]),
        DiscoveredEndpoint(method="GET", path="/v1/users/me", auth_required=True, source="har", parameters=[]),
        DiscoveredEndpoint(method="GET", path="/v1/upi/verify-device", auth_required=True, source="har", parameters=[]),
    ])

    def _mock_http(method, url, headers):
        if "/public/catalog" in url:
            return 200, {}, '{"catalog":[{"sku":"gold","price":100}],"version":2}'
        if "/users/me" in url:
            return 200, {}, '{"user_id":"cust_909","upi_id":"alice@upi","balance":2500}'
        if "/upi/verify-device" in url:
            return 200, {}, '{"device_bound":true}'
        return 404, {}, ""

    bola = api.run_bola_candidate_differ(
        "https://api.bank.example",
        owner_headers={"Authorization": "Bearer A"},
        other_user_headers={"Authorization": "Bearer B"},
        requester=_mock_http,
    )
    assert len(bola["findings"]) == 1
    assert "/users/me" in bola["findings"][0].location
    assert any(not c["flagged"] and "/public/catalog" in c["url"] for c in bola["candidates"])
    assert len(api.active_request_log) >= 4

    # Active-testing guardrails: unverified accounts + out-of-scope host blocked
    try:
        api.run_bola_candidate_differ(
            "https://api.bank.example",
            owner_headers={},
            other_user_headers={},
            accounts_verified_in_scope=False,
        )
        raise AssertionError("Should refuse unverified test accounts")
    except AcquisitionError:
        pass

    try:
        api._send_audited_request("GET", "https://unscoped.evil.example/v1/users/me", {}, requester=_mock_http)
        raise AssertionError("Should refuse out-of-scope host")
    except AcquisitionError:
        pass

    # BFSI device binding check + TLS posture check
    db_findings = api.run_device_binding_server_check(
        "https://api.bank.example",
        "/v1/upi/verify-device",
        {"Authorization": "Bearer A", "X-Device-Id": "REG_DEV_1"},
        requester=_mock_http,
    )
    assert len(db_findings) == 1 and "Device / SIM Binding" in db_findings[0].title

    try:
        api.run_tls_posture_probe(["api.bank.example"], offline_mode=True)
        raise AssertionError("TLS probe must fail closed when offline_mode=True")
    except ToolUnavailableError:
        pass

    tls_res = api.run_tls_posture_probe(
        ["api.bank.example"],
        offline_mode=False,
        probe_fn=lambda h, p: ("TLSv1.0", "DES-CBC3-SHA"),
    )
    assert len(tls_res["findings"]) == 1 and "TLSv1.0" in tls_res["findings"][0].title

    # Tier 2 HAR ingestion: TrustKit pinning bypass, GraphQL introspection, API v1/v2 versions, PII flow map, mass assignment echo
    har_path = tmp_path / "capture.har"
    har_path.write_text(
        json.dumps(
            {
                "log": {
                    "version": "1.2",
                    "entries": [
                        {
                            "request": {
                                "method": "POST",
                                "url": "https://api.bank.example/v1/graphql",
                                "headers": [{"name": "X-Apple-App-Attest", "value": "assert_1"}],
                                "postData": {"text": '{"query":"{__schema{types{name}}}"}'},
                            },
                            "response": {
                                "status": 200,
                                "headers": [{"name": "Content-Type", "value": "application/json"}],
                                "content": {"text": '{"data":{"__schema":{"types":[]}},"is_admin":false,"balance":99}'},
                            },
                        },
                        {
                            "request": {
                                "method": "POST",
                                "url": "https://api.mixpanel.com/v2/track?phone=9876543210",
                                "headers": [],
                                "postData": {"text": '{"email":"pii@bank.example","device_id":"abc123"}'},
                            },
                            "response": {"status": 200, "headers": [], "content": {"text": '{"status":1}'}},
                        },
                    ],
                }
            }
        ),
        encoding="utf-8",
    )
    har_api = APIAnalyzer()
    har_findings = har_api.ingest_har(har_path, app_pinned_domains={"api.bank.example"})
    har_titles = "\n".join(f.title for f in har_findings)
    assert any(f.finding_id == "TIR-IOS-DAST-020" for f in har_findings)
    assert "HAR Proxy Decryption on Pinned Domain" in har_titles
    assert "GraphQL Introspection Enabled" in har_titles
    assert "PII Shared With Tracker SDK" in har_titles
    assert "/v1/graphql" in har_api.observed_attestation_routes
    assert len(har_api.pii_flow_map) == 1
    assert set(har_api.traffic_summary.get("api_versions_observed", [])) >= {"v1", "v2"}
    assert any("is_admin" in (t.get("parameters") or []) for t in har_api.candidate_test_templates)

    # Tier 2 Token lifecycle check (refresh rotation & password change reuse)
    sess = SessionLifecycleAuditor()
    tok_f = sess.verify_token_lifecycle(
        "https://api.bank.example/v1/auth/refresh",
        "https://api.bank.example/v1/users/me",
        {"Authorization": "Bearer old_tok"},
        scenario="password_change",
        requester=lambda m, u, h: (200, {}, '{"user":"still_valid"}'),
    )
    assert len(tok_f) == 1 and "Password Change" in tok_f[0].title
