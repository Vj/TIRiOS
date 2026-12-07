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
