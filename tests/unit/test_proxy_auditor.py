import json
from pathlib import Path
from types import SimpleNamespace

from tir_ios.core.models import Severity
from tir_ios.modules.dast.proxy_auditor import ProxyTrafficAuditor


def _make_tls_data(sni: str):
    return SimpleNamespace(context=SimpleNamespace(client=SimpleNamespace(sni=sni)))


def _make_flow(scheme: str, host: str, path: str, query: dict[str, str] | None = None):
    return SimpleNamespace(
        request=SimpleNamespace(
            scheme=scheme,
            pretty_host=host,
            path=path,
            query=query or {},
        )
    )


def test_proxy_auditor_detects_pinning_http_and_query_leaks(tmp_path: Path):
    out_json = tmp_path / "proxy_findings.json"
    auditor = ProxyTrafficAuditor(output_json_path=out_json, target_domains=["example.com"])

    # Out-of-scope and Apple domains must be ignored
    auditor.tls_established_client(_make_tls_data("bag.itunes.apple.com"))
    auditor.tls_established_client(_make_tls_data("analytics.thirdparty.net"))

    # In-scope TLS & duplicate TLS
    auditor.tls_established_client(_make_tls_data("api.example.com"))
    auditor.tls_established_client(_make_tls_data("api.example.com"))

    # Cleartext HTTP + sensitive parameter + JWT + email
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    auditor.request(
        _make_flow(
            scheme="http",
            host="api.example.com",
            path="/v1/login?access_token=secret123456",
            query={
                "access_token": "SuperSecretToken1234",
                "id_token": jwt,
                "user": "alice@example.com",
            },
        )
    )

    auditor.done()
    findings = auditor.get_findings()
    by_id_titles = [(f.finding_id, f.title, f.severity) for f in findings]

    assert any(fid == "TIR-IOS-DAST-020" and "api.example.com" in f.location for f, (fid, _, _) in zip(findings, by_id_titles))
    assert not any("apple.com" in f.location or "thirdparty.net" in f.location for f in findings)
    assert any(fid == "TIR-IOS-DAST-021" and sev == Severity.HIGH for fid, _, sev in by_id_titles)
    assert any("Parameter: access_token" in title for _, title, _ in by_id_titles)
    assert any("JWT Token in URL Query" in title for _, title, _ in by_id_titles)
    assert any("Email / PII in URL Query" in title for _, title, _ in by_id_titles)

    evidence_blob = "\n".join(f.evidence for f in findings)
    assert "SuperSecretToken1234" not in evidence_blob
    assert jwt not in evidence_blob

    exported = json.loads(out_json.read_text(encoding="utf-8"))
    assert "metadata" in exported
    assert exported["metadata"]["total_findings"] == len(findings)
    assert len(exported["findings"]) == len(findings)
