import base64
import json
import plistlib
from pathlib import Path
from unittest.mock import patch
from click.testing import CliRunner
import pytest

from tir_ios.cli import cli
from tir_ios.core.exceptions import AcquisitionError
from tir_ios.modules.api.api_analyzer import APIAnalyzer
from tir_ios.modules.dast.session_auditor import SessionLifecycleAuditor
from tir_ios.modules.sast.macho_inspector import MachOInspector


def test_session_lifecycle_auditor_logout_storage_and_replay(tmp_path: Path):
    post_logout = tmp_path / "post_logout"
    (post_logout / "Library/Preferences").mkdir(parents=True)
    (post_logout / "Library/Preferences/app.plist").write_bytes(
        plistlib.dumps(
            {"session_token": "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"},
            fmt=plistlib.FMT_BINARY,
        )
    )

    auditor = SessionLifecycleAuditor()
    storage_findings = auditor.audit_post_logout_storage(
        post_logout,
        post_logout_keychain=[{"svce": "AuthSession", "acct": "jwt_token", "v_Data": "still_here"}],
    )
    assert any(f.finding_id == "TIR-IOS-DAST-002" and "Persists After Logout" in f.title for f in storage_findings)
    assert any(f.finding_id == "TIR-IOS-DAST-004" and "Keychain" in f.title for f in storage_findings)

    def _replay_req(method, url, headers):
        if "logout" in url:
            return 200, {}, '{"logged_out": true}'
        return 200, {}, '{"user": "admin"}'

    replay_findings = auditor.verify_session_invalidation(
        logout_url="https://api.example.com/logout",
        protected_url="https://api.example.com/me",
        auth_headers={"Authorization": "Bearer abc"},
        requester=_replay_req,
    )
    assert len(replay_findings) == 1
    assert replay_findings[0].finding_id == "TIR-IOS-API-001"
    assert replay_findings[0].validation_status == "Confirmed"


def test_burp_xml_xxe_block_and_input_validation(tmp_path: Path):
    evil_xml = tmp_path / "xxe.xml"
    evil_xml.write_text('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><items/>', encoding="utf-8")
    api = APIAnalyzer()
    with pytest.raises(AcquisitionError, match="DOCTYPE/ENTITY"):
        api.ingest_burp_xml(evil_xml)

    req_raw = base64.b64encode(b"GET /v1/profile HTTP/1.1\r\nHost: api.example.com\r\n\r\n").decode()
    resp_raw = base64.b64encode(
        b"HTTP/1.1 500 Internal Server Error\r\nAccess-Control-Allow-Origin: *\r\n\r\nTraceback (most recent call last): err"
    ).decode()
    burp_xml = tmp_path / "burp.xml"
    burp_xml.write_text(
        f"""<items>
  <item>
    <url>http://api.example.com/v1/profile</url>
    <host>api.example.com</host>
    <method>GET</method>
    <status>500</status>
    <request base64="true">{req_raw}</request>
    <response base64="true">{resp_raw}</response>
  </item>
</items>""",
        encoding="utf-8",
    )

    findings = api.ingest_burp_xml(burp_xml)
    ids = {f.finding_id for f in findings}
    assert {"TIR-IOS-DAST-021", "TIR-IOS-API-004", "TIR-IOS-API-005"}.issubset(ids)
    assert len(api.endpoints) == 1

    probe_findings = api.run_input_validation_checks(
        "https://api.example.com",
        "/v1/items",
        requester=lambda m, u, h: (500, {}, "SQLSTATE[42000] syntax error"),
    )
    assert any(f.finding_id == "TIR-IOS-API-005" and f.validation_status == "Confirmed" for f in probe_findings)


def test_macho_metadata_and_cli_burp_exec_report(tmp_path: Path, build_sample_ipa, mock_macho_factory):
    dummy = tmp_path / "AppBin"
    dummy.write_bytes(b"stub")
    stub = mock_macho_factory(
        has_pie=True,
        imported_symbols=["___stack_chk_fail", "_objc_release", "_EVP_md5"],
        crypt_id=1,
    )
    stub.symbols = []
    with patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[stub]):
        insp = MachOInspector(dummy)
        meta = insp.get_binary_metadata()
        findings = insp.run_all()
    assert meta["slices"][0]["pie"] is True
    assert any(f.finding_id == "TIR-IOS-SAST-006" and "EVP_md5" in f.evidence for f in findings)

    ipa_path = build_sample_ipa(info_plist_dict={"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}})
    burp_xml = tmp_path / "burp_cli.xml"
    burp_xml.write_text(
        "<items><item><url>http://api.demo.local/v1/test</url><host>api.demo.local</host><method>GET</method><status>200</status></item></items>",
        encoding="utf-8",
    )
    out_dir = tmp_path / "exec_out"
    hardened = mock_macho_factory(has_pie=True, imported_symbols=["___stack_chk_fail", "_objc_release"], crypt_id=1)
    hardened.symbols = []

    runner = CliRunner()
    with (
        patch("tir_ios.acquisition.app_identifier.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.macho_inspector.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.plist_auditor.lief.MachO.parse", return_value=[hardened]),
        patch("tir_ios.modules.sast.secrets_scan.lief.MachO.parse", return_value=[hardened]),
    ):
        res = runner.invoke(
            cli,
            [
                "assess",
                "--ipa",
                str(ipa_path),
                "--burp-xml",
                str(burp_xml),
                "--profile",
                "api-focused",
                "--engagement-id",
                "ENG-EXEC-1",
                "--output",
                str(out_dir),
                "--exec-report",
            ],
        )
        assert res.exit_code == 0

    exec_html = out_dir / "ENG-EXEC-1_executive_summary.html"
    assert exec_html.is_file()
    exec_text = exec_html.read_text(encoding="utf-8")
    assert "Executive Security Assessment Summary" in exec_text
    assert "ENG-EXEC-1" in exec_text
