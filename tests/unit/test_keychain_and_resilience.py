from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from tir_ios.modules.dast.frida_runner import FridaRuntimeAuditor
from tir_ios.modules.dast.keychain_auditor import KeychainAndSnapshotAuditor
from tir_ios.modules.dast.resilience_auditor import ResilienceRuntimeAuditor


def test_keychain_and_snapshot_auditor_events_and_dump():
    auditor = KeychainAndSnapshotAuditor()
    auditor.process_frida_payload(
        {
            "category": "TIR_RESILIENCE_EVENT",
            "check_type": "KEYCHAIN_WEAK_ACCESSIBILITY",
            "location": "Security.framework SecItemAdd",
            "evidence": "Keychain item stored with kSecAttrAccessible='dk'",
        }
    )
    # Duplicate payload should be deduplicated
    auditor.process_frida_payload(
        {
            "category": "TIR_RESILIENCE_EVENT",
            "check_type": "KEYCHAIN_WEAK_ACCESSIBILITY",
            "location": "Security.framework SecItemAdd",
            "evidence": "Keychain item stored with kSecAttrAccessible='dk'",
        }
    )
    auditor.process_frida_payload(
        {
            "category": "TIR_RESILIENCE_EVENT",
            "check_type": "SNAPSHOT_NOT_OBSCURED",
            "location": "UIApplicationWillResignActiveNotification",
            "evidence": "No privacy overlay",
        }
    )
    auditor.audit_keychain_dump(
        [
            {"pdmn": "ak", "svce": "AuthService", "acct": "alice"},
            {"pdmn": "aku", "svce": "StrongService", "acct": "bob"},
        ]
    )

    findings = auditor.get_findings()
    ids = [f.finding_id for f in findings]
    assert ids.count("TIR-IOS-DAST-004") == 2
    assert ids.count("TIR-IOS-DAST-005") == 1


def test_frida_runtime_auditor_events_and_deferred_resume():
    mock_device = MagicMock()
    mock_device.spawn.return_value = 4242
    mock_session = MagicMock()
    mock_script = MagicMock()
    mock_device.attach.return_value = mock_session
    mock_session.create_script.return_value = mock_script
    fake_frida = SimpleNamespace(
        get_usb_device=lambda timeout=5: mock_device,
        get_device=lambda udid: mock_device,
        InvalidOperationError=Exception,
    )

    with patch("tir_ios.modules.dast.frida_runner.frida", fake_frida):
        auditor = FridaRuntimeAuditor(bundle_id="com.example.demo")
        auditor.start(spawn=True, resume=False)
        mock_device.resume.assert_not_called()
        assert auditor.session is mock_session
        assert auditor.pid == 4242

        auditor.resume()
        mock_device.resume.assert_called_once_with(4242)

    auditor._on_message(
        {
            "type": "send",
            "payload": {
                "category": "TIR_DAST_EVENT",
                "check_type": "WEBVIEW_FILE_ACCESS",
                "location": "WKPreferences",
                "evidence": "allowFileAccessFromFileURLs=true",
            },
        },
        None,
    )
    auditor._on_message(
        {
            "type": "send",
            "payload": {
                "category": "TIR_DAST_EVENT",
                "check_type": "BIOMETRIC_BOOLEAN_ONLY",
                "location": "LAContext",
                "evidence": "Policy=1 without Keychain ACL",
            },
        },
        None,
    )

    findings = auditor.stop()
    assert {f.finding_id for f in findings} == {"TIR-IOS-DAST-011", "TIR-IOS-DAST-012"}


def test_resilience_auditor_shared_session_and_telemetry():
    mock_session = MagicMock()
    mock_script = MagicMock()
    mock_script.exports_sync.get_telemetry_summary.return_value = {
        "sawJailbreakCheck": False,
        "sawAntiDebugCheck": True,
    }
    mock_session.create_script.return_value = mock_script

    auditor = ResilienceRuntimeAuditor(bundle_id="com.example.demo")
    auditor.attach_to_session(mock_session)
    findings = auditor.stop()

    # Shared session should not be detached by ResilienceRuntimeAuditor
    mock_session.detach.assert_not_called()
    assert [f.finding_id for f in findings] == ["TIR-IOS-DAST-030"]
