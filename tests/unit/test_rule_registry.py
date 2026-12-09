import pytest

from tir_ios.core.cvss4 import calculate_cvss4
from tir_ios.core.models import Severity
from tir_ios.core.rule_registry import DEFAULT_SEVERITY_CVSS, RuleRegistry


def test_rule_registry_loads_and_builds_findings():
    registry = RuleRegistry.default()
    assert "TIR-IOS-SAST-001" in registry.rules
    assert "TIR-IOS-DAST-031" in registry.rules

    finding = registry.build_finding(
        rule_id="TIR-IOS-SAST-001",
        location="Payload/DemoApp.app/DemoApp",
        evidence="Missing MH_PIE",
        title_suffix="[ARM64]",
    )
    assert finding.title.endswith("[ARM64]")
    assert finding.severity == Severity.HIGH
    assert finding.cvss_version == "4.0"
    assert finding.cvss_vector.startswith("CVSS:4.0/")
    assert finding.cvss_score == calculate_cvss4(finding.cvss_vector).score
    assert "otool -hv" in finding.poc
    assert "LD_NO_PIE" in finding.patching_recommendation


def test_rule_registry_severity_override_syncs_cvss():
    registry = RuleRegistry.default()
    low_finding = registry.build_finding(
        rule_id="TIR-IOS-DAST-001",
        location="Syslog",
        evidence="email",
        severity_override=Severity.LOW,
    )
    assert low_finding.severity == Severity.LOW
    assert low_finding.cvss_score == DEFAULT_SEVERITY_CVSS[Severity.LOW]
    assert low_finding.cvss_vector.startswith("CVSS:4.0/")

    custom_cvss = registry.build_finding(
        rule_id="TIR-IOS-DAST-001",
        location="Syslog",
        evidence="token",
        severity_override=Severity.CRITICAL,
        cvss_score_override=9.8,
    )
    assert custom_cvss.severity == Severity.CRITICAL
    assert custom_cvss.cvss_score == 9.8


def test_rule_registry_unknown_rule_raises():
    registry = RuleRegistry.default()
    with pytest.raises(KeyError, match="Unknown TIRiOS rule ID"):
        registry.build_finding("TIR-IOS-UNKNOWN-999", "loc", "ev")
