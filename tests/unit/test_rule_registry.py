from pathlib import Path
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
    assert finding.impact
    assert finding.likelihood in {"High", "Medium", "Low"}
    assert finding.owasp_mobile_top10.startswith("M")
    assert finding.compliance_tags
    assert finding.references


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


def test_all_rules_have_impact_likelihood_mobile_top10_compliance_and_refs():
    reg = RuleRegistry.default()
    assert len(reg.rules) == 45
    bfsi_checked = 0
    for rule_id, rule in reg.rules.items():
        assert rule.get("impact"), f"{rule_id} missing impact"
        assert rule.get("likelihood") in {"High", "Medium", "Low"}, f"{rule_id} bad likelihood"
        assert str(rule.get("owasp_mobile_top10", "")).startswith("M"), f"{rule_id} missing Mobile Top 10"
        assert str(rule.get("maswe_id", "")).startswith("MASWE-"), f"{rule_id} missing maswe_id"
        assert rule.get("compliance_tags"), f"{rule_id} missing compliance_tags"
        if "RBI Digital Payment Security Controls" in rule.get("compliance_tags", []):
            bfsi_checked += 1
        assert rule.get("references"), f"{rule_id} missing references"
    assert bfsi_checked >= 25

    # Rule pack hygiene: bundled example pack validates 1 vulnerable + 1 safe sample per rule & license metadata
    example_pack = Path(__file__).resolve().parents[2] / "samples" / "custom_rules_example.yaml"
    if example_pack.is_file():
        hygiene = RuleRegistry.validate_custom_rule_fixtures(example_pack)
        assert hygiene["valid"] is True and hygiene["rules_loaded"] >= 2
        assert hygiene["pack_license"] == "Apache-2.0"
