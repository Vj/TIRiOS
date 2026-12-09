import json
from pathlib import Path
import pytest

from tir_ios.core.cvss4 import CVSS4Error, calculate_cvss4


def test_cvss4_reference_vectors_and_ratings():
    crit = calculate_cvss4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H")
    assert crit.score == 10.0
    assert crit.severity == "Critical"

    none_res = calculate_cvss4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N")
    assert none_res.score == 0.0
    assert none_res.severity == "None"

    threat_adjusted = calculate_cvss4(
        "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L/E:P/CR:H/IR:H/AR:H"
    )
    assert threat_adjusted.score == 8.2
    assert threat_adjusted.severity == "High"


def test_cvss4_rejects_invalid_vectors():
    with pytest.raises(CVSS4Error):
        calculate_cvss4("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")

    with pytest.raises(CVSS4Error):
        calculate_cvss4("CVSS:4.0/AV:N/AC:L/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N")  # missing AT

    with pytest.raises(CVSS4Error):
        calculate_cvss4("CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N")


def test_masvs_registry_cvss4_vectors_match_scores():
    reg_path = Path(__file__).resolve().parents[2] / "tir_ios" / "rules" / "masvs_registry.json"
    data = json.loads(reg_path.read_text(encoding="utf-8"))
    assert data["standards"]["cvss"] == "4.0"

    for rule_id, rule in data["rules"].items():
        vec = rule["cvss_vector"]
        assert vec.startswith("CVSS:4.0/"), f"{rule_id} must use CVSS:4.0 vector"
        computed = calculate_cvss4(vec)
        assert float(rule["cvss_score"]) == computed.score, f"{rule_id} score mismatch"
        assert rule.get("poc_template"), f"{rule_id} missing poc_template"
        assert rule.get("patching_recommendation"), f"{rule_id} missing patching_recommendation"
