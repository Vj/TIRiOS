"""OWASP MASVS / MASTG / API Top 10 Test Case Library (M14 / M16 & GAP 09)."""

from dataclasses import dataclass, field, asdict
from enum import Enum
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from tir_ios.core.models import Finding


class TestStatus(str, Enum):
    __test__ = False
    PASSED = "Passed"
    FAILED = "Failed"
    NOT_APPLICABLE = "Not applicable"
    NOT_TESTED = "Not tested"
    INCONCLUSIVE = "Inconclusive"
    BLOCKED_BY_ENV = "Blocked by environment"
    ERROR = "Error"


@dataclass
class TestCaseExecution:
    __test__ = False
    testcase_id: str
    name: str
    category: str
    mode: str
    environment: str
    status: TestStatus
    reason: str
    evidence_present: str = "No"  # Yes / No / Partial
    owasp_mapping: Dict[str, str] = field(default_factory=dict)
    linked_finding_ids: List[str] = field(default_factory=list)
    p_capabilities: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data


class TestCaseLibrary:
    """Loads version-controlled test cases and evaluates execution outcomes accurately."""

    __test__ = False

    def __init__(self, library_path: Optional[Path] = None):
        path = library_path or (Path(__file__).resolve().parent / "masvs_testcases.json")
        data = json.loads(path.read_text(encoding="utf-8"))
        self.testcases: List[Dict[str, Any]] = data.get("testcases", [])
        self._by_id: Dict[str, Dict[str, Any]] = {tc["testcase_id"]: tc for tc in self.testcases}

    def list_testcases(self) -> List[Dict[str, Any]]:
        return list(self.testcases)

    def get(self, testcase_id: str) -> Dict[str, Any]:
        return self._by_id[testcase_id]

    def evaluate(
        self,
        selected_testcase_ids: Optional[Set[str]],
        executed_modules: Set[str],
        blocked_modules: Dict[str, str],
        not_applicable_modules: Set[str],
        findings: List[Finding],
        executed_capabilities: Optional[Set[str]] = None,
        error_modules: Optional[Dict[str, str]] = None,
    ) -> List[TestCaseExecution]:
        """
        Maps actual execution state and findings to test-case statuses and evidence indicators.
        Never marks a test Passed unless its automation module & required capability executed cleanly.
        """
        results: List[TestCaseExecution] = []
        err_mods = error_modules or {}
        findings_by_rule: Dict[str, List[Finding]] = {}
        for f in findings:
            findings_by_rule.setdefault(f.finding_id, []).append(f)

        for tc in self.testcases:
            tc_id = tc["testcase_id"]
            module = tc.get("automation_module", "")
            mode = tc.get("mode", "automated")
            req_cap = tc.get("required_capability", "")
            rule_ids = tc.get("rule_ids", [])

            matched_findings: List[Finding] = []
            for rid in rule_ids:
                matched_findings.extend(findings_by_rule.get(rid, []))

            for f in matched_findings:
                if not f.testcase_id:
                    f.testcase_id = tc_id

            if selected_testcase_ids is not None and tc_id not in selected_testcase_ids:
                status = TestStatus.NOT_TESTED
                reason = "Excluded by selected assessment profile."
                ev_present = "No"
            elif mode in {"guided", "manual"}:
                status = TestStatus.NOT_TESTED
                reason = "Guided/manual verification required by assessor."
                ev_present = "No"
            elif module in err_mods:
                status = TestStatus.ERROR
                reason = err_mods[module]
                ev_present = "Partial" if matched_findings else "No"
            elif module in blocked_modules:
                status = TestStatus.BLOCKED_BY_ENV
                reason = blocked_modules[module]
                ev_present = "No"
            elif module in not_applicable_modules:
                status = TestStatus.NOT_APPLICABLE
                reason = "Required input or artifact not applicable for this target."
                ev_present = "No"
            elif module not in executed_modules:
                status = TestStatus.NOT_TESTED
                reason = f"Automation module '{module}' did not execute."
                ev_present = "No"
            elif matched_findings:
                status = TestStatus.FAILED
                reason = f"Detected {len(matched_findings)} finding(s) matching mapped rule IDs."
                ev_present = "Yes"
            elif executed_capabilities is not None and req_cap and req_cap not in executed_capabilities:
                status = TestStatus.NOT_TESTED
                reason = f"Required verification capability '{req_cap}' was not exercised."
                ev_present = "No"
            else:
                status = TestStatus.PASSED
                reason = f"Module '{module}' executed cleanly with 0 mapped vulnerabilities."
                ev_present = "Yes"

            results.append(
                TestCaseExecution(
                    testcase_id=tc_id,
                    name=tc["name"],
                    category=tc["category"],
                    mode=mode,
                    environment=tc.get("environment", "offline"),
                    status=status,
                    reason=reason,
                    evidence_present=ev_present,
                    owasp_mapping=tc.get("owasp_mapping", {}),
                    linked_finding_ids=[f.finding_id for f in matched_findings],
                    p_capabilities=tc.get("p_capabilities", []),
                )
            )

        return results
