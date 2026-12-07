"""Assessment profiles and OS/device capability matrix (Section 6.2 & Section 7)."""

from dataclasses import dataclass, field, asdict
import platform
from typing import Any, Dict, List, Optional

from tir_ios.core.exceptions import AssessmentConfigError


ALL_TESTCASE_IDS = [
    "TC-IOS-BIN-001",
    "TC-IOS-CRYPTO-001",
    "TC-IOS-NET-001",
    "TC-IOS-NET-002",
    "TC-IOS-PLAT-001",
    "TC-IOS-AASA-001",
    "TC-IOS-SEC-001",
    "TC-IOS-PRIV-001",
    "TC-IOS-SC-001",
    "TC-IOS-SRC-001",
    "TC-IOS-STOR-001",
    "TC-IOS-STOR-002",
    "TC-IOS-AUTH-001",
    "TC-IOS-WEB-001",
    "TC-IOS-CRASH-001",
    "TC-IOS-API-001",
    "TC-IOS-SESS-001",
    "TC-IOS-LIFE-001",
]


@dataclass
class AssessmentProfile:
    name: str
    description: str
    intended_use: str
    modules: List[str]
    included_testcases: List[str]
    excluded_testcases: List[str] = field(default_factory=list)
    requires_device: bool = False
    requires_jailbreak: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _exclude(included: List[str]) -> List[str]:
    inc = set(included)
    return [t for t in ALL_TESTCASE_IDS if t not in inc]


PROFILES: Dict[str, AssessmentProfile] = {
    "quick": AssessmentProfile(
        name="quick",
        description="Basic static binary, ATS, entitlements, and secrets screening.",
        intended_use="Initial screening",
        modules=["acquisition", "macho_inspector", "plist_auditor", "secrets_scanner"],
        included_testcases=["TC-IOS-BIN-001", "TC-IOS-CRYPTO-001", "TC-IOS-NET-001", "TC-IOS-PLAT-001", "TC-IOS-SEC-001"],
        excluded_testcases=_exclude(["TC-IOS-BIN-001", "TC-IOS-CRYPTO-001", "TC-IOS-NET-001", "TC-IOS-PLAT-001", "TC-IOS-SEC-001"]),
    ),
    "standard": AssessmentProfile(
        name="standard",
        description="Static, source, privacy permissions, binary protections, and SBOM dependency checks.",
        intended_use="Routine assessment",
        modules=[
            "acquisition",
            "macho_inspector",
            "plist_auditor",
            "secrets_scanner",
            "permissions_auditor",
            "dependency_scanner",
            "source_scanner",
        ],
        included_testcases=[
            "TC-IOS-BIN-001",
            "TC-IOS-CRYPTO-001",
            "TC-IOS-NET-001",
            "TC-IOS-PLAT-001",
            "TC-IOS-AASA-001",
            "TC-IOS-SEC-001",
            "TC-IOS-PRIV-001",
            "TC-IOS-SC-001",
            "TC-IOS-SRC-001",
        ],
        excluded_testcases=_exclude(
            [
                "TC-IOS-BIN-001",
                "TC-IOS-CRYPTO-001",
                "TC-IOS-NET-001",
                "TC-IOS-PLAT-001",
                "TC-IOS-AASA-001",
                "TC-IOS-SEC-001",
                "TC-IOS-PRIV-001",
                "TC-IOS-SC-001",
                "TC-IOS-SRC-001",
            ]
        ),
    ),
    "comprehensive": AssessmentProfile(
        name="comprehensive",
        description="Full SAST, permissions, SBOM, source, DAST, runtime, storage, and API checks.",
        intended_use="Full pentest",
        modules=[
            "acquisition",
            "macho_inspector",
            "plist_auditor",
            "secrets_scanner",
            "permissions_auditor",
            "dependency_scanner",
            "source_scanner",
            "dast_storage_and_logs",
            "frida_runtime",
            "api_analyzer",
        ],
        included_testcases=list(ALL_TESTCASE_IDS),
        excluded_testcases=[],
        requires_device=True,
    ),
    "jailbroken": AssessmentProfile(
        name="jailbroken",
        description="Advanced runtime instrumentation, Frida hooks, keychain, and filesystem inspection.",
        intended_use="Advanced testing on jailbroken hardware",
        modules=["acquisition", "dast_storage_and_logs", "frida_runtime", "macho_inspector", "plist_auditor"],
        included_testcases=[
            "TC-IOS-BIN-001",
            "TC-IOS-CRYPTO-001",
            "TC-IOS-NET-001",
            "TC-IOS-PLAT-001",
            "TC-IOS-STOR-001",
            "TC-IOS-STOR-002",
            "TC-IOS-AUTH-001",
            "TC-IOS-WEB-001",
            "TC-IOS-CRASH-001",
            "TC-IOS-LIFE-001",
        ],
        excluded_testcases=_exclude(
            [
                "TC-IOS-BIN-001",
                "TC-IOS-CRYPTO-001",
                "TC-IOS-NET-001",
                "TC-IOS-PLAT-001",
                "TC-IOS-STOR-001",
                "TC-IOS-STOR-002",
                "TC-IOS-AUTH-001",
                "TC-IOS-WEB-001",
                "TC-IOS-CRASH-001",
                "TC-IOS-LIFE-001",
            ]
        ),
        requires_device=True,
        requires_jailbreak=True,
    ),
    "non-jailbroken": AssessmentProfile(
        name="non-jailbroken",
        description="Static analysis plus supported non-jailbroken device checks (syslog, VendDocuments, proxy).",
        intended_use="Normal device assessment",
        modules=[
            "acquisition",
            "macho_inspector",
            "plist_auditor",
            "secrets_scanner",
            "permissions_auditor",
            "dependency_scanner",
            "dast_storage_and_logs",
            "api_analyzer",
        ],
        included_testcases=[
            "TC-IOS-BIN-001",
            "TC-IOS-CRYPTO-001",
            "TC-IOS-NET-001",
            "TC-IOS-NET-002",
            "TC-IOS-PLAT-001",
            "TC-IOS-AASA-001",
            "TC-IOS-SEC-001",
            "TC-IOS-PRIV-001",
            "TC-IOS-SC-001",
            "TC-IOS-STOR-001",
            "TC-IOS-API-001",
            "TC-IOS-SESS-001",
        ],
        excluded_testcases=_exclude(
            [
                "TC-IOS-BIN-001",
                "TC-IOS-CRYPTO-001",
                "TC-IOS-NET-001",
                "TC-IOS-NET-002",
                "TC-IOS-PLAT-001",
                "TC-IOS-AASA-001",
                "TC-IOS-SEC-001",
                "TC-IOS-PRIV-001",
                "TC-IOS-SC-001",
                "TC-IOS-STOR-001",
                "TC-IOS-API-001",
                "TC-IOS-SESS-001",
            ]
        ),
        requires_device=True,
    ),
    "api-focused": AssessmentProfile(
        name="api-focused",
        description="API specification auditing, traffic analysis, auth/JWT/CORS, and ATS checks.",
        intended_use="API-heavy applications",
        modules=["acquisition", "plist_auditor", "secrets_scanner", "api_analyzer"],
        included_testcases=["TC-IOS-NET-001", "TC-IOS-NET-002", "TC-IOS-SEC-001", "TC-IOS-API-001", "TC-IOS-SESS-001"],
        excluded_testcases=_exclude(["TC-IOS-NET-001", "TC-IOS-NET-002", "TC-IOS-SEC-001", "TC-IOS-API-001", "TC-IOS-SESS-001"]),
    ),
    "privacy-focused": AssessmentProfile(
        name="privacy-focused",
        description="Privacy permissions, tracker SDKs, local storage leakage, and backup/log exposure.",
        intended_use="Privacy assessment",
        modules=["acquisition", "plist_auditor", "permissions_auditor", "secrets_scanner", "dast_storage_and_logs"],
        included_testcases=["TC-IOS-PLAT-001", "TC-IOS-SEC-001", "TC-IOS-PRIV-001", "TC-IOS-STOR-001"],
        excluded_testcases=_exclude(["TC-IOS-PLAT-001", "TC-IOS-SEC-001", "TC-IOS-PRIV-001", "TC-IOS-STOR-001"]),
    ),
    "retest": AssessmentProfile(
        name="retest",
        description="Re-executes automated checks and compares findings against a baseline assessment.",
        intended_use="Remediation assessment",
        modules=[
            "acquisition",
            "macho_inspector",
            "plist_auditor",
            "secrets_scanner",
            "permissions_auditor",
            "dependency_scanner",
            "source_scanner",
            "dast_storage_and_logs",
            "api_analyzer",
        ],
        included_testcases=[
            "TC-IOS-BIN-001",
            "TC-IOS-CRYPTO-001",
            "TC-IOS-NET-001",
            "TC-IOS-NET-002",
            "TC-IOS-PLAT-001",
            "TC-IOS-AASA-001",
            "TC-IOS-SEC-001",
            "TC-IOS-PRIV-001",
            "TC-IOS-SC-001",
            "TC-IOS-SRC-001",
            "TC-IOS-STOR-001",
            "TC-IOS-API-001",
            "TC-IOS-SESS-001",
        ],
        excluded_testcases=_exclude(
            [
                "TC-IOS-BIN-001",
                "TC-IOS-CRYPTO-001",
                "TC-IOS-NET-001",
                "TC-IOS-NET-002",
                "TC-IOS-PLAT-001",
                "TC-IOS-AASA-001",
                "TC-IOS-SEC-001",
                "TC-IOS-PRIV-001",
                "TC-IOS-SC-001",
                "TC-IOS-SRC-001",
                "TC-IOS-STOR-001",
                "TC-IOS-API-001",
                "TC-IOS-SESS-001",
            ]
        ),
    ),
    "custom": AssessmentProfile(
        name="custom",
        description="Tester-selected modules for tailored engagements.",
        intended_use="Special engagements",
        modules=["acquisition", "macho_inspector", "plist_auditor", "secrets_scanner"],
        included_testcases=list(ALL_TESTCASE_IDS),
        excluded_testcases=[],
    ),
}


_MODULE_TO_TESTCASES: Dict[str, List[str]] = {
    "macho_inspector": ["TC-IOS-BIN-001", "TC-IOS-CRYPTO-001"],
    "plist_auditor": ["TC-IOS-NET-001", "TC-IOS-PLAT-001", "TC-IOS-AASA-001"],
    "secrets_scanner": ["TC-IOS-SEC-001"],
    "permissions_auditor": ["TC-IOS-PRIV-001"],
    "dependency_scanner": ["TC-IOS-SC-001"],
    "source_scanner": ["TC-IOS-SRC-001"],
    "dast_storage_and_logs": ["TC-IOS-STOR-001"],
    "frida_runtime": ["TC-IOS-AUTH-001", "TC-IOS-WEB-001", "TC-IOS-STOR-002", "TC-IOS-CRASH-001"],
    "api_analyzer": ["TC-IOS-NET-002", "TC-IOS-API-001", "TC-IOS-SESS-001"],
}


def get_profile(name: str, custom_modules: Optional[List[str]] = None) -> AssessmentProfile:
    key = name.strip().lower()
    if key not in PROFILES:
        raise AssessmentConfigError(f"Unknown assessment profile '{name}'. Available: {', '.join(sorted(PROFILES))}")
    base = PROFILES[key]
    if key == "custom" and custom_modules:
        included: List[str] = []
        for mod in custom_modules:
            for tc_id in _MODULE_TO_TESTCASES.get(mod, []):
                if tc_id not in included:
                    included.append(tc_id)
        if not included:
            included = list(base.included_testcases)
        return AssessmentProfile(
            name=base.name,
            description=base.description,
            intended_use=base.intended_use,
            modules=list(custom_modules),
            included_testcases=included,
            excluded_testcases=_exclude(included),
            requires_device=any(m in {"dast_storage_and_logs", "frida_runtime"} for m in custom_modules),
            requires_jailbreak="frida_runtime" in custom_modules,
        )
    return base


def environment_capability_matrix() -> Dict[str, Any]:
    """Documents realistic host OS and device testing parity (Section 6.2)."""
    os_name = platform.system()
    return {
        "host_os": os_name,
        "offline_ipa_sast": True,
        "source_code_sast": True,
        "sbom_and_advisories": True,
        "api_spec_analysis": True,
        "html_pdf_reporting": True,
        "ios_simulator_dast": os_name == "Darwin",
        "physical_device_syslog_and_afc": True,
        "full_frida_runtime_instrumentation": "Requires physical jailbroken device (or FridaGadget-embedded IPA) with frida-server",
        "non_jailbroken_device_limitations": [
            "Sandbox container access restricted to VendDocuments when get-task-allow=false",
            "System-wide Keychain dumping and arbitrary process injection unavailable without jailbreak or FridaGadget",
        ],
    }
