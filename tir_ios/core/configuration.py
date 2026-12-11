from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Dict, List, Optional


class AnalyzerPlugin(ABC):
    """Extensibility interface for custom iOS / cross-platform security analyzers."""

    name: str = "custom_plugin"
    phase: str = "SAST"

    def supports(self, inventory: Any) -> bool:
        return True

    @abstractmethod
    def analyze(self, target_dir: Path, inventory: Any, registry: Any) -> List[Any]:
        """Executes plugin logic and returns Finding instances."""


@dataclass
class AssessmentConfig:
    """Runtime configuration for a TIRiOS security assessment engagement."""

    engagement_id: str = "ENG-IOS-DEFAULT"
    client_name: str = "Internal Security Assessment"
    profile: str = "standard"
    offline_mode: bool = True
    redact_evidence: bool = True
    enable_external_ai: bool = False  # Disabled by default per SOW security controls
    workspace_dir: Path = field(default_factory=lambda: Path("reports"))
    db_path: Path = field(default_factory=lambda: Path("reports") / "tirios.db")
    evidence_dir: Path = field(default_factory=lambda: Path("reports") / "evidence")
    custom_modules: List[str] = field(default_factory=list)
    target_domains: List[str] = field(default_factory=list)
    advisory_db_path: Optional[Path] = None
    custom_rules_path: Optional[Path] = None
    enable_semgrep: bool = False
    plugins: List[AnalyzerPlugin] = field(default_factory=list)
    authorized_scope_hosts: List[str] = field(default_factory=list)
    active_testing_authorized: bool = False
    enable_ipa_cache: bool = True
    extra: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_json_file(cls, path: Path) -> "AssessmentConfig":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            engagement_id=data.get("engagement_id", "ENG-IOS-DEFAULT"),
            client_name=data.get("client_name", "Internal Security Assessment"),
            profile=data.get("profile", "standard"),
            offline_mode=bool(data.get("offline_mode", True)),
            redact_evidence=bool(data.get("redact_evidence", True)),
            enable_external_ai=bool(data.get("enable_external_ai", False)),
            workspace_dir=Path(data.get("workspace_dir", "reports")),
            db_path=Path(data.get("db_path", "reports/tirios.db")),
            evidence_dir=Path(data.get("evidence_dir", "reports/evidence")),
            custom_modules=list(data.get("custom_modules", [])),
            target_domains=list(data.get("target_domains", [])),
            advisory_db_path=Path(data["advisory_db_path"]) if data.get("advisory_db_path") else None,
            custom_rules_path=Path(data["custom_rules_path"]) if data.get("custom_rules_path") else None,
            enable_semgrep=bool(data.get("enable_semgrep", False)),
            authorized_scope_hosts=list(data.get("authorized_scope_hosts", [])),
            active_testing_authorized=bool(data.get("active_testing_authorized", False)),
            enable_ipa_cache=bool(data.get("enable_ipa_cache", True)),
            extra=dict(data.get("extra", {})),
        )
