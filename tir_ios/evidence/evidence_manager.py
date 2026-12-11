"""Evidence collection, redaction, dual raw/redacted storage, integrity hashing, and ZIP packaging engine (M17)."""

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional
import uuid
import zipfile

from tir_ios.core.exceptions import ValidationError


_MASK_PATTERNS = [
    (re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b"), lambda m: f"{m.group(0)[:4]}...{m.group(0)[-4:]}"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), lambda m: f"{m.group(0)[:8]}...{m.group(0)[-4:]}"),
    (re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,99}\b"), lambda m: f"{m.group(0)[:8]}...{m.group(0)[-4:]}"),
    (re.compile(r"\brzp_(?:live|test)_[0-9A-Za-z]{14,}\b"), lambda m: f"{m.group(0)[:8]}...{m.group(0)[-4:]}"),
    (re.compile(r"(?i)((?:password|passwd|pwd|secret|access_token|refresh_token|api_key|otp|pin_code)['\"]?\s*[:=]\s*['\"]?)([^\s&\"',}{]{4,})"), lambda m: f"{m.group(1)}{m.group(2)[:2]}****"),
]


@dataclass
class EvidenceItem:
    evidence_id: str
    testcase_id: str
    finding_id: str
    artifact_type: str
    description: str
    timestamp: str
    environment: Dict[str, Any]
    sha256: str
    content_preview: str
    file_path: str = ""
    redacted: bool = True
    engagement_id: str = ""
    source: str = "TIRiOS"
    verification_status: str = "Verified"
    redacted_file_path: str = ""
    redacted_sha256: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class EvidenceManager:
    """
    Manages auditable evidence artifacts with raw custody preservation, separate
    client-safe redacted copies, SHA-256 verification, manifest persistence, and ZIP export.
    """

    def __init__(
        self,
        evidence_dir: Path,
        environment: Optional[Dict[str, Any]] = None,
        redact: bool = True,
        engagement_id: str = "",
    ):
        self.evidence_dir = Path(evidence_dir)
        self.raw_dir = self.evidence_dir / "raw"
        self.redacted_dir = self.evidence_dir / "redacted"
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        self.redacted_dir.mkdir(parents=True, exist_ok=True)
        self.environment = environment or {"mode": "offline"}
        self.redact = redact
        self.engagement_id = engagement_id
        self._items: Dict[str, EvidenceItem] = {}

    @staticmethod
    def mask_sensitive(text: str) -> str:
        masked = text
        for pattern, repl in _MASK_PATTERNS:
            masked = pattern.sub(repl, masked)
        return masked

    def record_text_evidence(
        self,
        testcase_id: str,
        finding_id: str,
        artifact_type: str,
        description: str,
        content: str,
        filename_hint: str = "evidence.txt",
        source: str = "TIRiOS",
    ) -> EvidenceItem:
        if not finding_id:
            raise ValidationError("Evidence must be associated with a non-empty finding_id.")

        ev_id = f"EV-{uuid.uuid4().hex[:10].upper()}"
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", filename_hint)

        raw_bytes = content.encode("utf-8")
        raw_digest = hashlib.sha256(raw_bytes).hexdigest()
        raw_path = self.raw_dir / f"{ev_id}_{safe_name}"
        raw_path.write_bytes(raw_bytes)

        redacted_text = self.mask_sensitive(content) if self.redact else content
        redacted_bytes = redacted_text.encode("utf-8")
        redacted_digest = hashlib.sha256(redacted_bytes).hexdigest()
        redacted_path = self.redacted_dir / f"{ev_id}_{safe_name}"
        redacted_path.write_bytes(redacted_bytes)

        item = EvidenceItem(
            evidence_id=ev_id,
            engagement_id=self.engagement_id,
            testcase_id=testcase_id or "UNASSIGNED",
            finding_id=finding_id,
            artifact_type=artifact_type,
            description=description,
            timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            environment=dict(self.environment),
            sha256=raw_digest,
            content_preview=redacted_text[:300],
            file_path=str(raw_path),
            redacted=self.redact,
            source=source,
            verification_status="Verified",
            redacted_file_path=str(redacted_path),
            redacted_sha256=redacted_digest,
        )
        self._items[ev_id] = item
        return item

    def attach_file_evidence(
        self,
        testcase_id: str,
        finding_id: str,
        artifact_type: str,
        description: str,
        source_file: Path,
        source: str = "TIRiOS",
    ) -> EvidenceItem:
        src = Path(source_file)
        if not src.is_file():
            raise FileNotFoundError(f"Evidence source file not found: {src}")
        raw = src.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        ev_id = f"EV-{uuid.uuid4().hex[:10].upper()}"
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", src.name)
        dest_raw = self.raw_dir / f"{ev_id}_{safe_name}"
        dest_raw.write_bytes(raw)
        dest_red = self.redacted_dir / f"{ev_id}_{safe_name}"
        dest_red.write_bytes(raw)

        item = EvidenceItem(
            evidence_id=ev_id,
            engagement_id=self.engagement_id,
            testcase_id=testcase_id or "UNASSIGNED",
            finding_id=finding_id,
            artifact_type=artifact_type,
            description=description,
            timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            environment=dict(self.environment),
            sha256=digest,
            content_preview=f"Binary/File artifact ({len(raw)} bytes)",
            file_path=str(dest_raw),
            redacted=False,
            source=source,
            verification_status="Verified",
            redacted_file_path=str(dest_red),
            redacted_sha256=digest,
        )
        self._items[ev_id] = item
        return item

    def get_for_finding(self, finding_id: str) -> List[EvidenceItem]:
        """Returns only evidence explicitly linked to finding_id, preventing unrelated evidence leakage."""
        return [item for item in self._items.values() if item.finding_id == finding_id]

    def list_items(self) -> List[EvidenceItem]:
        return list(self._items.values())

    @classmethod
    def from_items(
        cls,
        evidence_dir: Path,
        items: List[Any],
        environment: Optional[Dict[str, Any]] = None,
        redact: bool = True,
        engagement_id: str = "",
    ) -> "EvidenceManager":
        mgr = cls(evidence_dir=evidence_dir, environment=environment, redact=redact, engagement_id=engagement_id)
        for raw_item in items:
            item = raw_item if isinstance(raw_item, EvidenceItem) else EvidenceItem(**raw_item)
            if not item.engagement_id and engagement_id:
                item.engagement_id = engagement_id
            mgr._items[item.evidence_id] = item
        return mgr

    def save_manifest(self) -> Path:
        manifest = {
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tool_version": "1.0.0",
            "engagement_id": self.engagement_id,
            "environment": self.environment,
            "total_items": len(self._items),
            "items": [item.to_dict() for item in self._items.values()],
        }
        mpath = self.evidence_dir / "manifest.json"
        mpath.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        return mpath

    def verify_integrity(self) -> Dict[str, Any]:
        """Verifies stored raw and redacted evidence files match recorded SHA-256 digests."""
        mismatches: List[str] = []
        missing: List[str] = []
        checked = 0
        for ev_id, item in self._items.items():
            p = Path(item.file_path) if item.file_path else None
            if p is None or not p.is_file():
                missing.append(ev_id)
                item.verification_status = "Missing"
                continue
            checked += 1
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            if actual != item.sha256:
                mismatches.append(ev_id)
                item.verification_status = "Tampered"
                continue

            if item.redacted_file_path and item.redacted_sha256:
                rp = Path(item.redacted_file_path)
                if not rp.is_file():
                    missing.append(ev_id)
                    item.verification_status = "Missing"
                    continue
                if hashlib.sha256(rp.read_bytes()).hexdigest() != item.redacted_sha256:
                    mismatches.append(ev_id)
                    item.verification_status = "Tampered"
                    continue

            item.verification_status = "Verified"

        return {
            "verified": len(mismatches) == 0 and len(missing) == 0,
            "checked": checked,
            "mismatches": mismatches,
            "missing": missing,
        }

    @staticmethod
    def verify_evidence_zip(zip_path: Path) -> Dict[str, Any]:
        """Validates chain-of-custody SHA-256 digests inside an exported Evidence ZIP."""
        with zipfile.ZipFile(Path(zip_path), "r") as zf:
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            mismatches: List[str] = []
            missing: List[str] = []
            checked = 0
            names = set(zf.namelist())
            for item in manifest.get("items", []):
                ev_id = item["evidence_id"]
                arc_name = item.get("zip_artifact_path") or f"artifacts/{Path(item['file_path']).name}"
                expected_hash = item.get("zip_artifact_sha256") or item["sha256"]
                if arc_name not in names:
                    missing.append(ev_id)
                    continue
                checked += 1
                actual = hashlib.sha256(zf.read(arc_name)).hexdigest()
                if actual != expected_hash:
                    mismatches.append(ev_id)
        return {
            "verified": len(mismatches) == 0 and len(missing) == 0,
            "checked": checked,
            "mismatches": mismatches,
            "missing": missing,
        }

    def export_evidence_zip(self, zip_path: Path, include_raw: bool = False) -> Path:
        """
        Packages evidence into a ZIP archive. By default exports separate client-safe
        redacted copies while keeping unredacted originals in the local custody directory.
        """
        out_zip = Path(zip_path).resolve()
        out_zip.parent.mkdir(parents=True, exist_ok=True)
        self.save_manifest()

        manifest_items: List[Dict[str, Any]] = []
        with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
            for item in self._items.values():
                client_src = Path(item.redacted_file_path) if (self.redact and item.redacted_file_path and Path(item.redacted_file_path).is_file()) else Path(item.file_path)
                entry = item.to_dict()
                if client_src.is_file():
                    arc_name = f"artifacts/{client_src.name}"
                    zf.write(client_src, arcname=arc_name)
                    entry["zip_artifact_path"] = arc_name
                    entry["zip_artifact_sha256"] = hashlib.sha256(client_src.read_bytes()).hexdigest()
                if include_raw and item.file_path and Path(item.file_path).is_file():
                    raw_src = Path(item.file_path)
                    zf.write(raw_src, arcname=f"raw/{raw_src.name}")
                manifest_items.append(entry)

            manifest = {
                "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "tool_version": "1.0.0",
                "engagement_id": self.engagement_id,
                "environment": self.environment,
                "client_redacted_export": self.redact,
                "includes_raw_originals": include_raw,
                "total_items": len(manifest_items),
                "items": manifest_items,
            }
            zf.writestr("manifest.json", json.dumps(manifest, indent=2))
        return out_zip
