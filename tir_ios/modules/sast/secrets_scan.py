from __future__ import annotations

from collections import Counter
import math
from pathlib import Path
import re
from typing import Dict, Iterable, List, Set, Tuple
import lief

from tir_ios.core.ipa_extractor import safe_plist_loads
from tir_ios.core.models import Finding, Severity
from tir_ios.core.rule_registry import RuleRegistry


# Tuple: (compiled_regex, severity_override_or_None, specific_remediation)
SECRET_PATTERNS: Dict[str, Tuple[re.Pattern[str], Severity | None, str]] = {
    "AWS Access Key ID": (
        re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b"),
        Severity.CRITICAL,
        "Rotate the compromised IAM key immediately and migrate mobile authentication to AWS Cognito or temporary STS credentials.",
    ),
    "PEM Private Key": (
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        Severity.CRITICAL,
        "Remove embedded private keys from the app bundle; generate device-specific keys inside the iOS Secure Enclave / Keychain.",
    ),
    "Google / Firebase API Key": (
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        Severity.MEDIUM,
        "Restrict the API key by iOS Bundle ID in Google Cloud Console (APIs & Services -> Credentials), limit permitted APIs, and enforce Firebase App Check (DeviceCheck / App Attest).",
    ),
    "Stripe Secret / Restricted Key": (
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,99}\b"),
        Severity.CRITICAL,
        "Never embed Stripe secret keys in client apps; route payment intent creation through a backend server and use publishable keys (pk_*) only.",
    ),
    "Razorpay API / Secret Key": (
        re.compile(r"\brzp_(?:live|test)_[0-9A-Za-z]{14,}\b"),
        Severity.HIGH,
        "Rotate Razorpay credentials, keep key_secret strictly on the backend server for signature/order verification, and restrict client checkout identifiers.",
    ),
    "GitHub Personal Access Token": (
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255}\b"),
        Severity.HIGH,
        "Revoke the token in GitHub developer settings and remove build-time tokens from bundled configuration files.",
    ),
    "Slack Token / Webhook": (
        re.compile(r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,32}\b"),
        Severity.HIGH,
        "Revoke the Slack token and move webhook integrations to a server-side notification service.",
    ),
    "Hardcoded Bearer / JWT Token": (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        Severity.HIGH,
        "Remove static JWT tokens from bundle assets; fetch short-lived tokens dynamically at runtime and store them in the iOS Keychain.",
    ),
    "Generic Hardcoded Secret Assignment": (
        re.compile(
            r"(?i)(?:api[_-]?key|client[_-]?secret|auth[_-]?token|password|passwd|secret[_-]?key|private[_-]?key)"
            r"[\"']?\s*[:=]\s*[\"']([A-Za-z0-9+/=_\-]{16,128})[\"']"
        ),
        Severity.HIGH,
        "Externalize static credentials to a secure backend token-exchange flow rather than hardcoding secrets in client code or plists.",
    ),
    "Internal / Staging Backend URL": (
        re.compile(
            r"https?://(?:[a-zA-Z0-9\-]+\.)*(?:internal|staging|dev|uat|qa|sandbox|local|corp)\.[a-zA-Z0-9.\-]+"
            r"|https?://(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d+)?"
        ),
        Severity.LOW,
        "Strip non-production staging URLs and internal RFC1918 IP addresses from release builds via build configurations.",
    ),
}

SCANNABLE_EXTENSIONS = {".plist", ".json", ".js", ".xml", ".strings", ".yaml", ".yml", ".config", ".env", ".xcconfig"}
UUID_PATTERN = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_HASH_PATTERN = re.compile(r"^[0-9a-fA-F]{32,128}$")
CANDIDATE_TOKEN_PATTERN = re.compile(r"\b[A-Za-z0-9+/=_\-]{24,128}\b")
_ENTROPY_SKIP_PATH_FRAGMENTS = (
    "/lotties/",
    "/animations/",
    ".momd/",
    "googlemaps.bundle/",
    "wakelock_plus/assets/no_sleep.js",
    ".lproj/",
)
_CHARSET_NOISE_RUNS = (
    "0123456789",
    "abcdefghij",
    "ABCDEFGHIJ",
    "0oO1",
)
_MEDIA_BASE64_PREFIXES = ("iVBOR", "/9j/4AA", "Qk0", "SUkq", "JVBER")


class SecretsScanner:
    def __init__(
        self,
        app_dir: Path,
        main_binary_path: Path,
        entropy_threshold: float = 4.6,
        max_file_size_bytes: int = 5 * 1024 * 1024,
        registry: RuleRegistry | None = None,
    ):
        self.app_dir = Path(app_dir)
        self.main_binary_path = Path(main_binary_path)
        self.entropy_threshold = entropy_threshold
        self.max_file_size_bytes = max_file_size_bytes
        self.registry = registry or RuleRegistry.default()
        self._seen_fingerprints: Set[Tuple[str, str, str]] = set()

    def run_all(self) -> List[Finding]:
        findings: List[Finding] = []

        macho_rel = f"Payload/{self.app_dir.name}/{self.main_binary_path.name}"
        for text_chunk in self._extract_macho_strings(self.main_binary_path):
            findings.extend(self._scan_text(text_chunk, location=macho_rel, allow_entropy=True))

        # Flutter apps store Dart strings/endpoints inside Frameworks/App.framework/App
        flutter_app_bin = self.app_dir / "Frameworks" / "App.framework" / "App"
        if flutter_app_bin.is_file() and flutter_app_bin != self.main_binary_path:
            flutter_rel = f"Payload/{self.app_dir.name}/Frameworks/App.framework/App"
            for text_chunk in self._extract_macho_strings(flutter_app_bin):
                findings.extend(self._scan_text(text_chunk, location=flutter_rel, allow_entropy=False))

        findings.extend(self._audit_debug_and_staging_artifacts())

        for file_path in self.app_dir.rglob("*"):
            if not file_path.is_file() or file_path == self.main_binary_path:
                continue
            if file_path.suffix.lower() not in SCANNABLE_EXTENSIONS:
                continue
            if file_path.stat().st_size > self.max_file_size_bytes:
                continue

            rel_path = f"Payload/{self.app_dir.name}/{file_path.relative_to(self.app_dir).as_posix()}"
            content = self._read_asset_as_text(file_path)
            if content:
                allow_entropy = self._should_scan_entropy(rel_path, content)
                findings.extend(self._scan_text(content, location=rel_path, allow_entropy=allow_entropy))

        return findings

    def _audit_debug_and_staging_artifacts(self) -> List[Finding]:
        """Detects .dSYM, .map, .xcconfig, bundled certs (.p12/.pfx/.pem/.mobileconfig), pre-populated DBs & hot-patch SDKs."""
        from tir_ios.modules.dast.storage_monitor import SandboxStorageMonitor

        findings: List[Finding] = []
        debug_suffixes = {".map", ".xcconfig"}
        cert_suffixes = {".p12", ".pfx", ".pem", ".cer", ".der", ".mobileconfig"}
        hotpatch_markers = ("jspatch", "codepush", "exupdates", "expoupdates", "msaccodepush")
        for path in sorted(self.app_dir.rglob("*")):
            rel = f"Payload/{self.app_dir.name}/{path.relative_to(self.app_dir).as_posix()}"
            low = path.name.lower()
            if path.is_dir() and low.endswith(".dsym"):
                fp = ("DEBUG_ARTIFACT", rel, "dSYM")
                if fp not in self._seen_fingerprints:
                    self._seen_fingerprints.add(fp)
                    findings.append(
                        self.registry.build_finding(
                            rule_id="TIR-IOS-SAST-031",
                            location=rel,
                            evidence=f"Debug symbol bundle (.dSYM) shipped inside release IPA: {path.name}",
                            title_suffix="(Bundled dSYM Debug Symbols)",
                            severity_override=Severity.MEDIUM,
                        )
                    )
            elif path.is_dir() and any(hp in low for hp in hotpatch_markers):
                fp = ("HOTPATCH_SDK", rel, low)
                if fp not in self._seen_fingerprints:
                    self._seen_fingerprints.add(fp)
                    findings.append(
                        self.registry.build_finding(
                            rule_id="TIR-IOS-SAST-036",
                            location=rel,
                            evidence=f"Remote hot-patch / dynamic code update framework bundled: {path.name} (verify payload signature enforcement).",
                            title_suffix="(Remote Hot-Patch / Dynamic Update SDK)",
                            severity_override=Severity.MEDIUM,
                        )
                    )
            elif path.is_file() and (path.suffix.lower() in debug_suffixes or low.endswith(".js.map")):
                fp = ("DEBUG_ARTIFACT", rel, path.suffix.lower())
                if fp not in self._seen_fingerprints:
                    self._seen_fingerprints.add(fp)
                    findings.append(
                        self.registry.build_finding(
                            rule_id="TIR-IOS-SAST-031",
                            location=rel,
                            evidence=f"Build/source-map artifact shipped inside release IPA: {path.name}",
                            title_suffix=f"(Bundled {path.suffix or '.map'} Artifact)",
                            severity_override=Severity.LOW,
                        )
                    )
            elif path.is_file() and path.suffix.lower() in cert_suffixes:
                fp = ("EMBEDDED_CERT_OR_PROFILE", rel, path.suffix.lower())
                if fp not in self._seen_fingerprints:
                    self._seen_fingerprints.add(fp)
                    is_priv_material = path.suffix.lower() in {".p12", ".pfx", ".pem"}
                    findings.append(
                        self.registry.build_finding(
                            rule_id="TIR-IOS-SAST-020" if is_priv_material else "TIR-IOS-SAST-032",
                            location=rel,
                            evidence=f"Bundled cryptographic certificate/key or configuration profile shipped in IPA: {path.name}",
                            title_suffix=f"(Bundled {path.suffix} Artifact)",
                            severity_override=Severity.HIGH if path.suffix.lower() in {".p12", ".pfx"} else Severity.LOW,
                        )
                    )
            elif path.is_file() and path.suffix.lower() in {".sqlite", ".sqlite3", ".db"} and path.stat().st_size <= self.max_file_size_bytes:
                try:
                    head = path.read_bytes()[:16]
                    if head.startswith(b"SQLite format 3\x00"):
                        db_text = SandboxStorageMonitor._dump_sqlite_text(path)
                        if db_text:
                            findings.extend(self._scan_text(db_text, location=rel, allow_entropy=False))
                except Exception:
                    pass
        return findings

    def extract_macho_strings(
        self, binary_path: Path | None = None, max_section_bytes: int = 20 * 1024 * 1024
    ) -> Iterable[str]:
        target_bin = binary_path or self.main_binary_path
        fat_binary = lief.MachO.parse(str(target_bin))
        if not fat_binary:
            return []

        extracted: List[str] = []
        for binary in fat_binary:
            for section in binary.sections:
                if section.name in {"__cstring", "__dart_rodata"}:
                    raw = bytes(section.content)[:max_section_bytes]
                    for chunk in raw.split(b"\x00"):
                        if len(chunk) >= 8:
                            try:
                                extracted.append(chunk.decode("utf-8"))
                            except UnicodeDecodeError:
                                continue
                elif section.name == "__ustring":
                    raw = bytes(section.content)[:max_section_bytes]
                    for chunk in raw.split(b"\x00\x00"):
                        if len(chunk) % 2 == 1:
                            chunk += b"\x00"
                        if len(chunk) >= 16:
                            try:
                                decoded = chunk.decode("utf-16-le").strip("\x00")
                                if len(decoded) >= 8:
                                    extracted.append(decoded)
                            except UnicodeDecodeError:
                                continue
        return ["\n".join(extracted)]

    def _extract_macho_strings(self, binary_path: Path | None = None) -> Iterable[str]:
        return self.extract_macho_strings(binary_path=binary_path)

    @staticmethod
    def read_asset_as_text(file_path: Path) -> str:
        try:
            raw = file_path.read_bytes()
            if file_path.suffix.lower() in {".plist", ".strings"} and raw.startswith(b"bplist"):
                parsed = safe_plist_loads(raw, str(file_path.name))
                return SecretsScanner._flatten_plist(parsed)
            return raw.decode("utf-8", errors="ignore")
        except Exception:
            return ""

    @staticmethod
    def _read_asset_as_text(file_path: Path) -> str:
        return SecretsScanner.read_asset_as_text(file_path)

    @staticmethod
    def _flatten_plist(obj: object, prefix: str = "") -> str:
        lines: List[str] = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                key_path = f"{prefix}.{k}" if prefix else str(k)
                lines.append(SecretsScanner._flatten_plist(v, key_path))
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                lines.append(SecretsScanner._flatten_plist(item, f"{prefix}[{idx}]"))
        else:
            lines.append(f'{prefix} = "{obj}"')
        return "\n".join(lines)

    def _scan_text(self, text: str, location: str, allow_entropy: bool) -> List[Finding]:
        results: List[Finding] = []
        matched_masked: Set[str] = set()

        # Pass 1: Deterministic Regex Signatures
        for rule_name, (pattern, severity_override, remediation) in SECRET_PATTERNS.items():
            for match in pattern.finditer(text):
                matched_val = match.group(1) if match.lastindex else match.group(0)
                masked = self._mask_secret(matched_val)
                matched_masked.add(masked)
                fingerprint = (rule_name, location, masked)
                if fingerprint in self._seen_fingerprints:
                    continue
                self._seen_fingerprints.add(fingerprint)

                finding = self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-020",
                    location=location,
                    evidence=f"Matched {rule_name}: {masked}",
                    title_suffix=f"({rule_name})",
                    severity_override=severity_override,
                    patching_recommendation=remediation,
                )
                finding.remediation = remediation
                results.append(finding)

        # Pass 2: Shannon Entropy Scanner on Standalone Tokens
        if allow_entropy:
            for candidate in CANDIDATE_TOKEN_PATTERN.findall(text):
                if self._is_noise_token(candidate):
                    continue
                masked = self._mask_secret(candidate)
                if masked in matched_masked:
                    continue
                entropy = self.shannon_entropy(candidate)
                if entropy >= self.entropy_threshold:
                    fingerprint = ("HIGH_ENTROPY", location, masked)
                    if fingerprint in self._seen_fingerprints:
                        continue
                    self._seen_fingerprints.add(fingerprint)

                    results.append(
                        self.registry.build_finding(
                            rule_id="TIR-IOS-SAST-021",
                            location=location,
                            evidence=f"Token '{masked}' (length={len(candidate)}, Shannon entropy={entropy:.2f} bits/char).",
                        )
                    )

        return results

    @staticmethod
    def _should_scan_entropy(rel_path: str, content: str) -> bool:
        low_path = rel_path.lower()
        if any(frag in low_path for frag in _ENTROPY_SKIP_PATH_FRAGMENTS):
            return False
        if "data:image/" in content or "data:video/" in content or "data:audio/" in content:
            return False
        if low_path.endswith(".json"):
            head = content[:2048]
            if all(marker in head for marker in ('"v"', '"fr"', '"layers"')):
                return False
        return True

    @staticmethod
    def shannon_entropy(data: str) -> float:
        if not data:
            return 0.0
        counts = Counter(data)
        length = len(data)
        return -sum((count / length) * math.log2(count / length) for count in counts.values())

    @staticmethod
    def _is_noise_token(token: str) -> bool:
        if UUID_PATTERN.match(token) or HEX_HASH_PATTERN.match(token):
            return True
        if token.startswith(("_OBJC_", "$s", "_$s", "_TtC", "_TtP", "_TtG", "_T0", "com.apple.", "NS", "UI", "WK", "CF")):
            return True
        if token.startswith(_MEDIA_BASE64_PREFIXES) or token.endswith("QmCC"):
            return True
        if any(run in token for run in _CHARSET_NOISE_RUNS):
            return True
        has_upper = any(c.isupper() for c in token)
        has_lower = any(c.islower() for c in token)
        has_digit = any(c.isdigit() for c in token)
        return not (has_digit and (has_upper or has_lower))

    @staticmethod
    def _mask_secret(secret: str) -> str:
        if len(secret) <= 10:
            return secret[:2] + "*" * (len(secret) - 2)
        return f"{secret[:4]}...{secret[-4:]}"