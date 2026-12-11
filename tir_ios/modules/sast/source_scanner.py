"""M02/M10/M11: Static Swift, Objective-C, C/C++, Dart/Flutter, and React Native source scanner + symbol mapper."""

from __future__ import annotations

from pathlib import Path
import json
import re
import shutil
import subprocess
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
import lief

from tir_ios.core.models import Finding, Severity
from tir_ios.core.rule_registry import RuleRegistry


SOURCE_PATTERNS: Dict[str, Tuple[re.Pattern[str], Severity, str, str]] = {
    "Insecure NSKeyedUnarchiver Deserialization": (
        re.compile(r"NSKeyedUnarchiver\.(?:unarchiveObject|unarchivedObject)\s*\(|requiresSecureCoding\s*=\s*false"),
        Severity.HIGH,
        "Use NSKeyedUnarchiver.unarchivedObject(ofClasses:from:) with NSSecureCoding enabled.",
        "MASVS-CODE-4",
    ),
    "Raw SQL String Interpolation / Concatenation": (
        re.compile(r"(?i)(?:sqlite3_exec|sqlite3_prepare(?:_v2)?|executeQuery|rawQuery)\s*\([^)]*(?:\\\(|%s|%@|\+\s*[a-zA-Z_])"),
        Severity.HIGH,
        "Use parameterized SQLite statements (sqlite3_bind_*) instead of string interpolation.",
        "MASVS-CODE-4",
    ),
    "Insecure TLS / Server Trust Bypass Override": (
        re.compile(r"SecTrustEvaluate\s*\(|allowsAnyHTTPSCertificateForHost|URLCredential\s*\(\s*trust\s*:"),
        Severity.HIGH,
        "Remove unconditional URLCredential(trust:) overrides and enforce standard TLS + SPKI pinning.",
        "MASVS-NETWORK-2",
    ),
    "Weak Cryptographic Algorithm or ECB Mode": (
        re.compile(r"(?:CC_MD5|CC_SHA1|Insecure\.MD5|Insecure\.SHA1|kCCAlgorithmDES|kCCAlgorithm3DES|kCCAlgorithmRC4|kCCOptionECBMode)"),
        Severity.HIGH,
        "Migrate to CryptoKit SHA256/SHA512 and AES.GCM or ChaChaPoly.",
        "MASVS-CRYPTO-1",
    ),
    "Hardcoded Static IV or Encryption Key": (
        re.compile(r"(?i)(?:let|var|static|const)\s+[a-z0-9_]*(?:aesKey|encryptionKey|cipherKey|staticIV|initVector)[a-z0-9_]*\s*=\s*[\"'][^\"']{8,}[\"']"),
        Severity.CRITICAL,
        "Never hardcode encryption keys or static IVs in source code; derive/store keys in Keychain/Secure Enclave.",
        "MASVS-CRYPTO-2",
    ),
    "Insecure Random Number Generator": (
        re.compile(r"\b(?:arc4random|drand48|rand\s*\(|srand\s*\()"),
        Severity.LOW,
        "Use SecRandomCopyBytes() for security-sensitive tokens, keys, or nonces.",
        "MASVS-CRYPTO-1",
    ),
    "Unsafe C Memory Function in Native Bridge": (
        re.compile(r"\b(?:strcpy|strcat|sprintf|vsprintf|gets)\s*\("),
        Severity.HIGH,
        "Replace unbounded C string/buffer functions with bounds-checked alternatives (strlcpy, snprintf) or Swift safe APIs.",
        "MASVS-CODE-4",
    ),
    "WKWebView Unsafe JavaScript / Universal File Access": (
        re.compile(r"allowUniversalAccessFromFileURLs|allowFileAccessFromFileURLs|javaScriptCanOpenWindowsAutomatically\s*=\s*true|UIWebView\b"),
        Severity.MEDIUM,
        "Use hardened WKWebView without universal/file URL access and migrate away from deprecated UIWebView.",
        "MASVS-PLATFORM-2",
    ),
    "Sensitive Data Written to NSLog / print": (
        re.compile(r"(?i)(?:NSLog|print|debugPrint)\s*\([^)]*(?:password|token|secret|authorization|session|bearer)"),
        Severity.MEDIUM,
        "Strip debug logging of credentials/tokens in Release builds and mark OSLog interpolations as .private.",
        "MASVS-STORAGE-2",
    ),
    "Event-Only LAContext Biometrics Without Keychain ACL": (
        re.compile(r"\.evaluatePolicy\s*\("),
        Severity.LOW,
        "Ensure biometric checks unlock Keychain secrets protected by SecAccessControlCreateWithFlags rather than relying solely on boolean callbacks.",
        "MASVS-AUTH-2",
    ),
    "Deep Link / URL Scheme Handling Without Host Validation": (
        re.compile(r"func\s+application\s*\([^)]*open\s+url\s*:|application:openURL:options:"),
        Severity.INFO,
        "Validate URL scheme, host, path, and parameters before routing deep-link actions or authenticating users.",
        "MASVS-PLATFORM-1",
    ),
    "Flutter TLS Certificate Verification Bypass (badCertificateCallback)": (
        re.compile(r"badCertificateCallback\s*="),
        Severity.CRITICAL,
        "Remove badCertificateCallback overrides that return true; enforce valid TLS chains and SPKI pinning via SecurityContext.",
        "MASVS-NETWORK-2",
    ),
    "Flutter / React Native Cleartext Token or PII Storage": (
        re.compile(r"(?i)(?:SharedPreferences|sharedPrefs|prefs|AsyncStorage)\.(?:setString|setItem|multiSet)\s*\([^)]*(?:token|password|secret|auth|session|pin|otp)"),
        Severity.HIGH,
        "Store authentication tokens and sensitive PII in Keychain (flutter_secure_storage with unlocked_this_device / react-native-keychain), not SharedPreferences or AsyncStorage.",
        "MASVS-STORAGE-1",
    ),
    "Flutter WebView Unrestricted JavaScript or File Access": (
        re.compile(r"JavaScriptMode\.unrestricted|allowFileAccess\s*:\s*true"),
        Severity.MEDIUM,
        "Disable file access and restrict WebView navigation delegates to trusted HTTPS origins before enabling JavaScript.",
        "MASVS-PLATFORM-2",
    ),
    "Flutter LocalAuth Non-Biometric Device Fallback": (
        re.compile(r"AuthenticationOptions\s*\([^)]*biometricOnly\s*:\s*false"),
        Severity.LOW,
        "Enforce biometricOnly: true and bind authentication to Keychain SecAccessControl cryptographic material.",
        "MASVS-AUTH-2",
    ),
    "Hardcoded React Native / Hybrid API Secret": (
        re.compile(r"(?i)(?:FIREBASE_API_KEY|STRIPE_SECRET|CLIENT_SECRET|PRIVATE_KEY|RAZORPAY_SECRET)\s*[:=]\s*[\"'][^\"']{12,}[\"']"),
        Severity.HIGH,
        "Remove hardcoded secrets from JS/TS source bundles and fetch short-lived scoped tokens at runtime.",
        "MASVS-STORAGE-1",
    ),
    "Native UserDefaults / NSUserDefaults Cleartext Secret Storage": (
        re.compile(
            r"(?i)(?:UserDefaults\.standard\.set|NSUserDefaults[^\n;]*(?:setObject|setValue|set\())"
            r"[^\n]*(?:token|password|secret|pin|otp|api_?key|auth)"
        ),
        Severity.MEDIUM,
        "Store sensitive credentials and tokens in the iOS Keychain instead of UserDefaults / NSUserDefaults.",
        "MASVS-STORAGE-1",
    ),
    "WKWebView Dynamic evaluateJavaScript / Bridge / File BaseURL": (
        re.compile(
            r"(?:evaluateJavaScript\s*\([^)]*(?:\\\(|%s|%@|\+\s*[a-zA-Z_])|"
            r"loadHTMLString\s*\([^)]*file://|"
            r"addScriptMessageHandler\s*\()"
        ),
        Severity.MEDIUM,
        "Avoid string-concatenated evaluateJavaScript, file:// baseURLs in loadHTMLString, and unvalidated WKScriptMessageHandler origins.",
        "MASVS-PLATFORM-2",
    ),
    "Universal Link / Scene Deep Link Handler Inspection": (
        re.compile(r"continueUserActivity|openURLContexts"),
        Severity.INFO,
        "Validate Universal Link domain/path and sanitize parameters before opening WebViews or triggering authenticated state changes.",
        "MASVS-PLATFORM-1",
    ),
    "Sensitive Input Field Missing Secure Entry (isSecureTextEntry = false)": (
        re.compile(r"isSecureTextEntry\s*=\s*false"),
        Severity.LOW,
        "Set isSecureTextEntry = true (or SwiftUI SecureField) on password, PIN, and OTP inputs to prevent shoulder surfing and screenshot leaks.",
        "MASVS-STORAGE-2",
    ),
    "File Write Missing Complete Data Protection (NSFileProtectionComplete)": (
        re.compile(r"\.write\s*\([^)]*options\s*:\s*\[\s*\]|\.noFileProtection|NSDataWritingWithoutOverwriting"),
        Severity.LOW,
        "Apply .completeFileProtection (NSFileProtectionComplete) when writing sensitive files to the app sandbox.",
        "MASVS-STORAGE-1",
    ),
    "CommonCrypto CCCrypt With Hardcoded / Null IV": (
        re.compile(r"CCCrypt\s*\([^;]*(?:\bnil\b|\bNULL\b|0x00)"),
        Severity.MEDIUM,
        "Generate a fresh cryptographically random IV per encryption via SecRandomCopyBytes() or migrate to CryptoKit AES.GCM.",
        "MASVS-CRYPTO-1",
    ),
    "Debug Flag / Staging Override Leftover (#if DEBUG / Test Bypass)": (
        re.compile(r"#if\s+DEBUG\b[^\n]*|(?:skipSSLPinning|bypassJailbreak|useMockAuth|debugBypass)\s*[:=]\s*true"),
        Severity.LOW,
        "Audit #if DEBUG blocks and strip test authentication/TLS/jailbreak bypass flags from Release targets.",
        "MASVS-RESILIENCE-3",
    ),
    "Xamarin / .NET MAUI Unvalidated TLS Callback or Cleartext Preferences": (
        re.compile(r"(?i)ServerCertificateValidationCallback\s*[+=]|Preferences\.Set\s*\([^)]*(?:token|password|secret|pin|otp)"),
        Severity.HIGH,
        "Use SecureStorage.Default.SetAsync for credentials in MAUI/Xamarin and never accept arbitrary certificates in ServerCertificateValidationCallback.",
        "MASVS-NETWORK-2",
    ),
    "Remote Hot-Patch / Dynamic Code Loading (JSPatch / CodePush / JSContext)": (
        re.compile(r"(?:JSPatch|CodePush\.sync|JSEvaluateScript|JSContext\s*\([^)]*\)\.evaluateScript|dlopen\s*\()"),
        Severity.HIGH,
        "Verify cryptographic signature enforcement on dynamic update bundles and eliminate unauthenticated remote code execution paths.",
        "MASVS-CODE-4",
    ),
    "OAuth / Auth Flow Hosted in WKWebView Instead of ASWebAuthenticationSession": (
        re.compile(r"(?i)WKWebView[^\n]*oauth|oauth[^\n]*WKWebView|UIWebView[^\n]*authorize"),
        Severity.MEDIUM,
        "Use ASWebAuthenticationSession with PKCE for OAuth/OIDC flows rather than an embedded WKWebView.",
        "MASVS-AUTH-1",
    ),
    "Insecure / Cleartext Non-HTTP Socket Protocol (ws:// / mqtt:// / CFSocket)": (
        re.compile(r"(?:ws://|mqtt://|CFSocketCreate\s*\()"),
        Severity.MEDIUM,
        "Upgrade ws:// to wss:// and mqtt:// to mqtts:// (TLS 1.2+) for non-HTTP socket communication.",
        "MASVS-NETWORK-1",
    ),
    "Client-Side Trust Logic (Price / Balance / Premium Flag / Local StoreKit Receipt)": (
        re.compile(
            r"(?i)(?:UserDefaults\.standard\.set[^\n]*(?:isPremium|isPro|wallet_?balance|balance|price|tier|isSubscribed|entitled)|"
            r"Bundle\.main\.appStoreReceiptURL)"
        ),
        Severity.MEDIUM,
        "Verify StoreKit receipts, pricing, balances, and subscription entitlements strictly server-side rather than trusting client-side defaults or local receipt parsing.",
        "MASVS-RESILIENCE-3",
    ),
    "BFSI Device Binding / MPIN Client Indicators": (
        re.compile(r"(?i)(?:UserDefaults[^\n]*(?:mpin|upi_?pin)|CTTelephonyNetworkInfo\b)"),
        Severity.INFO,
        "Store MPIN hashes/tokens in Keychain protected with kSecAttrAccessControl and enforce SIM/device binding verification server-side.",
        "MASVS-AUTH-2",
    ),
}

SOURCE_EXTENSIONS = {".swift", ".m", ".mm", ".h", ".c", ".cpp", ".dart", ".js", ".jsx", ".ts", ".tsx", ".cs"}

_TYPE_DECL_RE = re.compile(r"^\s*(?:public|private|internal|fileprivate|open|final|abstract|\s)*\b(?:class|struct|actor|enum)\s+([A-Za-z_][A-Za-z0-9_]*)|@implementation\s+([A-Za-z_][A-Za-z0-9_]*)")
_FUNC_DECL_RE = re.compile(r"^\s*(?:public|private|internal|fileprivate|open|static|class|override|mutating|async|\s)*func\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(|^\s*[-+]\s*\([^)]+\)\s*([A-Za-z_][A-Za-z0-9_:]*)|^\s*(?:Future<[^>]+>|void|async|function)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")


class SourceCodeScanner:
    """M02/M10/M11: Static source-code scanner for Swift, Objective-C, Dart/Flutter, and RN projects."""

    def __init__(
        self,
        source_dir: Path,
        registry: RuleRegistry | None = None,
        custom_rules_path: Optional[Path] = None,
        enable_semgrep: bool = False,
        semgrep_runner: Optional[Callable[..., Any]] = None,
    ):
        self.source_dir = Path(source_dir)
        self.registry = registry or RuleRegistry.default()
        self.custom_rules_path = Path(custom_rules_path) if custom_rules_path else None
        self.enable_semgrep = enable_semgrep
        self.semgrep_runner = semgrep_runner
        if self.custom_rules_path and self.custom_rules_path.is_file():
            self.registry.register_custom_rules(self.custom_rules_path)
        self._seen: Set[Tuple[str, str, int]] = set()

    def _iter_source_files(self) -> List[Path]:
        if not self.source_dir.is_dir():
            return []
        files: List[Path] = []
        skip_dirs = {"Pods", ".build", "Carthage", "DerivedData", "node_modules", ".dart_tool", "build"}
        for file_path in sorted(self.source_dir.rglob("*")):
            if not file_path.is_file() or file_path.suffix.lower() not in SOURCE_EXTENSIONS:
                continue
            if any(part in skip_dirs for part in file_path.parts):
                continue
            files.append(file_path)
        return files

    def extract_defined_symbols(self) -> List[Dict[str, Any]]:
        """Collects Swift/Obj-C class, struct, and method declarations across the source tree."""
        symbols: List[Dict[str, Any]] = []
        for file_path in self._iter_source_files():
            try:
                lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            rel_path = file_path.relative_to(self.source_dir).as_posix()
            cur_type = ""
            for lineno, line in enumerate(lines, start=1):
                tm = _TYPE_DECL_RE.match(line)
                if tm:
                    cur_type = tm.group(1) or tm.group(2) or ""
                    symbols.append({"symbol": cur_type, "kind": "type", "file": rel_path, "line": lineno})
                    continue
                fm = _FUNC_DECL_RE.match(line)
                if fm:
                    fn_name = (fm.group(1) or fm.group(2) or fm.group(3) or "").split(":")[0]
                    full = f"{cur_type}.{fn_name}" if cur_type else fn_name
                    symbols.append({"symbol": full, "short_name": fn_name, "kind": "function", "file": rel_path, "line": lineno})
        return symbols

    @staticmethod
    def map_source_to_binary(source_dir: Path, macho_path: Path) -> Dict[str, Any]:
        """
        Best-effort correlation between Swift/Obj-C source symbols and Mach-O binary symbol tables.
        Explicitly notes when findings rest on source vs binary evidence without overclaiming.
        """
        scanner = SourceCodeScanner(Path(source_dir))
        src_syms = scanner.extract_defined_symbols()
        binary_symbols: List[str] = []

        fat = lief.MachO.parse(str(macho_path))
        if fat:
            seen_b: Set[str] = set()
            for binary in fat:
                for sym in getattr(binary, "symbols", []) or []:
                    name = getattr(sym, "name", "") or ""
                    if name and name not in seen_b:
                        seen_b.add(name)
                        binary_symbols.append(name)

        matched: List[Dict[str, str]] = []
        source_only: List[str] = []
        matched_bin_names: Set[str] = set()

        for entry in src_syms:
            sym = entry["symbol"]
            short = entry.get("short_name", sym)
            hit = next((b for b in binary_symbols if short and short in b), None)
            if hit:
                matched_bin_names.add(hit)
                matched.append({
                    "source_symbol": sym,
                    "source_location": f"{entry['file']}:{entry['line']}",
                    "binary_symbol": hit,
                })
            else:
                source_only.append(f"{sym} ({entry['file']}:{entry['line']})")

        binary_only = [b for b in binary_symbols if b not in matched_bin_names][:100]
        return {
            "source_symbols_total": len(src_syms),
            "binary_symbols_total": len(binary_symbols),
            "matched_symbols": matched,
            "source_only_symbols": source_only[:100],
            "binary_only_symbols": binary_only,
            "evidence_note": (
                "Best-effort symbol-name correlation only. Stripped release Mach-O binaries may omit local symbols; "
                "binary-only findings never claim source-file line confirmation without matching source input."
            ),
        }

    def run_all(self) -> List[Finding]:
        if not self.source_dir.is_dir():
            return []

        findings: List[Finding] = []
        for file_path in self._iter_source_files():
            try:
                lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue

            rel_path = file_path.relative_to(self.source_dir).as_posix()
            cur_type = ""
            cur_func = ""

            for lineno, line in enumerate(lines, start=1):
                tm = _TYPE_DECL_RE.match(line)
                if tm:
                    cur_type = tm.group(1) or tm.group(2) or ""
                    cur_func = ""
                else:
                    fm = _FUNC_DECL_RE.match(line)
                    if fm:
                        cur_func = (fm.group(1) or fm.group(2) or fm.group(3) or "").rstrip(":")

                symbol = ".".join(part for part in (cur_type, cur_func) if part) or "<top-level>"

                for rule_name, (pattern, sev, remediation, masvs) in SOURCE_PATTERNS.items():
                    if pattern.search(line):
                        key = (rule_name, rel_path, lineno)
                        if key in self._seen:
                            continue
                        self._seen.add(key)

                        snippet = line.strip()[:160]
                        finding = self.registry.build_finding(
                            rule_id="TIR-IOS-SAST-030",
                            location=f"{rel_path}:{lineno}",
                            evidence=f"[{rule_name}] symbol={symbol} | {snippet}",
                            title_suffix=f"({rule_name})",
                            severity_override=sev,
                            affected_component=f"{rel_path} ({symbol})",
                            affected_symbol=symbol,
                            poc=f"Inspect {rel_path} line {lineno} ({symbol}): {snippet}",
                        )
                        finding.remediation = remediation
                        finding.patching_recommendation = remediation
                        finding.masvs_category = masvs
                        findings.append(finding)

                for rid, crule in getattr(self.registry, "custom_rules", {}).items():
                    raw_pat = str(crule.get("pattern", "")).strip()
                    if not raw_pat:
                        continue
                    try:
                        cre = re.compile(raw_pat)
                    except re.error:
                        continue
                    if cre.search(line):
                        key = (rid, rel_path, lineno)
                        if key in self._seen:
                            continue
                        self._seen.add(key)
                        snippet = line.strip()[:160]
                        findings.append(
                            self.registry.build_finding(
                                rule_id=rid,
                                location=f"{rel_path}:{lineno}",
                                evidence=f"[{rid}] symbol={symbol} | {snippet}",
                                affected_component=f"{rel_path} ({symbol})",
                                affected_symbol=symbol,
                            )
                        )

        if self.enable_semgrep:
            findings.extend(self.run_semgrep_scan())
        return findings

    def run_semgrep_scan(self, config: str = "p/swift") -> List[Finding]:
        """Runs optional external Semgrep scanner on source_dir when installed."""
        if not self.source_dir.is_dir():
            return []
        if self.semgrep_runner is None and not shutil.which("semgrep"):
            return []
        runner = self.semgrep_runner or subprocess.run
        cmd = ["semgrep", "--json", "--quiet", "--config", config, str(self.source_dir)]
        try:
            proc = runner(cmd, capture_output=True, text=True, timeout=60)
            payload = json.loads(proc.stdout or "{}")
        except Exception:
            return []

        sev_map = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}
        results: List[Finding] = []
        for hit in payload.get("results", []):
            path_str = str(hit.get("path", "source"))
            start_line = int((hit.get("start") or {}).get("line", 1))
            extra = hit.get("extra") or {}
            check_id = str(hit.get("check_id") or "semgrep.custom")
            msg = str(extra.get("message") or check_id)
            raw_sev = str(extra.get("severity") or "WARNING").upper()
            sev = sev_map.get(raw_sev, Severity.MEDIUM)
            f = self.registry.build_finding(
                rule_id="TIR-IOS-SAST-030",
                location=f"{path_str}:{start_line}",
                evidence=f"[Semgrep:{check_id}] {msg}",
                title_suffix=f"(Semgrep: {check_id.split('.')[-1]})",
                severity_override=sev,
            )
            results.append(f)
        return results
