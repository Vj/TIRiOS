from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Set
import lief

from tir_ios.core.models import Finding
from tir_ios.core.rule_registry import RuleRegistry


UNSAFE_C_FUNCTIONS = {
    "_strcpy": ("Buffer overflow risk (no bounds checking)", "strlcpy / strncpy"),
    "_strcat": ("Buffer overflow risk (no bounds checking)", "strlcat / strncat"),
    "_sprintf": ("Buffer overflow / format string risk", "snprintf"),
    "_vsprintf": ("Buffer overflow / format string risk", "vsnprintf"),
    "_gets": ("Unbounded input read vulnerability", "fgets"),
    "_memcpy": ("Potential heap/stack buffer overflow if length is unchecked", "memcpy_s / bounds-checked copy"),
    "_rand": ("Predictable PRNG unsuitable for security", "SecRandomCopyBytes"),
    "_random": ("Predictable PRNG unsuitable for security", "SecRandomCopyBytes"),
}

WEAK_CRYPTO_INDICATORS = {
    "CC_MD5": ("MD5 is cryptographically broken (collision attacks)", "SHA-256 / SHA-3 via CryptoKit"),
    "CC_MD5_Init": ("MD5 is cryptographically broken (collision attacks)", "SHA-256 / SHA-3 via CryptoKit"),
    "CC_SHA1": ("SHA-1 is deprecated and vulnerable to collisions", "SHA-256 / SHA-3 via CryptoKit"),
    "CC_SHA1_Init": ("SHA-1 is deprecated and vulnerable to collisions", "SHA-256 / SHA-3 via CryptoKit"),
    "EVP_md5": ("OpenSSL MD5 is cryptographically broken", "SHA-256 / SHA-3 via CryptoKit"),
    "EVP_sha1": ("OpenSSL SHA-1 is deprecated and vulnerable to collisions", "SHA-256 / SHA-3 via CryptoKit"),
    "EVP_des_ecb": ("OpenSSL DES/ECB is insecure", "AES-GCM or ChaCha20-Poly1305"),
    "EVP_rc4": ("OpenSSL RC4 is broken", "AES-GCM or ChaCha20-Poly1305"),
    "kCCAlgorithmDES": ("DES uses a 56-bit key vulnerable to brute force", "AES-GCM (AES-256)"),
    "kCCAlgorithm3DES": ("3DES is deprecated and vulnerable to Sweet32", "AES-GCM (AES-256)"),
    "kCCAlgorithmRC4": ("RC4 stream cipher has severe statistical biases", "AES-GCM or ChaCha20-Poly1305"),
    "kCCOptionECBMode": ("ECB mode preserves plaintext patterns", "AES-GCM or CBC with random IV + HMAC"),
}


class MachOInspector:
    def __init__(
        self,
        binary_path: Path,
        registry: RuleRegistry | None = None,
        is_dylib: bool = False,
        skip_rules: Set[str] | None = None,
    ):
        self.binary_path = Path(binary_path)
        self.registry = registry or RuleRegistry.default()
        self.is_dylib = is_dylib
        self.skip_rules: Set[str] = set(skip_rules or set())
        self.fat_binary = lief.MachO.parse(str(self.binary_path))
        if self.fat_binary is None:
            raise ValueError(f"Failed to parse Mach-O binary: {self.binary_path}")

    def get_architectures(self) -> List[str]:
        return [str(b.header.cpu_type).split(".")[-1] for b in self.fat_binary]

    def get_linked_libraries(self) -> List[str]:
        libs: Set[str] = set()
        for binary in self.fat_binary:
            for lib in getattr(binary, "libraries", []):
                name = getattr(lib, "name", "")
                if name:
                    libs.add(str(name))
        return sorted(libs)

    def get_resilience_coverage(self) -> Dict[str, Any]:
        """Statically inventories jailbreak, anti-debug, anti-Frida, and App Attest indicators in Mach-O."""
        all_imports: Set[str] = set()
        all_cstrings: Set[str] = set()
        for binary in self.fat_binary:
            all_imports.update(sym.name for sym in binary.imported_symbols)
            all_cstrings.update(self._extract_cstrings(binary))

        corpus = "\n".join(sorted(all_imports | all_cstrings))
        low_corpus = corpus.lower()

        jb_tokens = [
            tok for tok in ("/Applications/Cydia.app", "/var/jb", "Sileo.app", "cydia://", "MobileSubstrate", "libhooker", "ElleKit", "_fork")
            if tok.lower() in low_corpus or tok in all_imports
        ]
        debug_tokens = [tok for tok in ("_sysctl", "_ptrace", "PT_DENY_ATTACH") if tok in all_imports or tok in all_cstrings]
        frida_tokens = [tok for tok in ("FridaGadget", "frida-agent", "LIBFRIDA", "27042") if tok.lower() in low_corpus]
        attest_tokens = [tok for tok in ("DCAppAttestService", "DeviceCheck") if tok in all_cstrings or tok in all_imports]

        checks = {
            "jailbreak_detection": bool(jb_tokens),
            "anti_debug": bool(debug_tokens),
            "anti_frida": bool(frida_tokens),
            "app_attest": bool(attest_tokens),
        }
        present = [k for k, v in checks.items() if v]
        gaps = [k for k, v in checks.items() if not v]
        status = "Strong" if len(present) >= 3 else ("Partial" if present else "Absent")
        return {
            "overall_status": status,
            "present_controls": present,
            "coverage_gaps": gaps,
            "detected_indicators": {
                "jailbreak": jb_tokens,
                "anti_debug": debug_tokens,
                "anti_frida": frida_tokens,
                "app_attest": attest_tokens,
            },
        }

    def get_binary_metadata(self) -> Dict[str, object]:
        slices = []
        for binary in self.fat_binary:
            imports = {sym.name for sym in binary.imported_symbols}
            slices.append(
                {
                    "architecture": str(binary.header.cpu_type).split(".")[-1],
                    "pie": bool(binary.header.has(lief.MachO.Header.FLAGS.PIE)),
                    "stack_canary": ("___stack_chk_fail" in imports or "___stack_chk_guard" in imports),
                    "arc": ("_objc_release" in imports or "_swift_release" in imports),
                    "has_code_signature": bool(getattr(binary, "has_code_signature", False)),
                    "crypt_id": binary.encryption_info.crypt_id if binary.has_encryption_info else None,
                }
            )
        return {
            "binary": self.binary_path.name,
            "architectures": self.get_architectures(),
            "linked_libraries": self.get_linked_libraries(),
            "slices": slices,
            "resilience_coverage": self.get_resilience_coverage(),
            "class_dump_surface": self.extract_class_dump_surface(),
        }

    def extract_class_dump_surface(self) -> Dict[str, Any]:
        """Extracts exposed Obj-C class/method names and Swift symbol metadata to guide manual audit & rule writing."""
        objc_classes: Set[str] = set()
        objc_methods: Set[str] = set()
        swift_symbols: Set[str] = set()

        for binary in self.fat_binary:
            for section in getattr(binary, "sections", []):
                sec_name = getattr(section, "name", "")
                if sec_name not in {"__objc_classname", "__objc_methname"}:
                    continue
                raw = bytes(getattr(section, "content", b""))
                for chunk in raw.split(b"\x00"):
                    if len(chunk) < 3:
                        continue
                    try:
                        decoded = chunk.decode("utf-8", errors="ignore").strip()
                    except Exception:
                        continue
                    if not decoded:
                        continue
                    if sec_name == "__objc_classname":
                        objc_classes.add(decoded)
                    else:
                        objc_methods.add(decoded)

            for sym in getattr(binary, "symbols", []) or []:
                name = str(getattr(sym, "name", "") or "")
                if name.startswith(("$s", "_$s", "_TtC", "_OBJC_CLASS_$_")):
                    swift_symbols.add(name)

        all_tokens = sorted(objc_classes | objc_methods | swift_symbols)
        auth_hits = [s for s in all_tokens if any(k in s.lower() for k in ("auth", "login", "biometric", "lacontext", "otp", "token", "session", "pin"))][:40]
        payment_hits = [s for s in all_tokens if any(k in s.lower() for k in ("pay", "checkout", "card", "razorpay", "stripe", "upi", "transfer", "wallet"))][:40]
        crypto_hits = [s for s in all_tokens if any(k in s.lower() for k in ("crypt", "cipher", "aes", "keychain", "hmac", "sign"))][:40]
        debug_hits = [s for s in all_tokens if any(k in s.lower() for k in ("debug", "jailbreak", "frida", "bypass", "mock", "tamper", "ssl"))][:40]

        return {
            "objc_classes_count": len(objc_classes),
            "objc_methods_count": len(objc_methods),
            "swift_symbols_count": len(swift_symbols),
            "objc_classes_sample": sorted(objc_classes)[:60],
            "objc_methods_sample": sorted(objc_methods)[:80],
            "swift_symbols_sample": sorted(swift_symbols)[:60],
            "categorized_highlights": {
                "auth": auth_hits,
                "payment": payment_hits,
                "crypto_keychain": crypto_hits,
                "debug_resilience": debug_hits,
            },
            "manual_testing_aid_disclaimer": (
                "Manual reverse-engineering and rule-authoring aid only; keyword grouping carries naming false positives "
                "and is not reported as an automated security finding."
            ),
        }

    @classmethod
    def inspect_bundle_binaries(
        cls,
        app_dir: Path,
        main_binary_path: Path,
        registry: RuleRegistry | None = None,
    ) -> List[Finding]:
        """Inspects the main Mach-O executable plus embedded frameworks, dylibs, and appex binaries."""
        findings = cls(main_binary_path, registry=registry, is_dylib=False).run_all()
        app_root = Path(app_dir)

        extra_binaries: List[tuple[Path, bool]] = []
        fw_dir = app_root / "Frameworks"
        if fw_dir.is_dir():
            for dylib in sorted(fw_dir.glob("*.dylib")):
                if dylib.is_file():
                    extra_binaries.append((dylib, True))
            for fw in sorted(fw_dir.glob("*.framework")):
                candidate = fw / fw.stem
                if candidate.is_file():
                    extra_binaries.append((candidate, True))

        plugins_dir = app_root / "PlugIns"
        if plugins_dir.is_dir():
            for appex in sorted(plugins_dir.glob("*.appex")):
                candidate = appex / appex.stem
                if candidate.is_file():
                    extra_binaries.append((candidate, False))

        for bin_path, is_dylib in extra_binaries:
            try:
                rel = f"Payload/{app_root.name}/{bin_path.relative_to(app_root).as_posix()}"
                sub_skip: Set[str] = set()
                # Flutter Dart AOT App.framework does not use ObjC/Swift ARC or C stack protector canaries
                if bin_path.name == "App" and bin_path.parent.name == "App.framework":
                    sub_skip.update({"TIR-IOS-SAST-002", "TIR-IOS-SAST-003"})
                sub_findings = cls(bin_path, registry=registry, is_dylib=is_dylib, skip_rules=sub_skip).run_all()
                for f in sub_findings:
                    f.location = rel
                    f.affected_component = rel
                    f.affected_locations = [rel]
                findings.extend(sub_findings)
            except Exception:
                continue

        return findings

    def run_all(self) -> List[Finding]:
        findings: List[Finding] = []
        rel_loc = f"Payload/{self.binary_path.parent.name}/{self.binary_path.name}"

        for binary in self.fat_binary:
            arch = str(binary.header.cpu_type).split(".")[-1]
            imported_symbols: Set[str] = {sym.name for sym in binary.imported_symbols}

            findings.extend(self._check_binary_protections(binary, imported_symbols, arch, rel_loc))
            findings.extend(self._check_encryption_info(binary, arch, rel_loc))
            findings.extend(self._check_debug_symbols(binary, arch, rel_loc))
            findings.extend(self._check_segment_protections(binary, arch, rel_loc))
            findings.extend(self._check_rpath_libraries(binary, arch, rel_loc))
            findings.extend(self._check_unsafe_apis(binary, imported_symbols, arch, rel_loc))
            findings.extend(self._check_weak_crypto(binary, imported_symbols, arch, rel_loc))

        return findings

    def _check_binary_protections(
        self, binary: lief.MachO.Binary, imports: Set[str], arch: str, location: str
    ) -> List[Finding]:
        results: List[Finding] = []

        # 1. Position Independent Executable (PIE / ASLR) applies to executables, not MH_DYLIB frameworks
        is_dylib_slice = self.is_dylib or getattr(binary.header, "file_type", None) == lief.MachO.Header.FILE_TYPE.DYLIB
        if not is_dylib_slice and not binary.header.has(lief.MachO.Header.FLAGS.PIE):
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-001",
                    location=location,
                    evidence=f"Mach-O header missing MH_PIE flag for architecture {arch}.",
                    title_suffix=f"[{arch}]",
                )
            )

        # 2. Stack Canaries
        has_canary = "___stack_chk_fail" in imports or "___stack_chk_guard" in imports
        if not has_canary and "TIR-IOS-SAST-002" not in self.skip_rules:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-002",
                    location=location,
                    evidence="Neither ___stack_chk_fail nor ___stack_chk_guard found in imported symbols.",
                    title_suffix=f"[{arch}]",
                )
            )

        # 3. Automatic Reference Counting (ARC)
        # Pure-C dylibs that do not link Objective-C or Swift runtimes should not be flagged for missing ObjC/Swift ARC.
        linked_libs = {str(getattr(lib, "name", "") or "") for lib in getattr(binary, "libraries", [])}
        uses_objc_or_swift = (not self.is_dylib) or (not linked_libs) or any(
            ("libobjc" in lib or "libswift" in lib or "Foundation" in lib or "UIKit" in lib)
            for lib in linked_libs
        )
        has_arc = "_objc_release" in imports or "_swift_release" in imports
        if uses_objc_or_swift and not has_arc and "TIR-IOS-SAST-003" not in self.skip_rules:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-003",
                    location=location,
                    evidence="Missing _objc_release / _swift_release runtime memory management symbols.",
                    title_suffix=f"[{arch}]",
                )
            )

        return results

    def _check_encryption_info(
        self, binary: lief.MachO.Binary, arch: str, location: str
    ) -> List[Finding]:
        results: List[Finding] = []
        if binary.has_encryption_info:
            enc_info = binary.encryption_info
            if enc_info.crypt_id == 0:
                results.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-SAST-004",
                        location=location,
                        evidence=f"LC_ENCRYPTION_INFO cryptid={enc_info.crypt_id} (expected for ad-hoc/enterprise builds; App Store builds must be 1).",
                        title_suffix=f"[{arch}]",
                    )
                )
        return results

    def _check_debug_symbols(
        self, binary: lief.MachO.Binary, arch: str, location: str
    ) -> List[Finding]:
        results: List[Finding] = []
        symbols = getattr(binary, "symbols", None)
        if not symbols:
            return results

        local_count = 0
        stab_count = 0
        for sym in symbols:
            origin = getattr(sym, "origin", None)
            category = getattr(sym, "category", None)
            raw_type = getattr(sym, "raw_type", 0)
            if isinstance(raw_type, int) and (raw_type & 0xE0):
                stab_count += 1
            elif origin == lief.MachO.Symbol.ORIGIN.SYMTAB and category == lief.MachO.Symbol.CATEGORY.LOCAL:
                local_count += 1

        if stab_count > 0 or local_count > 25:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-031",
                    location=location,
                    evidence=(
                        f"Binary retains unstripped symbol metadata for {arch}: "
                        f"debug_stab_symbols={stab_count}, local_symtab_symbols={local_count}."
                    ),
                    title_suffix=f"[{arch}]",
                )
            )
        return results

    def _check_segment_protections(
        self, binary: lief.MachO.Binary, arch: str, location: str
    ) -> List[Finding]:
        results: List[Finding] = []
        for seg in getattr(binary, "segments", []):
            init_prot = getattr(seg, "init_protection", None)
            if isinstance(init_prot, int) and (init_prot & 0x6) == 0x6:
                seg_name = getattr(seg, "name", "UNKNOWN")
                results.append(
                    self.registry.build_finding(
                        rule_id="TIR-IOS-SAST-035",
                        location=location,
                        evidence=f"Segment '{seg_name}' has simultaneous WRITE+EXECUTE protection (init_protection={hex(init_prot)}).",
                        title_suffix=f"[{arch}]",
                    )
                )
        return results

    def _check_rpath_libraries(
        self, binary: lief.MachO.Binary, arch: str, location: str
    ) -> List[Finding]:
        results: List[Finding] = []
        suspicious: List[str] = []
        for lib in getattr(binary, "libraries", []):
            name = str(getattr(lib, "name", "") or "")
            if name.startswith(("/Users/", "/tmp/", "/var/tmp/", "/home/")):
                suspicious.append(name)
        rpath_cmd = getattr(binary, "rpath", None)
        if rpath_cmd:
            rpath_val = str(getattr(rpath_cmd, "path", "") or "")
            if rpath_val.startswith(("/Users/", "/tmp/", "/var/tmp/", "/home/")):
                suspicious.append(f"LC_RPATH:{rpath_val}")

        if suspicious:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-036",
                    location=location,
                    evidence=f"Host/writable dylib or rpath entries embedded: {', '.join(suspicious)}",
                    title_suffix=f"[{arch}]",
                )
            )
        return results

    def _check_unsafe_apis(
        self, binary: lief.MachO.Binary, imports: Set[str], arch: str, location: str
    ) -> List[Finding]:
        results: List[Finding] = []
        matched = sorted(imports.intersection(UNSAFE_C_FUNCTIONS.keys()))
        if matched:
            details = "; ".join(
                f"{fn} ({UNSAFE_C_FUNCTIONS[fn][0]} -> use {UNSAFE_C_FUNCTIONS[fn][1]})"
                for fn in matched
            )
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-005",
                    location=location,
                    evidence=details,
                    title_suffix=f"[{arch}]",
                )
            )
        cstrings = self._extract_cstrings(binary)
        if any("UIWebView" in tok for tok in imports | cstrings):
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-030",
                    location=location,
                    evidence="Deprecated UIWebView class/symbol referenced in binary; migrate to hardened WKWebView.",
                    title_suffix=f"(Deprecated UIWebView Referenced) [{arch}]",
                )
            )
        return results

    def _check_weak_crypto(
        self, binary: lief.MachO.Binary, imports: Set[str], arch: str, location: str
    ) -> List[Finding]:
        results: List[Finding] = []
        cstrings = self._extract_cstrings(binary)
        combined_tokens = imports | {f"_{s}" for s in cstrings} | cstrings

        found_weak = []
        for indicator, (reason, fix) in WEAK_CRYPTO_INDICATORS.items():
            if indicator in combined_tokens or f"_{indicator}" in combined_tokens:
                found_weak.append(f"{indicator}: {reason} (Use {fix})")

        if found_weak:
            results.append(
                self.registry.build_finding(
                    rule_id="TIR-IOS-SAST-006",
                    location=location,
                    evidence="; ".join(found_weak),
                    title_suffix=f"[{arch}]",
                )
            )
        return results

    @staticmethod
    def _extract_cstrings(binary: lief.MachO.Binary) -> Set[str]:
        strings: Set[str] = set()
        for section in binary.sections:
            if section.name == "__cstring":
                raw = bytes(section.content)
                for chunk in raw.split(b"\x00"):
                    if len(chunk) >= 4:
                        try:
                            strings.add(chunk.decode("utf-8"))
                        except UnicodeDecodeError:
                            continue
        return strings