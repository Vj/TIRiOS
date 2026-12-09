# TIRiOS v1.0.0 Architecture & OS/Device Compatibility

## Architecture Overview

1. **CLI & Interactive Layer (`tir_ios/cli.py`)**: Exposes `tirios` (and backward-compatible `tir-ios`) commands (`doctor`, `device`, `runtime`, `app`, `sbom`, `evidence`, `assess`, `report`, `retest`, `triage`, `suppressions`, `dashboard`, `compare`, `advisories`, `interactive`, `scan`, `dast`, `merge`) including `--sarif` export and CI `--fail-on` severity gates.
2. **Orchestration & Core (`tir_ios/core/`)**: `AssessmentOrchestrator` coordinates environment diagnostics, redacting audit logging, acquisition, parallel static modules, source-to-binary symbol mapping, checkpoint save/resume, optional proxy/AASA/session/device instrumentation, finding correlation/consolidation, **CVSS v4.0** scoring (`cvss4.py`), capability-gated test-case evaluation, dual raw/redacted evidence hashing, SQLite v3 persistence, and reporting.
3. **Acquisition (`tir_ios/acquisition/`)**: `ApplicationIdentifier` normalizes `.ipa`, `.app`, source projects, OpenAPI JSON/YAML specs, installed device apps, and manual metadata into `ApplicationInventory` with runtime stack detection (`Flutter`, `React Native`, `Cordova / Capacitor`, `Firebase`, `Native iOS`) and missing `PrivacyInfo.xcprivacy` tracking.
4. **Static, Privacy, Supply-Chain & API Engines (`tir_ios/modules/sast/`, `tir_ios/modules/api/`)**: Mach-O (`lief` with Flutter Dart AOT & pure-C exemptions), `Info.plist`/ATS (`NSAllowsLocalNetworking`, `NSPinnedDomains` backup-pin validation), entitlements (`get-task-allow`, `default-data-protection`), `PrivacyInfo.xcprivacy`, noise-filtered secrets/entropy scanner (supporting `App.framework/App`), Swift/Obj-C/Dart/RN source scanner, privacy permissions, SBOM/advisories, Burp XML, and OpenAPI/HTTP analyzer.
5. **Dynamic & Device Instrumentation (`tir_ios/modules/dast/`)**: `pymobiledevice3` syslog & sandbox diffing, macOS `IOSSimulatorBridge`, `CrashAndScreenshotCollector`, `SessionLifecycleAuditor`, `ProxyProcessManager`, `mitmproxy` passive auditor, Frida `audit_agent.js`, `resilience_agent.js` (`DCAppAttestService`, iCloud Keychain sync & ACL telemetry) & `network_observer.js` (completion/upload tasks + Flutter BoringSSL telemetry), and `DeviceSecurityAssessor`.
6. **Validation, Evidence, Persistence, Dashboard & Reporting (`tir_ios/validation/`, `tir_ios/evidence/`, `tir_ios/database/`, `tir_ios/dashboard/`, `tir_ios/reporting/`)**: `FindingCorrelator` (with cross-phase corroboration and rule-level consolidation), `RetestComparator`, `compare_application_posture`, `EvidenceManager`, `AssessmentDatabase` (schema v3 with WAL & backup), CSRF-hardened dashboard, and `ReportExporter` / `PDFReportGenerator` (HTML/PDF with 8-domain OWASP MASVS v2.0 coverage matrix, CVSS v4.0, POCs, patching recommendations, embedded screenshot previews, SARIF 2.1.0, and suppressions export).

## Security Hardening Controls

- **Archive Extraction (`IPAWorkspace`)**: Blocks Zip-Slip traversal, symlinks (`S_IFLNK`), invalid `CFBundleExecutable` paths, archives exceeding 10,000 entries or 512 MB uncompressed, and compression ratios above 100x.
- **XXE & Feed Bounds**: Rejects DTD/`ENTITY` declarations in Burp XML exports; enforces a 5 MB download cap and JSON schema validation on advisory feed updates.
- **Dashboard (`tir_ios/dashboard/server.py`)**: Enforces `X-TIRiOS-Token` on all mutating `POST` requests (and all `GET` requests on non-loopback binds), optional `--workspace-root` confinement, 1 MB POST body limit, and `nosniff`/`DENY`/`no-store`/CSP headers.
- **Audit Logs & Evidence**: Redacts bearer tokens, secrets, passwords, JWTs, and API keys via `RedactingFormatter` and `EvidenceManager.mask_sensitive`.

## Operating System & Device Compatibility Matrix

| Capability | Windows | Linux | macOS | Physical Non-Jailbroken | Physical Jailbroken |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Offline IPA / `.app` / Source SAST & SBOM | Full | Full | Full | N/A | N/A |
| OpenAPI Spec, Burp XML & Proxy Traffic Analysis | Full | Full | Full | Wi-Fi Proxy | Wi-Fi Proxy |
| HTML / PDF / JSON / CSV / SBOM / Evidence ZIP | Full | Full | Full | N/A | N/A |
| iOS Simulator DAST (`xcrun simctl`) | No | No | Yes | N/A | N/A |
| USB `syslog` & `VendDocuments` AFC | Yes (`usbmuxd`) | Yes (`usbmuxd`) | Yes | Yes | Yes |
| Full `VendContainer` & Arbitrary Frida Hooks | Host client only | Host client only | Host client only | Requires `get-task-allow` / `FridaGadget` | Full (`frida-server`) |
