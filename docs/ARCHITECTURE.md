# TIRiOS v1.0.0 Architecture & OS/Device Compatibility

## Architecture Overview

1. **CLI & Interactive Layer (`tir_ios/cli.py`)**: Exposes `tirios` (and backward-compatible `tir-ios`) commands (`doctor`, `device`, `runtime`, `app`, `sbom`, `evidence`, `assess`, `report`, `retest`, `triage`, `dashboard`, `compare`, `advisories`, `interactive`, `scan`, `dast`, `merge`).
2. **Orchestration & Core (`tir_ios/core/`)**: `AssessmentOrchestrator` coordinates environment diagnostics, redacting audit logging, acquisition, parallel static modules, source-to-binary symbol mapping, checkpoint save/resume, optional proxy/AASA/session/device instrumentation, finding correlation, capability-gated test-case evaluation (including `Error` and `Evidence` matrix), dual raw/redacted evidence hashing, SQLite v3 persistence, and reporting.
3. **Acquisition (`tir_ios/acquisition/`)**: `ApplicationIdentifier` normalizes `.ipa`, `.app`, source projects, OpenAPI JSON/YAML specs, installed device apps, and manual metadata into `ApplicationInventory`.
4. **Static, Privacy, Supply-Chain & API Engines (`tir_ios/modules/sast/`, `tir_ios/modules/api/`)**: Mach-O (`lief`), `Info.plist`/entitlements/queries schemes/`PrivacyInfo.xcprivacy`, secrets/entropy, Swift/Obj-C source scanner, privacy permissions, SBOM/advisories, Burp XML, and OpenAPI/HTTP analyzer.
5. **Dynamic & Device Instrumentation (`tir_ios/modules/dast/`)**: `pymobiledevice3` syslog & sandbox diffing, macOS `IOSSimulatorBridge`, `CrashAndScreenshotCollector`, `SessionLifecycleAuditor`, `ProxyProcessManager`, `mitmproxy` passive auditor, Frida `audit_agent.js`, `resilience_agent.js` & `network_observer.js`, and `DeviceSecurityAssessor`.
6. **Validation, Evidence, Persistence, Dashboard & Reporting (`tir_ios/validation/`, `tir_ios/evidence/`, `tir_ios/database/`, `tir_ios/dashboard/`, `tir_ios/reporting/`)**: `FindingCorrelator`, `RetestComparator`, `compare_application_posture`, `EvidenceManager` (with SHA-256 verification), `AssessmentDatabase` (schema v2 with WAL & backup), CSRF-hardened dashboard, and `ReportExporter` / `PDFReportGenerator`.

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
