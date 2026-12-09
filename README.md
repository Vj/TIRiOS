# TIRiOS v1.0.0 — iOS Application Security Assessment & Penetration Testing Platform

**TIRiOS** is a modular, cross-platform enterprise iOS VAPT automation platform aligned with **OWASP MASVS v2.0**, **OWASP MASTG**, and **OWASP API Security Top 10**.

## Key Capabilities

- **M01 — Application Identification & Acquisition:** `.ipa` archives, extracted `.app` bundles, Swift/Objective-C/Dart/React Native source directories, OpenAPI/Swagger JSON & YAML specs, installed device apps, SHA-256 hashing, signing/provisioning certificates, entitlements, architectures, runtime stack fingerprinting (`Flutter`, `React Native`, `Cordova/Capacitor`, `Firebase`), embedded frameworks, missing `PrivacyInfo.xcprivacy` tracking, and `.appex` extensions.
- **M02 / M10 / M11 / M12 — Static & Binary Analysis:** Mach-O protections (`MH_PIE`, stack canaries, ARC, FairPlay `cryptid`, W^X segments, `@rpath`, debug symbols with Flutter Dart AOT & pure-C exemptions), weak crypto, unsafe C/PRNG imports, ATS (`NSAllowsArbitraryLoads`, `NSAllowsLocalNetworking`, `NSPinnedDomains` backup-pin checks), entitlements (`get-task-allow`, `default-data-protection`, wildcards, App Groups), `UIFileSharingEnabled`, `LSApplicationQueriesSchemes`, `PrivacyInfo.xcprivacy`, noise-filtered secrets & Shannon entropy (including Flutter `App.framework/App`), and Swift/Obj-C/Dart/RN source scanning.
- **M03 — Privacy & Permissions Assessment:** Declared vs runtime-observed Info.plist permissions, background modes, iOS 17+ privacy manifests (including missing-manifest and required-reason API coverage), and analytics/advertising SDK detection.
- **M04 / M05 / M06 / M07 — Dynamic & Runtime Testing:** `pymobiledevice3` syslog leak monitoring, sandbox storage diffing (`HouseArrestService`), macOS `IOSSimulatorBridge` (`xcrun simctl`), `.ips`/`.crash` log collection, Frida instrumentation (`WKWebView`, `LAContext`, `UIPasteboard`, Keychain ACLs & iCloud sync, `DCAppAttestService`, background snapshots, push payloads, `CCCrypt`, passive `SecTrustEvaluateWithError` & Flutter BoringSSL TLS telemetry, jailbreak/anti-debug telemetry), and device security context recording.
- **M08 — Network & API Security:** Passive `mitmproxy` TLS pinning & query/response BOLA auditing, managed `ProxyProcessManager`, Burp Suite XML ingestion, OpenAPI JSON/YAML analysis, OAuth/JWT/CORS/HSTS/Cache-Control checks, online `.well-known/apple-app-site-association` (AASA) validation, and authorized endpoint verification.
- **M13 — Third-Party Supply Chain & SBOM:** Embedded frameworks, `Podfile.lock`, `Package.resolved`, `Cartfile.resolved`, offline advisory database matching & `tirios advisories update`, plus **CycloneDX 1.5** and **SPDX 2.3** SBOM generation.
- **M14 / M15 / M16 / M17 / M18 / M19 / M20 — Orchestration, CVSS v4.0, Hardening, Evidence, SQLite & Retesting:** 9 capability-gated assessment profiles, pure-Python **CVSS v4.0** scoring, ZIP-bomb/symlink-safe `IPAWorkspace`, SQLite schema v3 (14 entities + integrity & backup), SHA-256 verified & redacted Evidence ZIP packages, CSRF-hardened dashboard, cross-module correlation & rule-level consolidation, offline intelligence assistant, suppressions export, and baseline-vs-current retest/posture comparison (`compare`, `retest`).
- **Section 8 Reporting:** JSON, **SARIF v2.1.0**, interactive consolidated HTML (with 8-domain OWASP MASVS v2.0 coverage matrix, CVSS v4.0 scores/vectors, POC verification steps, patching recommendations, and embedded screenshot previews), WeasyPrint PDF, CSV vulnerability register, CycloneDX/SPDX SBOM, Executive Summary, Evidence Appendix, Retest HTML/PDF, and Posture Comparison HTML reports.

## Installation & Verification

```bash
pip install -e ".[all]"   # Or `pip install -e ".[reporting,dev]"` for offline + PDF + tests
tirios --version
tirios doctor
```

## Quick Start

```bash
tirios app inspect --ipa TargetApp.ipa
tirios device capabilities --type all
tirios sbom generate --ipa TargetApp.ipa --format cyclonedx --output ./reports/sbom.json
tirios assess --ipa TargetApp.ipa --profile standard --engagement-id ENG-IOS-001 --output ./reports --csv --sarif --fail-on High --evidence-zip --exec-report --evidence-appendix --pdf
tirios evidence verify --engagement-id ENG-IOS-001 --db ./reports/tirios.db
tirios retest --baseline ./reports/ENG-IOS-001_report.json --current ./reports/ENG-IOS-002_report.json --html ./reports/retest.html --db ./reports/tirios.db
tirios compare --v1 ./reports/ENG-IOS-001_report.json --v2 ./reports/ENG-IOS-002_report.json --html ./reports/compare.html
tirios triage --engagement-id ENG-IOS-001 --db ./reports/tirios.db --fingerprint <fp> --status Confirmed --actor analyst1
tirios suppressions export --engagement-id ENG-IOS-001 --db ./reports/tirios.db -o ./suppressions.json --expires-days 90
tirios dashboard --db ./reports/tirios.db --port 8765
tirios interactive
```

Backward-compatible commands (`tir-ios scan`, `tir-ios dast`, `tir-ios merge`) remain fully supported. Sample reports live in [samples/](samples/).

See [docs/OPERATIONAL_MANUAL.md](docs/OPERATIONAL_MANUAL.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SCRIPTS_AND_AGENTS.md](docs/SCRIPTS_AND_AGENTS.md), and [RELEASE_MANIFEST.json](RELEASE_MANIFEST.json) for full details.
