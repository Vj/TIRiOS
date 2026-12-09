# TIRiOS v1.0.0 Operational Manual

## 1. Environment Check & Device Capabilities
Run diagnostics and inspect connected device/simulator parity before starting an engagement:
```bash
tirios doctor --json-out
tirios device list
tirios device inspect --device <udid-or-sim>
tirios device capabilities --type all
```

## 2. Target Identification & Standalone SBOM Generation
Target identification (`app inspect`) extracts signing/entitlement metadata, embedded frameworks, URL schemes, detected runtime stack (`Flutter`, `React Native`, `Cordova / Capacitor`, `Firebase`, or `Native iOS`), and frameworks missing `PrivacyInfo.xcprivacy`:
```bash
tirios app inspect --ipa TargetApp.ipa
tirios app inspect --bundle ./Payload/TargetApp.app
tirios app inspect --source ./MyiOSAppSource
tirios app inspect --api-spec ./openapi.yaml
tirios app inspect --installed com.example.target
tirios sbom generate --ipa TargetApp.ipa --source ./MyiOSAppSource --format cyclonedx --output ./reports/sbom.json
```

## 3. Running Assessments by Profile & CI/CD Gates
All findings are scored using **CVSS v4.0** (`tir_ios/core/cvss4.py`), consolidated across duplicate framework/asset occurrences, and enriched with **POC / Verification Steps** and stack-specific **Patching Recommendations**:

- **Quick screening:**
  `tirios assess --ipa TargetApp.ipa --profile quick --engagement-id ENG-001`
- **Standard offline assessment (HTML, PDF, CSV, Exec Summary, Evidence Appendix & ZIP):**
  `tirios assess --ipa TargetApp.ipa --source ./src --profile standard --engagement-id ENG-002 --csv --evidence-zip --exec-report --evidence-appendix --pdf`
- **CI/CD pipeline with SARIF v2.1.0 & severity gate (`--fail-on` exits with code 2 when breached):**
  `tirios assess --ipa TargetApp.ipa --profile standard --engagement-id ENG-CI-001 --sarif --fail-on High --suppressions ./suppressions.json`
- **API-focused assessment (with OpenAPI / Burp / OWASP ZAP / authorized multi-role accounts):**
  `tirios assess --api-spec ./openapi.json --burp-xml ./burp.xml --zap-report ./zap.json --test-accounts ./test_accounts.json --profile api-focused --engagement-id ENG-003 --online --api-base-url https://staging-api.example.com`
- **Comprehensive (with connected iOS device, Frida BoringSSL/App Attest/Keychain telemetry, proxy, and PDF):**
  `tirios assess --ipa TargetApp.ipa --api-spec ./openapi.json --profile comprehensive --engagement-id ENG-004 --run-proxy --pdf --exec-report --evidence-appendix`
- **Runtime monitoring & deep local storage analysis:**
  `tirios runtime monitor --engagement-id ENG-004 --bundle-id com.example.app --executable TargetApp --duration 30`
  `tirios runtime analyze --engagement-id ENG-004 --db ./reports/tirios.db --container-dir ./pulled_sandbox --keychain-dump ./keychain.json`
- **Resume interrupted assessment from static checkpoint:**
  `tirios assess --ipa TargetApp.ipa --resume ./reports/ENG-004_checkpoint.json --profile comprehensive --engagement-id ENG-004`
- **Interactive guided wizard:** `tirios interactive`

## 4. Regenerating Reports & Managing Evidence Integrity
Reports include an 8-domain **OWASP MASVS v2.0 Coverage Matrix**, consolidated findings, **CVSS v4.0** scores/vectors, **POC / Verification Steps**, **Patching Recommendations**, and embedded screenshot previews in the Evidence Appendix:
```bash
tirios report --engagement-id ENG-002 --db ./reports/tirios.db --output ./reports --html --pdf --csv --sarif --sbom cyclonedx --exec-report --evidence-appendix
tirios evidence list --engagement-id ENG-004 --db ./reports/tirios.db
tirios evidence verify --engagement-id ENG-004 --db ./reports/tirios.db
tirios evidence export --engagement-id ENG-004 --db ./reports/tirios.db -o ./reports/ENG-004_evidence.zip
```

## 5. Remediation Verification, Triage Lifecycle, Suppressions & Version Comparison
```bash
# Retest & HTML/PDF output + SQLite audit recording (absent findings stay 'Retest pending' until verified)
tirios retest --baseline ./reports/ENG-001_report.json --current ./reports/ENG-002_report.json -o ./reports/retest_diff.json --html ./reports/retest_diff.html --pdf ./reports/retest_diff.pdf --db ./reports/tirios.db

# App version SHA-256, entitlements, dependencies, API, and posture delta
tirios compare --v1 ./reports/ENG-001_report.json --v2 ./reports/ENG-002_report.json -o ./reports/compare.json --html ./reports/compare.html

# Update finding lifecycle status across all 12 supported statuses with actor audit trail
tirios triage --engagement-id ENG-002 --db ./reports/tirios.db --fingerprint <fp> --status "False positive" --actor analyst1 --notes "Verified Lottie asset"

# Export triaged False Positive / Accepted Risk findings into a time-bounded suppressions.json allowlist
tirios suppressions export --engagement-id ENG-002 --db ./reports/tirios.db -o ./suppressions.json --expires-days 90
```

## 6. Standalone iOS & Cross-Platform Pentester Scripts (`scripts/`)
```bash
# Flutter / Dart AOT obfuscation, plugin & endpoint audit
python scripts/ios_flutter_audit.py TargetApp.ipa -o flutter_audit.json

# React Native / Hermes / Cordova JS bundle & source-map audit
python scripts/ios_rn_bundle_audit.py TargetApp.ipa -o rn_audit.json

# Read-only GoogleService-Info.plist & Firebase configuration checklist
python scripts/ios_firebase_config_audit.py TargetApp.ipa -o firebase_audit.json

# Offline pulled sandbox container & Keychain dump audit
python scripts/ios_sandbox_offline_audit.py ./pulled_sandbox --keychain-dump ./keychain.json -o sandbox_audit.json

# iOS 17+ PrivacyInfo.xcprivacy coverage & missing framework manifests
python scripts/ios_privacy_manifest_audit.py TargetApp.ipa --include-missing

# Entitlements, URL schemes & framework diff between two IPAs
python scripts/ios_entitlements_diff.py App_v1.ipa App_v2.ipa -o diff.json

# URL, cloud endpoint & database filename recon extractor
python scripts/ios_recon_extractor.py TargetApp.ipa -o recon.json
```

## 7. Advisory Database Updates & Dashboard
```bash
# Offline / controlled local feed update
tirios advisories update --source ./cert_advisories.json --target ./tir_ios/rules/advisories.json

# Launch local CSRF-protected SQLite web UI (optionally scoped to workspace root)
tirios dashboard --db ./reports/tirios.db --host 127.0.0.1 --port 8765 --workspace-root ./assessments
```

## 8. Legacy Backward-Compatible Commands (`tir-ios`)
```bash
tir-ios scan TargetApp.ipa -o sast.json --html sast.html --pdf sast.pdf
tir-ios dast com.example.target --executable TargetApp --duration 60 -o dast.json
tir-ios merge sast.json dast.json -o final.json --pdf final.pdf
```
