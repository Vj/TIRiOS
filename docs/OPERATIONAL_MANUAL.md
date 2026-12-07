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
```bash
tirios app inspect --ipa TargetApp.ipa
tirios app inspect --bundle ./Payload/TargetApp.app
tirios app inspect --source ./MyiOSAppSource
tirios app inspect --api-spec ./openapi.yaml
tirios app inspect --installed com.example.target
tirios sbom generate --ipa TargetApp.ipa --source ./MyiOSAppSource --format cyclonedx --output ./reports/sbom.json
```

## 3. Running Assessments by Profile
- **Quick screening:** `tirios assess --ipa TargetApp.ipa --profile quick --engagement-id ENG-001`
- **Standard offline assessment:** `tirios assess --ipa TargetApp.ipa --source ./src --profile standard --engagement-id ENG-002 --csv --evidence-zip --exec-report --evidence-appendix`
- **API-focused assessment (with OpenAPI / Burp / OWASP ZAP / authorized multi-role accounts):**
  `tirios assess --api-spec ./openapi.json --burp-xml ./burp.xml --zap-report ./zap.json --test-accounts ./test_accounts.json --profile api-focused --engagement-id ENG-003 --online --api-base-url https://staging-api.example.com`
- **Comprehensive (with connected iOS device, proxy, and PDF deliverables):**
  `tirios assess --ipa TargetApp.ipa --api-spec ./openapi.json --profile comprehensive --engagement-id ENG-004 --run-proxy --pdf --exec-report --evidence-appendix`
- **Runtime monitoring & deep local storage analysis:**
  `tirios runtime monitor --engagement-id ENG-004 --bundle-id com.example.app --executable TargetApp --duration 30`
  `tirios runtime analyze --engagement-id ENG-004 --db ./reports/tirios.db --container-dir ./pulled_sandbox --keychain-dump ./keychain.json`
- **Resume interrupted assessment from static checkpoint:**
  `tirios assess --ipa TargetApp.ipa --resume ./reports/ENG-004_checkpoint.json --profile comprehensive --engagement-id ENG-004`
- **Interactive guided wizard:** `tirios interactive`

## 4. Regenerating Reports & Managing Evidence Integrity
```bash
tirios report --engagement-id ENG-002 --db ./reports/tirios.db --output ./reports --html --pdf --csv --sbom cyclonedx --exec-report --evidence-appendix
tirios evidence list --engagement-id ENG-004 --db ./reports/tirios.db
tirios evidence verify --engagement-id ENG-004 --db ./reports/tirios.db
tirios evidence export --engagement-id ENG-004 --db ./reports/tirios.db -o ./reports/ENG-004_evidence.zip
```

## 5. Remediation Verification, Triage Lifecycle & Version Comparison
```bash
# Retest & HTML/PDF output + SQLite audit recording (absent findings stay 'Retest pending' until verified)
tirios retest --baseline ./reports/ENG-001_report.json --current ./reports/ENG-002_report.json -o ./reports/retest_diff.json --html ./reports/retest_diff.html --pdf ./reports/retest_diff.pdf --db ./reports/tirios.db

# App version SHA-256, entitlements, dependencies, API, and posture delta
tirios compare --v1 ./reports/ENG-001_report.json --v2 ./reports/ENG-002_report.json -o ./reports/compare.json --html ./reports/compare.html

# Update finding lifecycle status across all 12 supported statuses with actor audit trail
tirios triage --engagement-id ENG-002 --db ./reports/tirios.db --fingerprint <fp> --status "Remediation in progress" --actor analyst1 --notes "Fix scheduled"
```

## 6. Advisory Database Updates & Dashboard
```bash
# Offline / controlled local feed update
tirios advisories update --source ./cert_advisories.json --target ./tir_ios/rules/advisories.json

# Launch local CSRF-protected SQLite web UI (optionally scoped to workspace root)
tirios dashboard --db ./reports/tirios.db --host 127.0.0.1 --port 8765 --workspace-root ./assessments
```

## 7. Legacy Backward-Compatible Commands (`tir-ios`)
```bash
tir-ios scan TargetApp.ipa -o sast.json --html sast.html --pdf sast.pdf
tir-ios dast com.example.target --executable TargetApp --duration 60 -o dast.json
tir-ios merge sast.json dast.json -o final.json --pdf final.pdf
```
