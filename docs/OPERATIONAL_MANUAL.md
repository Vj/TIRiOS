# TIRiOS v1.0.0 Operational Manual

This manual is organized as a **step-by-step penetration testing playbook**. If you are starting on a new `.ipa`, follow the **Quick-Start Decision Table** below rather than running every command in sequence.

---

## Quick Start: Which Commands Do You Run for a New `.ipa`?

> **Path Tip:** Always wrap paths containing spaces in double quotes (e.g. `"/path/with spaces/TargetApp.ipa"`).  
> **Consistent IDs:** Replace `ENG-001` with your engagement ID (and use `ENG-002` for retests). All outputs are saved under `./reports/` unless `--output` is changed.

| Your Testing Scenario | Exact Commands to Run |
|---|---|
| **A. Offline `.ipa` Only** *(most common starting point)* | 
1. `tirios app inspect --ipa TargetApp.ipa` *(check stack & bundle ID — prints to terminal)*<br>
2. `tirios assess --ipa TargetApp.ipa --profile standard --engagement-id ENG-001 --csv --sarif --exec-report --evidence-appendix --evidence-zip --pdf` |
| **B. `.ipa` + Source Code / OpenAPI / Burp / HAR Export** | 
1. `tirios app inspect --ipa TargetApp.ipa`<br>
2. `tirios assess --ipa TargetApp.ipa --source ./src --api-spec ./openapi.json --burp-xml ./burp.xml --har ./capture.har --profile standard --engagement-id ENG-001 --csv --exec-report --evidence-appendix --pdf` |

| **C. Live Device / Simulator DAST + Proxy** | 
1. `tirios doctor --json-out && tirios device list` *(confirm device/Frida status)*<br>
2. `tirios assess --ipa TargetApp.ipa --profile comprehensive --engagement-id ENG-001 --duration 60 --run-proxy --proxy-port 8080 --csv --exec-report --evidence-appendix --pdf` *(use `--profile non-jailbroken` on non-jailbroken devices)* |

| **D. Retesting a Fixed v2 Build (`ENG-002`)** | 
1. `tirios assess --ipa TargetApp_v2.ipa --profile standard --engagement-id ENG-002 --csv --pdf`<br>
2. `tirios retest --baseline ./reports/ENG-001_report.json --current ./reports/ENG-002_report.json -o ./reports/retest_diff.json --html ./reports/retest_diff.html --pdf ./reports/retest_diff.pdf --db ./reports/tirios.db` |

### What `tirios assess` Creates Automatically vs. `app inspect`
- `tirios app inspect` prints JSON metadata **to stdout only** (it does **not** write files to `./reports/`). Redirect `> inspect.json` if you want to save it.
- `tirios assess` writes findings into `./reports/tirios.db` and generates `ENG-001_report.json`, `ENG-001_report.html` (plus `.pdf`, `.sarif`, `_findings.csv`, `_sbom_cyclonedx.json`, `_executive_summary.*`, `_evidence_appendix.*`, `_evidence.zip`, `_checkpoint.json`, and `_audit.log` depending on flags).
- Reports include **CVSS v4.0** scoring, explicit **Limitations of This Assessment** honesty statements, reproducibility metadata (`rule_pack_version`, `config_flags`), **OWASP MASVS v2.0** 8-domain coverage, **OWASP Mobile Top 10 (2024 M1–M10)** mapping, **Indian BFSI & Regulatory Control Mapping** (`RBI`, `NPCI`, `SEBI CSCRF`, `CERT-In`, `DPDP Act`, `PCI-DSS v4.0`), an **Attack-Surface Manual Testing Checklist**, per-finding `Impact`, `Likelihood`, `POC`, and `Patching Recommendation`, a **Prioritized Remediation Roadmap**, Conclusion/Sign-Off, and Appendices A–C (CVSS/Glossary/Active Request Log).

---

## 1. Environment Check & Device Capabilities `[PRE-CHECK]`
Run `doctor` once on a new machine. Run the `device` commands **only when planning live dynamic analysis (DAST)** on a physical iPhone or macOS Simulator:
```bash
# Check Python packages, WeasyPrint, Frida, mitmdump, and connected tooling
tirios doctor --json-out

# List USB-connected iPhones and booted macOS Simulators (stdout only)
tirios device list

# Inspect a specific connected device / simulator capabilities and Frida readiness
tirios device inspect --device <udid-or-sim>

# Compare DAST support across Simulator, Non-Jailbroken, and Jailbroken devices
tirios device capabilities --type all
```

---

## 2. Step 1 — Target Identification & Optional SBOM `[PICK ONE]`
Run **one** `app inspect` command matching the artifact you received. For any new `.ipa`, use the `--ipa` command:
```bash
# [PICK ONE] Standard starting point for an IPA (prints JSON inventory to terminal)
tirios app inspect --ipa TargetApp.ipa

# Other supported input types (only if you do NOT have an .ipa):
tirios app inspect --bundle ./Payload/TargetApp.app
tirios app inspect --source ./MyiOSAppSource
tirios app inspect --api-spec ./openapi.yaml
tirios app inspect --installed com.example.target
```

**What to note from `app inspect` output before Step 2:**
- `bundle_id` & `executable_name` — required if you run `tirios runtime monitor` or `tir-ios dast`.
- `detected_frameworks` — tells you whether the app uses `Flutter`, `React Native`, `Cordova / Capacitor`, `Firebase`, or `Native iOS` (use this to decide which optional scripts in **Section 6** to run).
- `missing_privacy_manifests` — embedded frameworks lacking iOS 17+ `PrivacyInfo.xcprivacy`.

```bash
# [OPTIONAL] Standalone SBOM only (skip if running `tirios assess`, which builds CycloneDX SBOM by default)
tirios sbom generate --ipa TargetApp.ipa --source ./MyiOSAppSource --format cyclonedx --output ./reports/sbom.json
```

---

## 3. Step 2 — Run Core Assessment (`assess`) or Live Runtime (`runtime`) `[PICK ONE PROFILE]`
All `assess` findings are scored using **CVSS v4.0** (`tir_ios/core/cvss4.py`), consolidated across duplicate framework/asset occurrences, and enriched with **POC / Verification Steps** and stack-specific **Patching Recommendations**.

### Offline / Static & CI/CD Profiles *(no iOS device required)*
- **Quick screening** *(fast triage pass on a new `.ipa`)*:
  ```bash
  tirios assess --ipa TargetApp.ipa --profile quick --engagement-id ENG-001
  ```
- **Standard offline assessment** *(recommended full client deliverable with HTML, PDF, CSV, Exec Summary, Appendix & Evidence ZIP; reuses SHA-256 IPA cache automatically — pass `--no-ipa-cache` to bypass; add `--custom-rules`, `--enable-semgrep`, or `--export-web-targets` when needed)*:
  ```bash
  tirios assess --ipa TargetApp.ipa --source ./src --profile standard --engagement-id ENG-001 --csv --export-web-targets --evidence-zip --exec-report --evidence-appendix --pdf
  ```
  *(Omit `--source ./src` if you only have the `.ipa`. Note: inspect rule pack licenses before bundling external Semgrep packs; keep third-party packs external to operator hosts.)*
- **CI/CD pipeline with SARIF v2.1.0 & severity gate** *(`--fail-on` exits with code `2` when open findings meet/exceed threshold)*:
  ```bash
  tirios assess --ipa TargetApp.ipa --profile standard --engagement-id ENG-CI-001 --sarif --fail-on High --suppressions ./suppressions.json
  ```

### API & Dynamic Analysis Profiles *(device / proxy / traffic artifacts)*
- **API-focused assessment** *(combine OpenAPI spec, Burp Suite XML, Proxyman/Charles HAR `.har`, OWASP ZAP export, or multi-role test accounts — requires explicit `--online --active-authorized --scope-hosts` plus `"accounts_verified_in_scope": true` inside `test_accounts.json` for live BOLA, App Attest, Device Binding & TLS posture probes)*:
  ```bash
  tirios assess --api-spec ./openapi.json --burp-xml ./burp.xml --har ./capture.har --zap-report ./zap.json --test-accounts ./test_accounts.json --profile api-focused --engagement-id ENG-001 --online --active-authorized --scope-hosts staging-api.example.com --api-base-url https://staging-api.example.com
  ```
- **Comprehensive live assessment** *(connected USB device + Frida BoringSSL/App Attest/Keychain telemetry + managed `mitmdump` proxy; exercise app flows during the `--duration` window)*:
  ```bash
  tirios assess --ipa TargetApp.ipa --api-spec ./openapi.json --profile comprehensive --engagement-id ENG-001 --duration 60 --run-proxy --proxy-port 8080 --pdf --exec-report --evidence-appendix
  ```
  *(Use `--profile non-jailbroken` on non-jailbroken devices; add `--udid <UDID>` if multiple devices are connected.)*

### Standalone Runtime, Resume & Interactive Helpers
- **Live runtime monitor only** *(attach without re-running static scans; copy `--bundle-id` and `--executable` from Step 1 `app inspect`)*:
  ```bash
  tirios runtime monitor --engagement-id ENG-001 --bundle-id com.example.app --executable TargetApp --duration 30
  ```
- **Offline sandbox & Keychain container analysis** *(deep local storage & SQLite/iOS `URLCache` `Cache.db` BLOB inspection on a pulled container directory)*:
  ```bash
  tirios runtime analyze --engagement-id ENG-001 --db ./reports/tirios.db --container-dir ./pulled_sandbox --keychain-dump ./keychain.json
  ```
- **Resume an interrupted assessment from checkpoint:**
  ```bash
  tirios assess --ipa TargetApp.ipa --resume ./reports/ENG-001_checkpoint.json --profile comprehensive --engagement-id ENG-001
  ```
- **Interactive guided wizard (Full Assessment OR 7-Script Audit Suite checklist):**
  ```bash
  tirios interactive
  ```
  *(Choose Mode `1` for full end-to-end `assess` or Mode `2` for step-by-step guided selection across all 7 modular scripts in `scripts/`.)*

---

## 4. Regenerating Reports & Verifying Evidence `[POST-TRIAGE / QA ONLY]`
You do **not** need to run `tirios report` immediately after `tirios assess` — `assess` already exports those files. Use `tirios report` **after** updating finding statuses via `triage` or `dashboard` so regenerated HTML/PDF/SARIF reports reflect your reviewed statuses without re-scanning:
```bash
# Re-export updated reports from SQLite (includes 8-domain OWASP MASVS v2.0 matrix & inline evidence previews)
tirios report --engagement-id ENG-001 --db ./reports/tirios.db --output ./reports --html --pdf --csv --sarif --sbom cyclonedx --exec-report --evidence-appendix

# Verify & export SHA-256 chain-of-custody evidence artifacts
tirios evidence list --engagement-id ENG-001 --db ./reports/tirios.db
tirios evidence verify --engagement-id ENG-001 --db ./reports/tirios.db
tirios evidence export --engagement-id ENG-001 --db ./reports/tirios.db -o ./reports/ENG-001_evidence.zip
```

---

## 5. Manual Validation, Triage (`<fp>`), Suppressions & Retesting `[VALIDATION & RETEST]`

### Step A — Find the Finding Fingerprint (`<fp>`)
Before running `tirios triage`, look up the 16-character hex `fingerprint` (`<fp>`) from SQLite, JSON, CSV (`fingerprint` column), or SARIF (`partialFingerprints["tirios/v1"]`):
```bash
# Option 1: Query from SQLite
sqlite3 ./reports/tirios.db "SELECT fingerprint, finding_id, severity, location, title FROM findings WHERE engagement_id='ENG-001';"

# Option 2: Query from JSON report
python3 -c "import json; r=json.load(open('./reports/ENG-001_report.json')); print('\n'.join(f\"{f['fingerprint']}  {f['finding_id']}  {f['location']}  {f['title']}\" for f in r['findings']))"
```

### Step B — Update Lifecycle Status & Export Reusable Suppressions
Supported statuses (`VALID_LIFECYCLE_STATUSES`): `Detected`, `Under validation`, `Confirmed`, `Suspected`, `False positive`, `Accepted risk`, `Suppressed`, `Reported`, `Remediation in progress`, `Retest pending`, `Fixed`, `Reopened`.
```bash
# Update finding lifecycle status with actor audit trail
tirios triage --engagement-id ENG-001 --db ./reports/tirios.db --fingerprint <fp> --status "False positive" --actor analyst1 --notes "Verified Lottie asset"

# Export False Positive / Accepted Risk / Suppressed findings into a time-bounded suppressions.json allowlist
tirios suppressions export --engagement-id ENG-001 --db ./reports/tirios.db -o ./suppressions.json --expires-days 90
```

### Step C — Retest & Version Comparison Against Fixed Build (`ENG-002`)
```bash
# Retest comparison (absent findings stay 'Retest pending' until verified) + SQLite history
tirios retest --baseline ./reports/ENG-001_report.json --current ./reports/ENG-002_report.json -o ./reports/retest_diff.json --html ./reports/retest_diff.html --pdf ./reports/retest_diff.pdf --db ./reports/tirios.db

# App version SHA-256, entitlements, dependencies, API, and posture delta
tirios compare --v1 ./reports/ENG-001_report.json --v2 ./reports/ENG-002_report.json -o ./reports/compare.json --html ./reports/compare.html
```

---

## 6. Optional Stack-Specific Pentester Scripts (`scripts/`) `[WHEN APPLICABLE]`
Use `detected_frameworks` from **Step 1 (`tirios app inspect`)** to decide which standalone helper scripts to run for deeper JSON analysis:

| When to Run | Command |
|---|---|
| `app inspect` detected **Flutter** | `python scripts/ios_flutter_audit.py TargetApp.ipa -o ./reports/flutter_audit.json` |
| `app inspect` detected **React Native / Cordova / Hermes** | `python scripts/ios_rn_bundle_audit.py TargetApp.ipa -o ./reports/rn_audit.json` |
| `app inspect` detected **Firebase** (`GoogleService-Info.plist`) | `python scripts/ios_firebase_config_audit.py TargetApp.ipa -o ./reports/firebase_audit.json` *(add `--online` for read-only RTDB/Firestore/Storage checks)* |
| You pulled a sandbox container & Keychain JSON offline | `python scripts/ios_sandbox_offline_audit.py ./pulled_sandbox --keychain-dump ./keychain.json -o ./reports/sandbox_audit.json` |
| `app inspect` reported missing `PrivacyInfo.xcprivacy` | `python scripts/ios_privacy_manifest_audit.py TargetApp.ipa --include-missing -o ./reports/privacy_audit.json` |
| You have both `v1` and `v2` `.ipa` builds to diff | `python scripts/ios_entitlements_diff.py App_v1.ipa App_v2.ipa -o ./reports/ipa_diff.json` |
| You want URL/cloud/DB recon, custom schemes, web targets & AASA / Simulator deep-link fuzzing | `python scripts/ios_recon_extractor.py TargetApp.ipa --online-aasa --export-web-targets ./reports/web_targets.json -o ./reports/recon.json` *(add `--probe-simulator` or `--fuzz-simulator` on macOS Simulator)* |

---

## 7. Advisory Database Updates & Local Web Dashboard `[ADMIN / OPTIONAL UI]`
```bash
# Offline / controlled local advisory feed update
tirios advisories update --source ./cert_advisories.json --target ./tir_ios/rules/advisories.json

# Launch local CSRF-protected SQLite web UI (optionally scoped to workspace root)
tirios dashboard --db ./reports/tirios.db --host 127.0.0.1 --port 8765 --workspace-root ./assessments
```

---

## 8. Combining Multi-Surface Reports (`merge`) & Legacy Commands (`tir-ios`)
- **Combine iOS SAST/DAST and external Web/API JSON finding exports into one deduplicated client report** *(preserves CVSS v4.0, Mobile Top 10, Impact/Likelihood, POC, and Roadmap sections)*:
  ```bash
  tirios merge ./reports/ENG-001_report.json ./web_findings.json -o ./reports/combined.json --html ./reports/combined.html --pdf ./reports/combined.pdf
  ```
- **Legacy 3-step `tir-ios` workflow** *(`[DEPRECATED FOR NEW ENGAGEMENTS]` — prefer `tirios assess` in Section 3; retained only for existing automation compatibility)*:
  ```bash
  tir-ios scan TargetApp.ipa -o sast.json --html sast.html --pdf sast.pdf
  tir-ios dast com.example.target --executable TargetApp --duration 60 -o dast.json
  tir-ios merge sast.json dast.json -o final.json --pdf final.pdf
  ```
