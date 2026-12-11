# Prebuilt Frida Agents & Standalone iOS Pentester Scripts

## Prebuilt Passive Frida Agents (`tir_ios/modules/dast/agents/`)
- **`audit_agent.js`**: Passively observes `WKWebView` JS bridges (`addScriptMessageHandler:name:`), `loadRequest:`/`loadHTMLString:baseURL:` `file://` loads, `allowFileAccessFromFileURLs` / `allowUniversalAccessFromFileURLs`, `LAContext` biometric usage vs `SecAccessControlCreateWithFlags`, global `UIPasteboard` writes, `NSUserDefaults -setObject:forKey:` secret-key writes, `NSFileManager` file protection classes at write time, `UITextField` sensitive input `isSecureTextEntry`/`autocorrectionType`, TCC permission requests, `CCCrypt` weak ciphers/ECB/keyBits + null/all-zero/reused IVs, `SecTrustEvaluate*`, and `UIApplication -openURL:options:completionHandler:` / `continueUserActivity:` deep-link sink correlation.
- **`resilience_agent.js`**: Passively observes `SecItemAdd` / `SecItemUpdate` Keychain accessibility flags (`kSecAttrAccessible`), `kSecAttrSynchronizable` (iCloud Keychain sync), missing `kSecAttrAccessControl` ACLs on sensitive keys, background UI snapshot obscuring, rootful & rootless jailbreak paths (`/var/jb/...`, `Sileo.app`, `Substitute`, `libhooker`, `ElleKit`), `_dyld_get_image_name`, `sysctl`, `ptrace`, `DCAppAttestService` Apple App Attest usage (`sawAppAttest`), and **post-trigger enforcement effectiveness** (`exit`/`_exit`/`abort`, `UIAlertController`, `NSURLSession.invalidateAndCancel`) to verify whether triggers actually block execution.
- **`network_observer.js`**: Passively logs `NSURLSession` outgoing requests (`dataTaskWithRequest:`, `dataTaskWithRequest:completionHandler:`, `uploadTaskWithRequest:fromData:completionHandler:`, `downloadTaskWithRequest:completionHandler:`), observes `URLSession:didReceiveChallenge:completionHandler:` server-trust delegates, inspects `UNUserNotificationCenter` push notification payloads for sensitive indicators, records `SecKeyCreateRandomKey` Secure Enclave (`kSecAttrTokenIDSecureEnclave`) usage, and detects `Security.framework`, `TrustKit`, `Alamofire`, and Flutter BoringSSL (`Flutter.framework` / `SSL_CTX_set_custom_verify` / `ssl_crypto_x509_session_verify_cert_chain`) TLS stacks.

## Standalone Pentester Helper Scripts (`scripts/`)
All standalone scripts delegate parsing and analysis to `tir_ios` public APIs without duplicating core scanner logic:
- **`scripts/ios_flutter_audit.py`**: Inspects Flutter IPAs (`Flutter.framework` / `App.framework/App`) for Dart AOT symbol/package path exposure (`--obfuscate --split-debug-info` check), embedded endpoints, `dart:io` `SecurityContext`/`badCertificateCallback` TLS indicators, security-sensitive Flutter plugins (`flutter_secure_storage`, `local_auth`, `webview_flutter`, `sqflite`, etc.), and bundled asset configs.
  ```bash
  python scripts/ios_flutter_audit.py TargetApp.ipa -o flutter_audit.json
  ```
- **`scripts/ios_rn_bundle_audit.py`**: Audits React Native (`main.jsbundle`, `hermes.framework`, compiled `.hbc` / Hermes bytecode) and Cordova/Capacitor (`www/` / `public/`) IPAs for exposed `.js.map` source maps, `AsyncStorage` keys, endpoints, and secret indicators.
  ```bash
  python scripts/ios_rn_bundle_audit.py TargetApp.ipa -o rn_audit.json
  ```
- **`scripts/ios_firebase_config_audit.py`**: Inspects `GoogleService-Info.plist` and `REVERSED_CLIENT_ID` URL schemes inside an `.ipa`, with optional read-only `--online` probes (RTDB `/.json?shallow=true`, Firestore, Storage bucket listing, and GCP API key iOS restriction check) plus an owner Console checklist.
  ```bash
  python scripts/ios_firebase_config_audit.py TargetApp.ipa --online -o firebase_audit.json
  ```
- **`scripts/ios_sandbox_offline_audit.py`**: Audits a pulled iOS sandbox container directory and optional Keychain dump JSON offline using `SandboxStorageMonitor.assess_storage_container`.
  ```bash
  python scripts/ios_sandbox_offline_audit.py ./pulled_sandbox --keychain-dump ./keychain.json -o sandbox_audit.json
  ```
- **`scripts/ios_entitlements_diff.py`**: Compares entitlements, `MinimumOSVersion`, `NS*UsageDescription` permissions, URL schemes, associated domains, and embedded framework versions between two `.ipa` builds (`ApplicationIdentifier`).
  ```bash
  python scripts/ios_entitlements_diff.py App_v1.ipa App_v2.ipa -o diff.json
  ```
- **Dynamic / Device Hooks**: `audit_agent.js` Section 11 observes `JSContext -evaluateScript:` dynamic evaluation and `UIScreen -isCaptured` screen-recording checks; `resilience_agent.js` reports `Observed` certainty metrics (`triggered_checks`, `reaction_observed`, `unobserved_reactions`); `SandboxStorageMonitor` covers `Cookies.binarycookies`, `SplashBoard/Snapshots`, `Library/Keyboard`, `Library/WebKit`, `NSURLCredentialStorage`, `SQLCipher` detection, and `Manifest.db`.
- **`scripts/ios_recon_extractor.py`**: Extracts and classifies URLs (`http/https/ws/wss`), cloud storage/Firebase endpoints, SQLite/Realm database references, custom URL schemes (`CFBundleURLTypes`), `applinks:` domains, and Mach-O Obj-C/Swift advisory `class_dump_surface` categories (`auth`, `payment`, `crypto_keychain`, `debug_resilience`), with `--online-aasa`, Simulator `--probe-simulator` / `--fuzz-simulator`, and `--export-web-targets` (JSON handoff for Web VAPT / TIRtcp).
  ```bash
  python scripts/ios_recon_extractor.py TargetApp.ipa --online-aasa --export-web-targets web_targets.json -o recon.json
  ```
- **`scripts/ios_privacy_manifest_audit.py`**: Audits iOS 17+ `PrivacyInfo.xcprivacy` manifests across the app bundle and embedded frameworks (`PermissionsPrivacyAuditor.parse_privacy_manifests`, plus `--include-missing` for missing framework manifests and Mach-O Required Reason API coverage cross-check).
  ```bash
  python scripts/ios_privacy_manifest_audit.py TargetApp.ipa --include-missing -o privacy_audit.json
  ```

## Custom YAML Rule Authoring & License Hygiene
Teams can supply custom patterns via `--custom-rules` without touching core TIRiOS code (see [samples/custom_rules_example.yaml](../samples/custom_rules_example.yaml)):
1. Include `license`, `rule_id`, `title`, `severity`, `pattern`, `remediation`, **`vulnerable_sample`**, and **`safe_sample`** for every rule.
2. Validate rules before use with `RuleRegistry.validate_custom_rule_fixtures(Path("my_rules.yaml"))` to catch false positives early.
3. Verify OSS license compatibility (`Apache-2.0` / `MIT` preferred; avoid bundling `LGPL`/non-commercial third-party Semgrep packs directly into commercial distributions — keep `--enable-semgrep` external to operator environments).
