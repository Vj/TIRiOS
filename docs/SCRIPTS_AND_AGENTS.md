# Prebuilt Frida Agents & Standalone iOS Pentester Scripts

## Prebuilt Passive Frida Agents (`tir_ios/modules/dast/agents/`)
- **`audit_agent.js`**: Passively observes `WKWebView` JS bridges (`addScriptMessageHandler:name:`), `allowFileAccessFromFileURLs` / `allowUniversalAccessFromFileURLs`, `LAContext` biometric usage vs `SecAccessControlCreateWithFlags`, global `UIPasteboard` writes, TCC permission requests (`AVCaptureDevice`, `CLLocationManager`, `ATTrackingManager`), `CCCrypt` weak cipher/ECB usage, `SecTrustEvaluate*` calls, and `UIApplication -openURL:options:completionHandler:`.
- **`resilience_agent.js`**: Passively observes `SecItemAdd` / `SecItemUpdate` Keychain accessibility flags (`kSecAttrAccessible`), `kSecAttrSynchronizable` (iCloud Keychain sync), `kSecAttrAccessControl` ACL attachment, background UI snapshot obscuring, rootful & rootless jailbreak paths (`/var/jb/...`, `Sileo.app`, `Substitute`, `libhooker`, `ElleKit`), `_dyld_get_image_name`, `sysctl`, `ptrace`, and `DCAppAttestService` Apple App Attest usage (`sawAppAttest`).
- **`network_observer.js`**: Passively logs `NSURLSession` outgoing requests (`dataTaskWithRequest:`, `dataTaskWithRequest:completionHandler:`, `uploadTaskWithRequest:fromData:completionHandler:`, `downloadTaskWithRequest:completionHandler:`), inspects `UNUserNotificationCenter` push notification payloads for sensitive indicators, records `SecKeyCreateRandomKey` Secure Enclave (`kSecAttrTokenIDSecureEnclave`) usage, and emits passive read-only `TIR_TRUST_EVENT` telemetry for both `Security.framework` (`SecTrustEvaluateWithError`) and Flutter BoringSSL (`Flutter.framework` / `SSL_CTX_set_custom_verify` / `ssl_crypto_x509_session_verify_cert_chain`).

## Standalone Pentester Helper Scripts (`scripts/`)
All standalone scripts delegate parsing and analysis to `tir_ios` public APIs without duplicating core scanner logic:
- **`scripts/ios_flutter_audit.py`**: Inspects Flutter IPAs (`Flutter.framework` / `App.framework/App`) for Dart AOT symbol/package path exposure (`--obfuscate --split-debug-info` check), embedded endpoints, security-sensitive Flutter plugins (`flutter_secure_storage`, `local_auth`, `webview_flutter`, `sqflite`, etc.), and bundled asset configs.
  ```bash
  python scripts/ios_flutter_audit.py TargetApp.ipa -o flutter_audit.json
  ```
- **`scripts/ios_rn_bundle_audit.py`**: Audits React Native (`main.jsbundle`, `hermes.framework`) and Cordova/Capacitor (`www/` / `public/`) IPAs for exposed `.js.map` source maps, `AsyncStorage` keys, endpoints, and secret indicators.
  ```bash
  python scripts/ios_rn_bundle_audit.py TargetApp.ipa -o rn_audit.json
  ```
- **`scripts/ios_firebase_config_audit.py`**: Performs read-only inspection of `GoogleService-Info.plist` and `REVERSED_CLIENT_ID` URL schemes inside an `.ipa`, generating an owner Google Cloud / Firebase Console verification checklist (Bundle ID restrictions, API allowlists, App Check, security rules).
  ```bash
  python scripts/ios_firebase_config_audit.py TargetApp.ipa -o firebase_audit.json
  ```
- **`scripts/ios_sandbox_offline_audit.py`**: Audits a pulled iOS sandbox container directory and optional Keychain dump JSON offline using `SandboxStorageMonitor.assess_storage_container`.
  ```bash
  python scripts/ios_sandbox_offline_audit.py ./pulled_sandbox --keychain-dump ./keychain.json -o sandbox_audit.json
  ```
- **`scripts/ios_entitlements_diff.py`**: Compares entitlements, URL schemes, associated domains, and embedded framework versions between two `.ipa` builds (`ApplicationIdentifier`).
  ```bash
  python scripts/ios_entitlements_diff.py App_v1.ipa App_v2.ipa -o diff.json
  ```
- **`scripts/ios_recon_extractor.py`**: Extracts and classifies URLs (`http/https/ws/wss`), cloud storage/Firebase endpoints, and SQLite/Realm database references from an `.ipa` (`SecretsScanner.extract_macho_strings`, `SecretsScanner.read_asset_as_text`).
  ```bash
  python scripts/ios_recon_extractor.py TargetApp.ipa -o recon.json
  ```
- **`scripts/ios_privacy_manifest_audit.py`**: Audits iOS 17+ `PrivacyInfo.xcprivacy` manifests across the app bundle and embedded frameworks (`PermissionsPrivacyAuditor.parse_privacy_manifests`, plus `--include-missing` via `audit_missing_privacy_manifests`).
  ```bash
  python scripts/ios_privacy_manifest_audit.py TargetApp.ipa --include-missing
  ```
