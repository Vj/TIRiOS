# Prebuilt Frida Agents & Standalone iOS Pentester Scripts

## Prebuilt Passive Frida Agents (`tir_ios/modules/dast/agents/`)
- **`audit_agent.js`**: Passively observes `WKWebView` JS bridges (`addScriptMessageHandler:name:`), `allowFileAccessFromFileURLs` / `allowUniversalAccessFromFileURLs`, `LAContext` biometric usage vs `SecAccessControlCreateWithFlags`, global `UIPasteboard` writes, TCC permission requests (`AVCaptureDevice`, `CLLocationManager`, `ATTrackingManager`), `CCCrypt` weak cipher/ECB usage, `SecTrustEvaluate*` calls, and `UIApplication -openURL:options:completionHandler:`.
- **`resilience_agent.js`**: Passively observes `SecItemAdd` / `SecItemUpdate` Keychain accessibility flags (`kSecAttrAccessible`), background UI snapshot obscuring, rootful & rootless jailbreak paths (`/var/jb/...`, `Sileo.app`, `Substitute`, `libhooker`, `ElleKit`), `_dyld_get_image_name`, `sysctl`, and `ptrace`.
- **`network_observer.js`**: Passively logs `NSURLSession` outgoing requests, inspects `UNUserNotificationCenter` push notification payloads for sensitive indicators (`P03`), records `SecKeyCreateRandomKey` Secure Enclave (`kSecAttrTokenIDSecureEnclave`) usage, and emits passive read-only `TIR_TRUST_EVENT` telemetry on `SecTrustEvaluateWithError`.

## Standalone Pentester Helper Scripts (`scripts/`)
All standalone scripts delegate parsing and string extraction to `tir_ios` public APIs without duplicating core scanner logic:
- **`scripts/ios_entitlements_diff.py`**: Compares entitlements, URL schemes, associated domains, and embedded framework versions between two `.ipa` builds (`ApplicationIdentifier`).
  ```bash
  python scripts/ios_entitlements_diff.py App_v1.ipa App_v2.ipa -o diff.json
  ```
- **`scripts/ios_recon_extractor.py`**: Extracts and classifies URLs (`http/https/ws/wss`), cloud storage/Firebase endpoints, and SQLite/Realm database references from an `.ipa` (`SecretsScanner.extract_macho_strings`, `SecretsScanner.read_asset_as_text`).
  ```bash
  python scripts/ios_recon_extractor.py TargetApp.ipa -o recon.json
  ```
- **`scripts/ios_privacy_manifest_audit.py`**: Audits iOS 17+ `PrivacyInfo.xcprivacy` manifests across the app bundle and embedded frameworks (`PermissionsPrivacyAuditor.parse_privacy_manifests`).
  ```bash
  python scripts/ios_privacy_manifest_audit.py TargetApp.ipa
  ```
