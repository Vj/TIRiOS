'use strict';

if (ObjC.available) {
    const emitFinding = (checkType, location, evidence) => {
        send({
            category: 'TIR_DAST_EVENT',
            check_type: checkType,
            location: location,
            evidence: evidence
        });
    };

    // 1. WKWebView Configuration & JS Bridge Audit
    try {
        const WKUserContentController = ObjC.classes.WKUserContentController;
        if (WKUserContentController) {
            const addHandler = WKUserContentController['- addScriptMessageHandler:name:'];
            if (addHandler) {
                Interceptor.attach(addHandler.implementation, {
                    onEnter(args) {
                        if (args[2].isNull() || args[3].isNull()) return;
                        const handlerObj = new ObjC.Object(args[2]);
                        const bridgeName = new ObjC.Object(args[3]).toString();
                        emitFinding(
                            'WEBVIEW_JS_BRIDGE',
                            'WKUserContentController -addScriptMessageHandler:name:',
                            `Exposed native JS bridge '${bridgeName}' handled by ${handlerObj.$className}`
                        );
                    }
                });
            }
        }

        const WKPreferences = ObjC.classes.WKPreferences;
        if (WKPreferences && WKPreferences['- setValue:forKey:']) {
            Interceptor.attach(WKPreferences['- setValue:forKey:'].implementation, {
                onEnter(args) {
                    if (args[2].isNull() || args[3].isNull()) return;
                    const val = new ObjC.Object(args[2]).toString();
                    const key = new ObjC.Object(args[3]).toString();
                    if (key === 'allowFileAccessFromFileURLs' && (val === '1' || val.toLowerCase() === 'true')) {
                        emitFinding(
                            'WEBVIEW_FILE_ACCESS',
                            'WKPreferences -setValue:forKey:',
                            'allowFileAccessFromFileURLs enabled on WKWebView preferences'
                        );
                    }
                    if (key === 'allowUniversalAccessFromFileURLs' && (val === '1' || val.toLowerCase() === 'true')) {
                        emitFinding(
                            'WEBVIEW_FILE_ACCESS',
                            'WKPreferences -setValue:forKey:',
                            'allowUniversalAccessFromFileURLs enabled on WKWebView preferences'
                        );
                    }
                }
            });
        }
    } catch (e) {
        send({ category: 'TIR_DEBUG', error: `WKWebView hook error: ${e.message}` });
    }

    // 2. LAContext Biometric Policy Usage Audit
    try {
        const LAContext = ObjC.classes.LAContext;
        let lastKeychainAccessControlMs = 0;

        const secAccessControl = Module.findExportByName('Security', 'SecAccessControlCreateWithFlags');
        if (secAccessControl) {
            Interceptor.attach(secAccessControl, {
                onEnter() {
                    lastKeychainAccessControlMs = Date.now();
                }
            });
        }

        if (LAContext && LAContext['- evaluatePolicy:localizedReason:reply:']) {
            Interceptor.attach(LAContext['- evaluatePolicy:localizedReason:reply:'].implementation, {
                onEnter(args) {
                    const policy = args[2].toInt32(); // 1 = Biometrics, 2 = DeviceOwnerAuthentication
                    const reason = args[3].isNull() ? '' : new ObjC.Object(args[3]).toString();
                    const hasRecentKeychainAcl = (Date.now() - lastKeychainAccessControlMs) < 10000;
                    if (!hasRecentKeychainAcl) {
                        emitFinding(
                            'BIOMETRIC_BOOLEAN_ONLY',
                            'LAContext -evaluatePolicy:localizedReason:reply:',
                            `Policy=${policy} invoked with reason="${reason}" without prior SecAccessControlCreateWithFlags Keychain binding`
                        );
                    }
                }
            });
        }
    } catch (e) {
        send({ category: 'TIR_DEBUG', error: `LAContext hook error: ${e.message}` });
    }

    // 3. Global UIPasteboard Leakage Check
    try {
        const UIPasteboard = ObjC.classes.UIPasteboard;
        if (UIPasteboard && UIPasteboard['- setString:']) {
            Interceptor.attach(UIPasteboard['- setString:'].implementation, {
                onEnter(args) {
                    if (args[0].isNull() || args[2].isNull()) return;
                    const boardName = new ObjC.Object(args[0]).name().toString();
                    const copiedText = new ObjC.Object(args[2]).toString();
                    if (boardName === 'com.apple.UIKit.pboard.general' && copiedText.length >= 6) {
                        emitFinding(
                            'PASTEBOARD_GLOBAL_WRITE',
                            'UIPasteboard -setString:',
                            `Wrote ${copiedText.length} chars to global general pasteboard without expiration/localOnly options`
                        );
                    }
                }
            });
        }
    } catch (e) {
        send({ category: 'TIR_DEBUG', error: `UIPasteboard hook error: ${e.message}` });
    }

    // 4. Runtime TCC / Privacy Permission Requests (M03)
    try {
        const emitPermission = (permKey, apiName) => {
            send({
                category: 'TIR_PERMISSION_EVENT',
                permission_id: permKey,
                api: apiName
            });
        };

        const AVCaptureDevice = ObjC.classes.AVCaptureDevice;
        if (AVCaptureDevice && AVCaptureDevice['+ requestAccessForMediaType:completionHandler:']) {
            Interceptor.attach(AVCaptureDevice['+ requestAccessForMediaType:completionHandler:'].implementation, {
                onEnter(args) {
                    if (args[2].isNull()) return;
                    const mediaType = new ObjC.Object(args[2]).toString();
                    if (mediaType.includes('vide')) emitPermission('NSCameraUsageDescription', 'AVCaptureDevice');
                    if (mediaType.includes('soun')) emitPermission('NSMicrophoneUsageDescription', 'AVCaptureDevice');
                }
            });
        }

        const CLLocationManager = ObjC.classes.CLLocationManager;
        if (CLLocationManager) {
            if (CLLocationManager['- requestWhenInUseAuthorization']) {
                Interceptor.attach(CLLocationManager['- requestWhenInUseAuthorization'].implementation, {
                    onEnter() { emitPermission('NSLocationWhenInUseUsageDescription', 'CLLocationManager'); }
                });
            }
            if (CLLocationManager['- requestAlwaysAuthorization']) {
                Interceptor.attach(CLLocationManager['- requestAlwaysAuthorization'].implementation, {
                    onEnter() { emitPermission('NSLocationAlwaysAndWhenInUseUsageDescription', 'CLLocationManager'); }
                });
            }
        }

        const ATTrackingManager = ObjC.classes.ATTrackingManager;
        if (ATTrackingManager && ATTrackingManager['+ requestTrackingAuthorizationWithCompletionHandler:']) {
            Interceptor.attach(ATTrackingManager['+ requestTrackingAuthorizationWithCompletionHandler:'].implementation, {
                onEnter() { emitPermission('NSUserTrackingUsageDescription', 'ATTrackingManager'); }
            });
        }
    } catch (e) {
        send({ category: 'TIR_DEBUG', error: `Permission hook error: ${e.message}` });
    }

    // 5. Runtime CommonCrypto Weak Cipher / ECB Observation (M10)
    try {
        const ccCryptPtr = Module.findExportByName('libcommonCrypto.dylib', 'CCCrypt');
        if (ccCryptPtr) {
            Interceptor.attach(ccCryptPtr, {
                onEnter(args) {
                    const alg = args[1].toInt32();     // 1=DES, 2=3DES, 4=RC4
                    const options = args[2].toInt32(); // bit 1 (2) = kCCOptionECBMode
                    const weakAlgs = { 1: 'DES', 2: '3DES', 4: 'RC4' };
                    const issues = [];
                    if (weakAlgs[alg]) issues.push(`weak algorithm ${weakAlgs[alg]}`);
                    if ((options & 2) !== 0) issues.push('kCCOptionECBMode');
                    if (issues.length > 0) {
                        send({
                            category: 'TIR_CRYPTO_EVENT',
                            location: 'libcommonCrypto.dylib CCCrypt',
                            evidence: `Runtime CCCrypt invoked with ${issues.join(', ')}`
                        });
                    }
                }
            });
        }
    } catch (e) {
        send({ category: 'TIR_DEBUG', error: `CCCrypt hook error: ${e.message}` });
    }

    // 6. Runtime TLS Trust Evaluation Observation (M05 / M10)
    try {
        ['SecTrustEvaluateWithError', 'SecTrustEvaluate'].forEach((fnName) => {
            const fnPtr = Module.findExportByName('Security', fnName);
            if (!fnPtr) return;
            Interceptor.attach(fnPtr, {
                onLeave(retval) {
                    send({
                        category: 'TIR_TRUST_EVENT',
                        api: fnName,
                        result: retval.toInt32()
                    });
                }
            });
        });
    } catch (e) {
        send({ category: 'TIR_DEBUG', error: `SecTrust hook error: ${e.message}` });
    }

    // 7. Deep-Link / openURL Observer (M11)
    try {
        const UIApplication = ObjC.classes.UIApplication;
        if (UIApplication && UIApplication['- openURL:options:completionHandler:']) {
            Interceptor.attach(UIApplication['- openURL:options:completionHandler:'].implementation, {
                onEnter(args) {
                    if (args[2].isNull()) return;
                    const urlStr = new ObjC.Object(args[2]).absoluteString().toString();
                    send({ category: 'TIR_NETWORK_EVENT', method: 'OPEN_URL', url: urlStr });
                }
            });
        }
    } catch (_) {}

    rpc.exports = {
        enumerateClasses(filterStr) {
            const needle = (filterStr || '').toLowerCase();
            return Object.keys(ObjC.classes)
                .filter((name) => !needle || name.toLowerCase().includes(needle))
                .slice(0, 200);
        }
    };
}