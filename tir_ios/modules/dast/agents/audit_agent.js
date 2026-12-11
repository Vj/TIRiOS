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

    let lastDeepLinkMs = 0;
    let lastDeepLinkUrl = '';
    const noteDeepLinkSink = (sinkName, detail) => {
        if (lastDeepLinkUrl && (Date.now() - lastDeepLinkMs) < 3000) {
            emitFinding(
                'DEEP_LINK_SINK_REACHED',
                `DeepLink -> ${sinkName}`,
                `URL '${lastDeepLinkUrl}' reached ${sinkName} within ${Date.now() - lastDeepLinkMs}ms (${detail})`
            );
        }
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

        const WKWebView = ObjC.classes.WKWebView;
        if (WKWebView) {
            if (WKWebView['- loadRequest:']) {
                Interceptor.attach(WKWebView['- loadRequest:'].implementation, {
                    onEnter(args) {
                        try {
                            if (args[0].isNull() || args[2].isNull()) return;
                            const webview = new ObjC.Object(args[0]);
                            const req = new ObjC.Object(args[2]);
                            const urlStr = req.URL() ? req.URL().absoluteString().toString() : '';
                            const cfg = webview.configuration();
                            const ucc = cfg ? cfg.userContentController() : null;
                            const scriptsCount = ucc && ucc.userScripts ? ucc.userScripts().count() : 0;
                            noteDeepLinkSink('WKWebView.loadRequest', `url=${urlStr}, userScripts=${scriptsCount}`);
                        } catch (_) {}
                    }
                });
            }
            if (WKWebView['- loadHTMLString:baseURL:']) {
                Interceptor.attach(WKWebView['- loadHTMLString:baseURL:'].implementation, {
                    onEnter(args) {
                        try {
                            const baseUrl = args[3].isNull() ? '' : new ObjC.Object(args[3]).absoluteString().toString();
                            if (baseUrl.toLowerCase().startsWith('file://')) {
                                emitFinding(
                                    'WEBVIEW_FILE_ACCESS',
                                    'WKWebView -loadHTMLString:baseURL:',
                                    `WKWebView loaded HTML string with file:// baseURL (${baseUrl})`
                                );
                            }
                            noteDeepLinkSink('WKWebView.loadHTMLString', `baseURL=${baseUrl}`);
                        } catch (_) {}
                    }
                });
            }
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

    // 5. Runtime CommonCrypto Weak Cipher, Null/Reused IV & PRNG Observation (M10)
    try {
        const seenCipherIvs = new Set();
        const ccCryptPtr = Module.findExportByName('libcommonCrypto.dylib', 'CCCrypt');
        if (ccCryptPtr) {
            Interceptor.attach(ccCryptPtr, {
                onEnter(args) {
                    const op = args[0].toInt32();      // 0=Encrypt, 1=Decrypt
                    const alg = args[1].toInt32();     // 0=AES128/256, 1=DES, 2=3DES, 4=RC4
                    const options = args[2].toInt32(); // bit 1 (2) = kCCOptionECBMode
                    const keyLen = args[4].toInt32();
                    const ivPtr = args[5];
                    const weakAlgs = { 1: 'DES', 2: '3DES', 4: 'RC4' };
                    const issues = [];
                    if (weakAlgs[alg]) issues.push(`weak algorithm ${weakAlgs[alg]}`);
                    if ((options & 2) !== 0) issues.push('kCCOptionECBMode');
                    const isEcb = (options & 2) !== 0;
                    if (!isEcb && op === 0 && ivPtr.isNull()) {
                        issues.push(`null IV (${keyLen * 8}-bit key)`);
                    } else if (!isEcb && op === 0 && !ivPtr.isNull()) {
                        try {
                            const ivBytes = new Uint8Array(Memory.readByteArray(ivPtr, 16));
                            const hexIv = Array.from(ivBytes).map((b) => b.toString(16).padStart(2, '0')).join('');
                            if (/^0+$/.test(hexIv)) {
                                issues.push('all-zero IV');
                            } else if (seenCipherIvs.has(hexIv)) {
                                issues.push('reused static IV across calls');
                            } else {
                                seenCipherIvs.add(hexIv);
                            }
                        } catch (_) {}
                    }
                    if (issues.length > 0) {
                        send({
                            category: 'TIR_CRYPTO_EVENT',
                            location: 'libcommonCrypto.dylib CCCrypt',
                            evidence: `Runtime CCCrypt (keyBits=${keyLen * 8}) invoked with ${issues.join(', ')}`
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

    // 7. Deep-Link / Universal Link Observer & IPC Sink Correlation (M11)
    try {
        const UIApplication = ObjC.classes.UIApplication;
        if (UIApplication && UIApplication['- openURL:options:completionHandler:']) {
            Interceptor.attach(UIApplication['- openURL:options:completionHandler:'].implementation, {
                onEnter(args) {
                    if (args[2].isNull()) return;
                    const urlStr = new ObjC.Object(args[2]).absoluteString().toString();
                    lastDeepLinkMs = Date.now();
                    lastDeepLinkUrl = urlStr;
                    send({ category: 'TIR_NETWORK_EVENT', method: 'OPEN_URL', url: urlStr });
                }
            });
        }

        const resolver = new ApiResolver('objc');
        resolver.enumerateMatches('-[* application:continueUserActivity:restorationHandler:]', {
            onMatch(match) {
                Interceptor.attach(match.address, {
                    onEnter(args) {
                        try {
                            if (args[3].isNull()) return;
                            const ua = new ObjC.Object(args[3]);
                            const webUrl = ua.webpageURL ? ua.webpageURL() : null;
                            if (webUrl) {
                                const urlStr = webUrl.absoluteString().toString();
                                lastDeepLinkMs = Date.now();
                                lastDeepLinkUrl = urlStr;
                                send({ category: 'TIR_NETWORK_EVENT', method: 'UNIVERSAL_LINK', url: urlStr });
                            }
                        } catch (_) {}
                    }
                });
            },
            onComplete() {}
        });
    } catch (_) {}

    // 8. Runtime NSUserDefaults Secret Write Observer (M09)
    try {
        const NSUserDefaults = ObjC.classes.NSUserDefaults;
        if (NSUserDefaults && NSUserDefaults['- setObject:forKey:']) {
            const SENSITIVE_DEFAULTS_RE = /(token|password|passwd|secret|auth|session|otp|pin|api[_-]?key|bearer|private)/i;
            Interceptor.attach(NSUserDefaults['- setObject:forKey:'].implementation, {
                onEnter(args) {
                    try {
                        if (args[2].isNull() || args[3].isNull()) return;
                        const key = new ObjC.Object(args[3]).toString();
                        if (SENSITIVE_DEFAULTS_RE.test(key)) {
                            emitFinding(
                                'USERDEFAULTS_SECRET_WRITE',
                                'NSUserDefaults -setObject:forKey:',
                                `Sensitive key '${key}' written at runtime to unencrypted NSUserDefaults plist`
                            );
                        }
                    } catch (_) {}
                }
            });
        }
    } catch (_) {}

    // 9. Runtime File Protection Class Auditing at Write Time (M09)
    try {
        const NSFileManager = ObjC.classes.NSFileManager;
        const SENSITIVE_PATH_RE = /(token|auth|session|secret|cred|pin|otp|key|sqlite|db|plist)/i;
        if (NSFileManager && NSFileManager['- createFileAtPath:contents:attributes:']) {
            Interceptor.attach(NSFileManager['- createFileAtPath:contents:attributes:'].implementation, {
                onEnter(args) {
                    try {
                        if (args[2].isNull()) return;
                        const filePath = new ObjC.Object(args[2]).toString();
                        const attrs = args[4].isNull() ? null : new ObjC.Object(args[4]);
                        const prot = attrs && attrs.objectForKey_ ? attrs.objectForKey_('NSFileProtectionKey') : null;
                        const protVal = prot ? prot.toString() : 'unset';
                        if (protVal.includes('None') || (SENSITIVE_PATH_RE.test(filePath) && !protVal.includes('Complete'))) {
                            emitFinding(
                                'FILE_WEAK_PROTECTION',
                                `NSFileManager ${filePath}`,
                                `File created with NSFileProtectionKey='${protVal}' (prefer NSFileProtectionComplete)`
                            );
                        }
                        noteDeepLinkSink('NSFileManager.createFile', filePath);
                    } catch (_) {}
                }
            });
        }
    } catch (_) {}

    // 10. Runtime Keyboard Cache / Secure Input Field Check (UITextField)
    try {
        const UITextField = ObjC.classes.UITextField;
        const SENSITIVE_FIELD_RE = /(password|passcode|pin|otp|cvv|ssn|secret|token)/i;
        if (UITextField && UITextField['- becomeFirstResponder']) {
            Interceptor.attach(UITextField['- becomeFirstResponder'].implementation, {
                onEnter(args) {
                    try {
                        if (args[0].isNull()) return;
                        const field = new ObjC.Object(args[0]);
                        const label = [
                            field.placeholder ? field.placeholder() : null,
                            field.accessibilityLabel ? field.accessibilityLabel() : null,
                        ].filter(Boolean).map((o) => o.toString()).join(' ');
                        if (!SENSITIVE_FIELD_RE.test(label)) return;
                        const isSecure = Boolean(field.isSecureTextEntry());
                        const autoCorr = field.autocorrectionType ? field.autocorrectionType() : 0; // 1 = UITextAutocorrectionTypeNo
                        if (!isSecure || autoCorr !== 1) {
                            emitFinding(
                                'KEYBOARD_CACHE_EXPOSED',
                                'UITextField -becomeFirstResponder',
                                `Sensitive field '${label}' focused with isSecureTextEntry=${isSecure}, autocorrectionType=${autoCorr}`
                            );
                        }
                    } catch (_) {}
                }
            });
        }
    } catch (_) {}

    // 11. BFSI Screen Capture Monitoring & Dynamic JSContext Evaluation Check
    try {
        const JSContext = ObjC.classes.JSContext;
        if (JSContext && JSContext['- evaluateScript:']) {
            Interceptor.attach(JSContext['- evaluateScript:'].implementation, {
                onEnter(args) {
                    try {
                        if (args[2].isNull()) return;
                        const script = new ObjC.Object(args[2]).toString();
                        if (script.includes('http://') || script.includes('https://') || script.length > 512) {
                            emitFinding(
                                'WEBVIEW_JS_BRIDGE',
                                'JSContext -evaluateScript:',
                                `Dynamic JavaScriptCore evaluation observed (length=${script.length})`
                            );
                        }
                    } catch (_) {}
                }
            });
        }

        const UIScreen = ObjC.classes.UIScreen;
        if (UIScreen && UIScreen['- isCaptured']) {
            let sawIsCapturedCheck = false;
            Interceptor.attach(UIScreen['- isCaptured'].implementation, {
                onEnter() {
                    sawIsCapturedCheck = true;
                },
                onLeave(retval) {
                    if (retval.toInt32() === 1) {
                        send({ category: 'TIR_CRYPTO_TELEMETRY', api: 'UIScreen.isCaptured', screen_captured: true, checked: sawIsCapturedCheck });
                    }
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