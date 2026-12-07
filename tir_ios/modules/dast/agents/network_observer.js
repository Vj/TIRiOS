'use strict';

if (ObjC.available) {
    // 1. Passive NSURLSession Request & Pinning Delegate Telemetry (M05 / M08)
    try {
        const NSURLSession = ObjC.classes.NSURLSession;
        if (NSURLSession && NSURLSession['- dataTaskWithRequest:']) {
            Interceptor.attach(NSURLSession['- dataTaskWithRequest:'].implementation, {
                onEnter(args) {
                    try {
                        if (args[2].isNull()) return;
                        const req = new ObjC.Object(args[2]);
                        const urlObj = req.URL();
                        if (!urlObj) return;
                        const urlStr = urlObj.absoluteString().toString();
                        const method = req.HTTPMethod() ? req.HTTPMethod().toString() : 'GET';
                        send({
                            category: 'TIR_NETWORK_EVENT',
                            method: method,
                            url: urlStr
                        });
                    } catch (_) {}
                }
            });
        }
    } catch (e) {
        send({ category: 'TIR_DEBUG', error: `NSURLSession observer error: ${e.message}` });
    }

    // 2. Push Notification Payload Sensitive Content Observer (P03)
    try {
        const checkPushPayload = (userInfoObj, sourceApi) => {
            if (!userInfoObj || userInfoObj.isNull()) return;
            const desc = new ObjC.Object(userInfoObj).description().toString();
            const lower = desc.toLowerCase();
            const sensitiveMarkers = ['token', 'otp', 'pin', 'password', 'secret', 'ssn', 'balance', 'bearer'];
            const matched = sensitiveMarkers.filter((m) => lower.includes(m));
            if (matched.length > 0) {
                send({
                    category: 'TIR_PUSH_EVENT',
                    location: sourceApi,
                    evidence: `Push notification payload contained sensitive indicators: ${matched.join(', ')} (length=${desc.length})`
                });
            }
        };

        const UNUserNotificationCenter = ObjC.classes.UNUserNotificationCenter;
        if (UNUserNotificationCenter) {
            // Observe delegate delivery if a delegate class implements userNotificationCenter:willPresentNotification:
            const resolver = new ApiResolver('objc');
            resolver.enumerateMatches('-[* userNotificationCenter:willPresentNotification:withCompletionHandler:]', {
                onMatch(match) {
                    Interceptor.attach(match.address, {
                        onEnter(args) {
                            try {
                                if (args[3].isNull()) return;
                                const notif = new ObjC.Object(args[3]);
                                const req = notif.request();
                                const content = req ? req.content() : null;
                                const userInfo = content ? content.userInfo() : null;
                                if (userInfo) checkPushPayload(userInfo.handle, match.name);
                            } catch (_) {}
                        }
                    });
                },
                onComplete() {}
            });
        }
    } catch (e) {
        send({ category: 'TIR_DEBUG', error: `Push observer error: ${e.message}` });
    }

    // 3. Secure Enclave Keychain Generation Telemetry (M10)
    try {
        const secKeyCreate = Module.findExportByName('Security', 'SecKeyCreateRandomKey');
        if (secKeyCreate) {
            Interceptor.attach(secKeyCreate, {
                onEnter(args) {
                    try {
                        if (args[0].isNull()) return;
                        const dict = new ObjC.Object(args[0]);
                        const tokenId = dict.objectForKey_ ? dict.objectForKey_('tkid') : null;
                        send({
                            category: 'TIR_CRYPTO_TELEMETRY',
                            api: 'SecKeyCreateRandomKey',
                            secure_enclave: Boolean(tokenId && tokenId.toString().includes('se')),
                        });
                    } catch (_) {}
                }
            });
        }
    } catch (_) {}

    // 4. Passive Security.framework TLS Trust Evaluation Telemetry (read-only)
    try {
        const secTrustEvalErr = Module.findExportByName('Security', 'SecTrustEvaluateWithError');
        if (secTrustEvalErr) {
            Interceptor.attach(secTrustEvalErr, {
                onEnter() {
                    send({ category: 'TIR_TRUST_EVENT', api: 'SecTrustEvaluateWithError' });
                }
            });
        }
    } catch (e) {
        send({ category: 'TIR_DEBUG', error: `SecTrust observer error: ${e.message}` });
    }
}
