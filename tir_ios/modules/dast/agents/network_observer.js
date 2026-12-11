'use strict';

if (ObjC.available) {
    // 1. Passive NSURLSession Request & Pinning Delegate Telemetry (M05 / M08)
    try {
        const recordTaskRequest = (reqPtr) => {
            try {
                if (!reqPtr || reqPtr.isNull()) return;
                const req = new ObjC.Object(reqPtr);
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
        };

        const NSURLSession = ObjC.classes.NSURLSession;
        if (NSURLSession) {
            [
                '- dataTaskWithRequest:',
                '- dataTaskWithRequest:completionHandler:',
                '- uploadTaskWithRequest:fromData:completionHandler:',
                '- downloadTaskWithRequest:completionHandler:',
            ].forEach((sel) => {
                if (NSURLSession[sel]) {
                    Interceptor.attach(NSURLSession[sel].implementation, {
                        onEnter(args) {
                            recordTaskRequest(args[2]);
                        }
                    });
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

    // 4. Passive Security.framework & Flutter BoringSSL TLS Trust Telemetry (read-only)
    try {
        const secTrustEvalErr = Module.findExportByName('Security', 'SecTrustEvaluateWithError');
        if (secTrustEvalErr) {
            Interceptor.attach(secTrustEvalErr, {
                onEnter() {
                    send({ category: 'TIR_TRUST_EVENT', api: 'SecTrustEvaluateWithError', tls_stack: 'Security.framework' });
                }
            });
        }

        // Observe URLSession authentication challenge delegates + TrustKit/Alamofire pinning stacks
        try {
            const resolver = new ApiResolver('objc');
            resolver.enumerateMatches('-[* URLSession:*didReceiveChallenge:completionHandler:]', {
                onMatch(match) {
                    Interceptor.attach(match.address, {
                        onEnter(args) {
                            try {
                                const challenge = args[4] && !args[4].isNull() ? new ObjC.Object(args[4]) : null;
                                const space = challenge ? challenge.protectionSpace() : null;
                                const method = space && space.authenticationMethod ? space.authenticationMethod().toString() : 'Unknown';
                                const host = space && space.host ? space.host().toString() : '';
                                if (method.includes('ServerTrust')) {
                                    send({
                                        category: 'TIR_TRUST_EVENT',
                                        api: match.name,
                                        tls_stack: 'URLSessionDelegate',
                                        host: host,
                                    });
                                }
                            } catch (_) {}
                        }
                    });
                },
                onComplete() {}
            });
        } catch (_) {}

        if (ObjC.classes.TSKPinningValidator) {
            send({ category: 'TIR_TRUST_EVENT', api: 'TSKPinningValidator', tls_stack: 'TrustKit' });
        }
        if (ObjC.classes.ServerTrustManager || Object.keys(ObjC.classes).some((n) => n.includes('ServerTrustEvaluating'))) {
            send({ category: 'TIR_TRUST_EVENT', api: 'ServerTrustManager', tls_stack: 'Alamofire' });
        }

        const flutterMod = Process.findModuleByName('Flutter');
        if (flutterMod) {
            send({ category: 'TIR_TRUST_EVENT', api: 'Flutter.framework', tls_stack: 'BoringSSL' });
            ['SSL_CTX_set_custom_verify', 'ssl_crypto_x509_session_verify_cert_chain'].forEach((symName) => {
                const symPtr = Module.findExportByName('Flutter', symName);
                if (symPtr) {
                    Interceptor.attach(symPtr, {
                        onEnter() {
                            send({ category: 'TIR_TRUST_EVENT', api: symName, tls_stack: 'BoringSSL' });
                        }
                    });
                }
            });
        }
    } catch (e) {
        send({ category: 'TIR_DEBUG', error: `SecTrust observer error: ${e.message}` });
    }
}
