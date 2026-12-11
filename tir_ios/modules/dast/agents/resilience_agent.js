'use strict';

if (ObjC.available) {
    const emitEvent = (checkType, location, evidence) => {
        send({
            category: 'TIR_RESILIENCE_EVENT',
            check_type: checkType,
            location: location,
            evidence: evidence
        });
    };

    const INSECURE_ACCESSIBILITY = new Set([
        'dk',   // kSecAttrAccessibleAlways
        'dku',  // kSecAttrAccessibleAlwaysThisDeviceOnly
        'ak',   // kSecAttrAccessibleWhenUnlocked (migratable across backups)
        'ck'    // kSecAttrAccessibleAfterFirstUnlock (migratable across backups)
    ]);

    // 1. Keychain Accessibility Flag Inspection (SecItemAdd / SecItemUpdate)
    // Note: SecItemAdd(attributes, result) uses args[0]; SecItemUpdate(query, attributesToUpdate) uses args[1].
    [
        { fnName: 'SecItemAdd', attrIndex: 0 },
        { fnName: 'SecItemUpdate', attrIndex: 1 }
    ].forEach(({ fnName, attrIndex }) => {
        const fnPtr = Module.findExportByName('Security', fnName);
        if (!fnPtr) return;

        Interceptor.attach(fnPtr, {
            onEnter(args) {
                try {
                    if (args[attrIndex].isNull()) return;
                    const dict = new ObjC.Object(args[attrIndex]);
                    if (!dict || !dict.objectForKey_) return;

                    const accessible = dict.objectForKey_('pdmn'); // kSecAttrAccessible
                    if (fnName === 'SecItemUpdate' && !accessible) {
                        // Updating another attribute (e.g. value data) without changing accessibility
                        return;
                    }
                    const service = dict.objectForKey_('svce');    // kSecAttrService
                    const account = dict.objectForKey_('acct');    // kSecAttrAccount
                    const syncFlag = dict.objectForKey_('sync');   // kSecAttrSynchronizable
                    const accControl = dict.objectForKey_('acco'); // kSecAttrAccessControl

                    const accVal = accessible ? accessible.toString() : 'unset';
                    const svcVal = service ? service.toString() : 'unknown_service';
                    const acctVal = account ? account.toString() : 'unknown_account';
                    const isSynced = Boolean(syncFlag && (syncFlag.toString() === '1' || syncFlag.toString().toLowerCase() === 'true'));
                    const hasAcl = Boolean(accControl && !accControl.isNull());

                    if (INSECURE_ACCESSIBILITY.has(accVal) || accVal === 'unset') {
                        emitEvent(
                            'KEYCHAIN_WEAK_ACCESSIBILITY',
                            `Security.framework ${fnName}`,
                            `Keychain item (service='${svcVal}', account='${acctVal}', accessControl=${hasAcl}) stored with kSecAttrAccessible='${accVal}'`
                        );
                    }
                    if (isSynced) {
                        emitEvent(
                            'KEYCHAIN_WEAK_ACCESSIBILITY',
                            `Security.framework ${fnName}`,
                            `Keychain item (service='${svcVal}', account='${acctVal}') sets kSecAttrSynchronizable=true (syncs via iCloud Keychain)`
                        );
                    }
                    const SENSITIVE_KC_RE = /(token|auth|session|secret|password|pin|otp|key)/i;
                    if (!hasAcl && (SENSITIVE_KC_RE.test(svcVal) || SENSITIVE_KC_RE.test(acctVal))) {
                        emitEvent(
                            'KEYCHAIN_MISSING_ACL',
                            `Security.framework ${fnName}`,
                            `Sensitive Keychain item (service='${svcVal}', account='${acctVal}') stored without kSecAttrAccessControl biometric/passcode ACL`
                        );
                    }
                } catch (_) {}
            }
        });
    });

    // 2. Background Snapshot Protection Check
    let backgroundEntered = false;
    let windowModifiedOnBackground = false;

    const UIWindow = ObjC.classes.UIWindow;
    if (UIWindow && UIWindow['- setHidden:']) {
        Interceptor.attach(UIWindow['- setHidden:'].implementation, {
            onEnter() {
                if (backgroundEntered) windowModifiedOnBackground = true;
            }
        });
    }

    const UIView = ObjC.classes.UIView;
    if (UIView && UIView['- addSubview:']) {
        Interceptor.attach(UIView['- addSubview:'].implementation, {
            onEnter() {
                if (backgroundEntered) windowModifiedOnBackground = true;
            }
        });
    }

    const BACKGROUND_NOTIFICATIONS = new Set([
        'UIApplicationWillResignActiveNotification',
        'UISceneWillDeactivateNotification'
    ]);
    const NSNotificationCenter = ObjC.classes.NSNotificationCenter;
    if (NSNotificationCenter && NSNotificationCenter['- postNotificationName:object:userInfo:']) {
        Interceptor.attach(NSNotificationCenter['- postNotificationName:object:userInfo:'].implementation, {
            onEnter(args) {
                if (args[2].isNull()) return;
                const name = new ObjC.Object(args[2]).toString();
                if (BACKGROUND_NOTIFICATIONS.has(name)) {
                    backgroundEntered = true;
                    windowModifiedOnBackground = false;
                    setTimeout(() => {
                        if (!windowModifiedOnBackground) {
                            emitEvent(
                                'SNAPSHOT_NOT_OBSCURED',
                                name,
                                `App transitioned to background (${name}) without adding a privacy overlay or hiding sensitive windows`
                            );
                        }
                        backgroundEntered = false;
                    }, 150);
                }
            }
        });
    }

    // 3. Passive Telemetry & Effectiveness Reaction Tracking for Jailbreak, Anti-Debugging & App Attest
    const telemetry = {
        sawJailbreakCheck: false,
        sawAntiDebugCheck: false,
        sawAppAttest: false,
        lastTriggerMs: 0,
        reactionObserved: 'none',
        reactionDetails: []
    };

    const recordResilienceTrigger = (kind) => {
        if (kind === 'jb') telemetry.sawJailbreakCheck = true;
        if (kind === 'dbg') telemetry.sawAntiDebugCheck = true;
        telemetry.lastTriggerMs = Date.now();
    };

    const recordReaction = (mode, detail) => {
        if (telemetry.lastTriggerMs && (Date.now() - telemetry.lastTriggerMs) < 8000) {
            telemetry.reactionObserved = mode;
            if (telemetry.reactionDetails.length < 10) {
                telemetry.reactionDetails.push(`${mode}: ${detail}`);
            }
        }
    };

    try {
        ['exit', '_exit', 'abort'].forEach((termFn) => {
            const ptr = Module.findExportByName('libSystem.B.dylib', termFn);
            if (!ptr) return;
            Interceptor.attach(ptr, {
                onEnter() {
                    recordReaction('terminated', termFn);
                }
            });
        });

        const UIAlertController = ObjC.classes.UIAlertController;
        if (UIAlertController && UIAlertController['+ alertControllerWithTitle:message:preferredStyle:']) {
            const ALERT_SEC_RE = /(jailbreak|rooted|compromised|tamper|integrity|debugger|frida|security policy|unsupported device)/i;
            Interceptor.attach(UIAlertController['+ alertControllerWithTitle:message:preferredStyle:'].implementation, {
                onEnter(args) {
                    try {
                        const t = args[2].isNull() ? '' : new ObjC.Object(args[2]).toString();
                        const m = args[3].isNull() ? '' : new ObjC.Object(args[3]).toString();
                        if (ALERT_SEC_RE.test(`${t} ${m}`)) {
                            recordReaction('alert_blocked', t || m.slice(0, 60));
                        }
                    } catch (_) {}
                }
            });
        }

        const NSURLSession = ObjC.classes.NSURLSession;
        if (NSURLSession && NSURLSession['- invalidateAndCancel']) {
            Interceptor.attach(NSURLSession['- invalidateAndCancel'].implementation, {
                onEnter() {
                    recordReaction('network_revoked', 'NSURLSession.invalidateAndCancel');
                }
            });
        }
    } catch (_) {}

    try {
        const DCAppAttestService = ObjC.classes.DCAppAttestService;
        if (DCAppAttestService) {
            [
                '- generateKeyWithCompletionHandler:',
                '- attestKey:clientDataHash:completionHandler:',
                '- generateAssertion:clientDataHash:completionHandler:',
            ].forEach((sel) => {
                if (DCAppAttestService[sel]) {
                    Interceptor.attach(DCAppAttestService[sel].implementation, {
                        onEnter() {
                            telemetry.sawAppAttest = true;
                        }
                    });
                }
            });
        }
    } catch (_) {}

    const JB_PATHS = [
        '/Applications/Cydia.app',
        '/Library/MobileSubstrate',
        '/bin/bash',
        '/usr/sbin/sshd',
        '/var/jb',
        '/var/jb/Applications/Sileo.app',
        '/var/jb/usr/bin/ssh',
        '/var/jb/Library/MobileSubstrate',
        '/private/preboot',
        'Substitute',
        'libhooker',
        'ElleKit'
    ];
    ['stat', 'stat64', 'access', 'fopen', 'lstat'].forEach((fnName) => {
        const ptr = Module.findExportByName('libSystem.B.dylib', fnName);
        if (!ptr) return;
        Interceptor.attach(ptr, {
            onEnter(args) {
                try {
                    if (args[0].isNull()) return;
                    const path = args[0].readUtf8String();
                    if (path && JB_PATHS.some((jb) => path.includes(jb))) {
                        recordResilienceTrigger('jb');
                    }
                } catch (_) {}
            }
        });
    });

    const dyldImageNamePtr = Module.findExportByName('libdyld.dylib', '_dyld_get_image_name');
    if (dyldImageNamePtr) {
        Interceptor.attach(dyldImageNamePtr, {
            onLeave(retval) {
                try {
                    if (retval.isNull()) return;
                    const img = retval.readUtf8String();
                    if (img && (img.includes('Substrate') || img.includes('Frida') || img.includes('ElleKit') || img.includes('libhooker'))) {
                        recordResilienceTrigger('jb');
                    }
                } catch (_) {}
            }
        });
    }

    const sysctlPtr = Module.findExportByName('libSystem.B.dylib', 'sysctl');
    if (sysctlPtr) {
        Interceptor.attach(sysctlPtr, {
            onEnter(args) {
                try {
                    if (args[0].isNull() || args[1].toInt32() < 2) return;
                    // CTL_KERN (1), KERN_PROC (14), KERN_PROC_PID (1)
                    const mib0 = args[0].readS32();
                    const mib1 = args[0].add(4).readS32();
                    if (mib0 === 1 && mib1 === 14) {
                        recordResilienceTrigger('dbg');
                    }
                } catch (_) {}
            }
        });
    }

    const ptracePtr = Module.findExportByName('libSystem.B.dylib', 'ptrace');
    if (ptracePtr) {
        Interceptor.attach(ptracePtr, {
            onEnter(args) {
                if (args[0].toInt32() === 31) { // PT_DENY_ATTACH
                    recordResilienceTrigger('dbg');
                }
            }
        });
    }

    rpc.exports = {
        getTelemetrySummary() {
            return telemetry;
        }
    };
}