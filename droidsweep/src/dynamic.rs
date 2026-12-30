//! Turns static results into a prioritised dynamic-analysis plan and a Frida tracing script.
//! Everything generated is observational (enumeration, tracing, placeholder inputs); only use it
//! against apps you own or are explicitly authorised to test.

use crate::model::*;
use std::collections::BTreeSet;

fn has_cat(r: &Report, ids: &[&str]) -> bool {
    r.findings
        .iter()
        .any(|f| ids.iter().any(|i| f.id.starts_with(i)))
}
fn prot(r: &Report, name: &str) -> bool {
    r.protections.iter().any(|p| p.name == name && p.detected)
}
fn rel(r: &Report, ids: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = r
        .findings
        .iter()
        .filter(|f| ids.iter().any(|i| f.id.starts_with(i)))
        .map(|f| f.id.clone())
        .collect();
    v.sort();
    v.dedup();
    v
}

pub fn plan(r: &Report) -> Vec<DynStep> {
    let pkg = &r.app.package;
    let mut steps: Vec<DynStep> = Vec::new();
    let mut add = |priority: u8,
                   title: &str,
                   why: String,
                   tools: &[&str],
                   commands: Vec<String>,
                   related: Vec<String>| {
        steps.push(DynStep {
            priority,
            title: title.into(),
            why,
            tools: tools.iter().map(|s| s.to_string()).collect(),
            commands,
            related,
        });
    };

    add(0, "Prepare the test environment & baseline the app",
        "Establish a repeatable lab before touching individual findings.".into(),
        &["adb", "Burp Suite / mitmproxy", "Frida", "objection"],
        vec![
            format!("adb install -r {pkg}.apk   # or: adb install-multiple for split APKs"),
            format!("adb shell pm list packages | grep {pkg}"),
            format!("adb shell dumpsys package {pkg} | grep -E 'versionName|targetSdk|flags|permission'"),
            format!("adb logcat --pid=$(adb shell pidof -s {pkg})   # keep running during every test"),
            "adb shell settings put global http_proxy <host-ip>:8080   # reset later with: settings put global http_proxy :0".into(),
        ],
        vec![]);

    let anti: Vec<&str> = [
        "Root detection",
        "Emulator detection",
        "Frida / instrumentation detection",
        "Debugger detection",
        "Play Integrity / SafetyNet",
        "Signature / tamper check",
    ]
    .into_iter()
    .filter(|n| prot(r, n))
    .collect();
    if !anti.is_empty() {
        add(1, "Plan for anti-analysis controls",
            format!("Detected: {}. These can abort the app or change behaviour under test.", anti.join(", ")),
            &["Frida", "objection", "physical device", "Magisk / DenyList"],
            vec![
                "frida-ps -Uai   # confirm frida-server is reachable before launching".into(),
                format!("frida -U -f {pkg} -l frida_trace.js   # spawn mode catches checks that run at startup"),
                "Locate the checks first (JADX: search the matched classes) and observe their return values before deciding how to handle them in your lab.".into(),
                if prot(r, "Emulator detection") { "Emulator detection present: prefer a physical device or a hardened emulator image.".into() } else { String::new() },
            ].into_iter().filter(|s| !s.is_empty()).collect(),
            rel(r, &["IND-"]));
    }

    let pinned = prot(r, "Certificate pinning");
    let user_ca = has_cat(r, &["NSC-USER-CA"]);
    let mut tcmds = vec![
        "Start Burp/mitmproxy on all interfaces; install the CA; set the device proxy (command in step 0).".to_string(),
        "Walk every feature while proxying; save the flows for later replay and diffing.".to_string(),
    ];
    let mut why = String::from(
        "Network behaviour confirms TLS/cleartext findings and reveals the real API surface.",
    );
    if user_ca {
        why.push_str(
            " network-security-config trusts user CAs, so a user-installed proxy CA should work.",
        );
    } else if r.app.target_sdk.unwrap_or(0) >= 24 {
        why.push_str(" targetSdk >= 24 without a user-CA trust anchor: apps ignore user CAs, so install the proxy CA into the system store (rooted/writable system) or use a debug build config.");
    }
    if pinned {
        why.push_str(" Pinning detected: expect handshake failures.");
        tcmds.push(format!("objection -g {pkg} explore   # then: android sslpinning disable  (or a Frida CodeShare unpinning script)"));
    }
    if has_cat(r, &["TLS-TRUSTALL", "TLS-HOSTNAME-ALL", "WV-SSL-PROCEED"]) {
        why.push_str(" Static analysis found validation-bypass code: test with a proxy using an UNTRUSTED CA - if traffic still flows it is exploitable.");
    }
    if !r.cleartext_urls.is_empty()
        || has_cat(r, &["MF-CLEARTEXT", "NSC-CLEARTEXT", "TLS-HTTP-URL"])
    {
        tcmds.push(
            "In the proxy filter for scheme http:// and note which hosts carry credentials/tokens."
                .into(),
        );
    }
    add(
        1,
        "Intercept and baseline network traffic",
        why,
        &["Burp Suite", "mitmproxy", "objection", "Frida"],
        tcmds,
        rel(r, &["TLS-", "MF-CLEARTEXT", "NSC-", "WV-SSL"]),
    );

    if !r.attack_paths.is_empty() {
        let mut cmds = Vec::new();
        for p in r.attack_paths.iter().take(12) {
            let keys = r
                .sources
                .intent_extra_keys
                .get(&p.file)
                .cloned()
                .unwrap_or_default();
            let extras: String = keys
                .iter()
                .take(4)
                .map(|k| format!(" --es {k} TEST_{}", k.to_uppercase()))
                .collect();
            let c = match p.component_kind.as_str() {
                "service" => format!("adb shell am startservice -n {pkg}/{}{extras}", p.component),
                "receiver" => format!("adb shell am broadcast -n {pkg}/{}{extras}", p.component),
                "provider" => format!(
                    "adb shell content query --uri content://<authority-of-{}>/",
                    p.component.rsplit('.').next().unwrap_or("")
                ),
                _ => format!("adb shell am start -n {pkg}/{}{extras}", p.component),
            };
            cmds.push(format!(
                "# {} -> sinks: {}",
                p.file,
                p.sinks
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            cmds.push(c);
        }
        cmds.push("Watch logcat + the Frida trace (frida_trace.js) for the flagged sinks receiving your marker values.".into());
        add(2, "Drive exported entry points that reach dangerous sinks",
            format!("{} exported component(s) contain both external inputs and security-sensitive sinks (tainted ones first). This is the highest-yield dynamic work.", r.attack_paths.len()),
            &["adb", "Frida", "drozer"], cmds, rel(r, &["SQL-", "WV-", "PATH-", "IPC-", "DESER-", "EXEC-"]));
    }

    let exported: Vec<&Component> = r
        .components
        .iter()
        .filter(|c| c.exported && c.enabled && !c.launcher)
        .collect();
    if !exported.is_empty() {
        let mut cmds = vec![format!(
            "drozer console connect  ->  run app.package.attacksurface {pkg}"
        )];
        for c in exported.iter().take(25) {
            cmds.push(match c.kind.as_str() {
                "service" => format!(
                    "adb shell am startservice -n {pkg}/{}   # {}",
                    c.name,
                    perm_note(c)
                ),
                "receiver" => format!(
                    "adb shell am broadcast -n {pkg}/{}{}   # {}",
                    c.name,
                    c.actions
                        .first()
                        .map(|a| format!(" -a {a}"))
                        .unwrap_or_default(),
                    perm_note(c)
                ),
                "provider" => format!(
                    "adb shell content query --uri content://{}/   # {}",
                    c.authorities
                        .first()
                        .cloned()
                        .unwrap_or("<authority>".into()),
                    perm_note(c)
                ),
                _ => format!(
                    "adb shell am start -n {pkg}/{}   # {}",
                    c.name,
                    perm_note(c)
                ),
            });
        }
        if exported.len() > 25 {
            cmds.push(format!(
                "... {} more exported components in the report",
                exported.len() - 25
            ));
        }
        add(2, "Enumerate and probe every exported component",
            "Confirm each statically exported component is reachable, what happens with missing/odd extras, and whether permission checks hold.".into(),
            &["adb", "drozer", "Frida"], cmds, rel(r, &["MF-EXPORTED", "MF-PERM-WEAK", "MF-IMPLICIT"]));
    }

    if !r.deep_links.is_empty() {
        let mut cmds = Vec::new();
        for d in r.deep_links.iter().take(20) {
            cmds.push(format!(
                "adb shell am start -W -a android.intent.action.VIEW -d \"{}\" {pkg}",
                d.url
            ));
        }
        cmds.push("Vary each query parameter listed in the report's source inventory (empty, very long, URL-encoded, unexpected scheme) and watch for crashes, redirects and WebView loads.".into());
        add(
            2,
            "Exercise deep links / app links",
            format!(
                "{} browsable deep link(s) are external entry points.",
                r.deep_links.len()
            ),
            &["adb", "Frida"],
            cmds,
            rel(r, &["MF-APPLINK", "WV-LOAD"]),
        );
    }

    let providers: Vec<&&Component> = exported.iter().filter(|c| c.kind == "provider").collect();
    if !providers.is_empty() {
        let mut cmds = vec![
            format!("drozer: run app.provider.info -a {pkg}   /   run scanner.provider.finduris -a {pkg}"),
            format!("drozer: run scanner.provider.injection -a {pkg}   /   run scanner.provider.traversal -a {pkg}"),
        ];
        for p in providers.iter().take(8) {
            let auth = p
                .authorities
                .first()
                .cloned()
                .unwrap_or("<authority>".into());
            cmds.push(format!(
                "adb shell content query --uri content://{auth}/ --projection '*'"
            ));
        }
        add(2, "Test exported ContentProviders (read, injection, traversal)",
            "Providers combine data access, SQL and file APIs; check permission enforcement per URI and grantUriPermissions behaviour.".into(),
            &["drozer", "adb"], cmds, rel(r, &["MF-PROVIDER", "SQL-", "PATH-PROVIDER"]));
    }

    if has_cat(r, &["WV-"]) || prot(r, "WebView usage") {
        add(3, "Validate WebView behaviour",
            "Confirm whether externally supplied content reaches a JavaScript-enabled WebView and which bridge methods/origins are exposed.".into(),
            &["chrome://inspect", "Frida", "Burp"],
            vec![
                "Enable inspection (WebView debugging flag or a debuggable build) and open chrome://inspect on the host.".into(),
                "Trigger each WV-LOADURL / WV-LOADDATA sink via its entry point using a URL you host; log which origin renders.".into(),
                "For each @JavascriptInterface method, call it from a page you control and record what it returns/does.".into(),
                "Hook WebView.loadUrl / evaluateJavascript / addJavascriptInterface (frida_trace.js) to confirm real arguments.".into(),
            ], rel(r, &["WV-"]));
    }

    let mut st = vec![
        "# after exercising login, settings and sensitive flows:".to_string(),
        format!("adb shell run-as {pkg} ls -R .   # works only for debuggable builds"),
        format!("adb shell 'su -c \"ls -laR /data/data/{pkg}\"'   # rooted device / emulator"),
        format!("adb pull /sdcard/Android/data/{pkg}/ ./external_data   # shared-storage artefacts"),
        "grep -rniE 'token|passw|secret|session|bearer' ./pulled_data   # then review shared_prefs/*.xml and databases/*.db with sqlite3".to_string(),
    ];
    if r.app.allow_backup.unwrap_or(true) {
        st.push(format!("adb backup -noapk -f app.ab {pkg}   # legacy backup path; modern Android uses device-transfer rules"));
    }
    add(3, "Inspect data at rest", "Verify that sensitive material from the storage/logging/crypto findings is actually persisted and how.".into(),
        &["adb", "sqlite3", "objection (android filesystem)"], st, rel(r, &["STORE-", "MF-BACKUP", "LOG-", "SEC-", "CRYPTO-"]));

    if has_cat(r, &["CRYPTO-"]) || prot(r, "Android Keystore usage") {
        add(3, "Confirm crypto usage at runtime",
            "Hook crypto APIs to see real transformations, key lengths, IV handling and what data is protected.".into(),
            &["Frida"],
            vec![format!("frida -U -f {pkg} -l frida_trace.js   # CRYPTO section logs Cipher / SecretKeySpec / IvParameterSpec / MessageDigest"),
                 "Check if IVs repeat across calls and whether keys come from Keystore or literals.".into()],
            rel(r, &["CRYPTO-"]));
    }

    if prot(r, "BiometricPrompt usage") && !prot(r, "BiometricPrompt bound to CryptoObject") {
        add(3, "Test biometric / local-auth enforcement",
            "BiometricPrompt is used without a Keystore-bound CryptoObject: the check may be a UI gate only, not cryptographically enforced.".into(),
            &["Frida", "objection"],
            vec!["Trace BiometricPrompt.authenticate and the AuthenticationCallback methods; check if protected data/actions are reachable without a successful callback.".into()],
            rel(r, &["AUTH-"]));
    }

    let secrets = rel(r, &["SEC-"]);
    if !secrets.is_empty() || !r.firebase_urls.is_empty() {
        let mut cmds = vec!["Rotate/validate each flagged secret against the provider's own console - do not use credentials beyond your authorised scope.".into()];
        for u in r.firebase_urls.iter().take(4) {
            cmds.push(format!("curl -s \"{u}/.json?shallow=true\"   # unauthenticated read check (your own/authorised project only)"));
        }
        add(
            3,
            "Assess exposed backends and secrets",
            "Hardcoded keys and Firebase endpoints need live verification to rate real impact."
                .into(),
            &["curl", "provider consoles"],
            cmds,
            secrets,
        );
    }

    if r.app.debuggable {
        add(
            3,
            "Use the debuggable flag for white-box inspection",
            "android:debuggable is true.".into(),
            &["jdb", "Android Studio", "adb"],
            vec![
                format!("adb shell am start -D -n {pkg}/<launcher-activity>"),
                "adb forward tcp:8700 jdwp:<pid>; jdb -attach localhost:8700".into(),
                format!("adb shell run-as {pkg} cat shared_prefs/*.xml"),
            ],
            rel(r, &["MF-DEBUGGABLE"]),
        );
    }

    let reflection_hits = has_cat(
        r,
        &[
            "REFLECT-",
            "CODE-LOADCLASS",
            "CODE-DYNAMIC-LOAD",
            "CODE-EMBEDDED",
        ],
    );
    if reflection_hits
        || prot(r, "Reflection usage")
        || prot(r, "JNI native methods")
        || !r.native_jni.is_empty()
        || !r.embedded_code.is_empty()
    {
        let mut cmds = vec![
            format!("frida -U -f {pkg} -l frida_trace.js   # REFLECT / DEXLOAD / NATIVE sections log real targets"),
            format!("frida-trace -U -f {pkg} -j 'java.lang.Class!forName' -j 'java.lang.ClassLoader!loadClass' -j 'java.lang.reflect.Method!invoke'"),
        ];
        if !r.reflection_targets.is_empty() {
            cmds.push(format!(
                "# Literal targets seen statically: {}",
                r.reflection_targets
                    .iter()
                    .take(8)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !r.embedded_code.is_empty() {
            cmds.push(format!(
                "# Embedded artifacts to trace: {}",
                r.embedded_code
                    .iter()
                    .take(6)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            cmds.push("locate the runtime path passed to DexClassLoader/PathClassLoader; verify it is app-private and integrity-checked".into());
        }
        if !r.native_jni.is_empty() || prot(r, "JNI native methods") {
            for l in r.native_libs.iter().take(6) {
                cmds.push(format!("readelf -Ws {l} | grep -E 'JNI_OnLoad|RegisterNatives|Java_'   # inspect JNI exports"));
            }
            if !r.native_jni.is_empty() {
                cmds.push(format!(
                    "# Markers found in .so: {}",
                    r.native_jni
                        .iter()
                        .take(6)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("; ")
                ));
            }
        }
        let why = if reflection_hits || !r.reflection_targets.is_empty() {
            "Reflection and class loading hide call targets from static analysis; runtime hooks reveal the actual class/method names and arguments."
        } else {
            "Native/JNI code is outside Java/Kotlin analysis; confirm which native entry points are registered and reachable."
        };
        add(
            3,
            "Trace reflection, dynamic code loading and JNI bridges",
            why.into(),
            &[
                "Frida",
                "frida-trace",
                "JADX Find Usage",
                "Ghidra / radare2",
            ],
            cmds,
            rel(
                r,
                &[
                    "REFLECT-",
                    "CODE-",
                    "IND-REFLECTION",
                    "IND-NATIVE",
                    "IND-REFLECT",
                ],
            ),
        );
    }

    if !r.native_libs.is_empty() || !r.frameworks.is_empty() {
        let mut cmds = vec![];
        for f in &r.frameworks {
            cmds.push(match f.as_str() {
                "Flutter" => "Flutter: Dart AOT hides logic from JADX - use reFlutter / Blutter to rebuild a traffic-friendly engine and snapshot symbols.".to_string(),
                "React Native" => "React Native: extract assets/index.android.bundle (Hermes: hbctool/hermes-dec) and review JS for secrets/endpoints.".to_string(),
                "Xamarin/.NET" => "Xamarin: unpack assemblies/*.dll (xamarin-decompress) and decompile with ILSpy / dnSpy.".to_string(),
                other => format!("{other}: review framework-specific bundle format."),
            });
        }
        if !r.native_libs.is_empty() {
            cmds.push(format!("Native libraries: {}. Disassemble with Ghidra/radare2; hook exports with Frida Interceptor.attach(Module.getExportByName(...)).", r.native_libs.iter().take(6).cloned().collect::<Vec<_>>().join(", ")));
        }
        add(
            4,
            "Follow up on native code and cross-platform frameworks",
            "Static Java/Kotlin analysis does not cover these layers.".into(),
            &["Ghidra", "Frida", "reFlutter", "hermes-dec"],
            cmds,
            vec![],
        );
    }

    if r.stats.obfuscation_ratio > 0.4 {
        add(4, "Plan for obfuscation", format!("~{:.0}% of app classes have short/obfuscated names, so static sink names may be incomplete.", r.stats.obfuscation_ratio * 100.0),
            &["Frida", "JADX deobfuscation", "frida-trace"],
            vec!["Use runtime tracing (frida-trace -U -f <pkg> -j 'javax.crypto.*!*') to recover real behaviour instead of relying on names.".into(),
                 "Re-run droidsweep after decompiling with jadx --deobf to improve naming.".into()], vec![]);
    }

    steps.sort_by_key(|s| s.priority);
    steps
}

fn perm_note(c: &Component) -> String {
    match (&c.permission, c.permission_weak) {
        (Some(p), true) => format!("guarded by WEAK permission {p}"),
        (Some(p), false) => format!("guarded by {p}"),
        _ => "no permission".into(),
    }
}

pub fn frida_script(r: &Report) -> String {
    let cats: BTreeSet<&str> = r.findings.iter().map(|f| f.category.as_str()).collect();
    let all = cats.is_empty();
    let mut s = String::new();
    s.push_str(&format!(
        "// Generated by droidsweep for {}\n// Observational tracing only: logs call arguments for APIs flagged by static analysis.\n// Usage: frida -U -f {} -l frida_trace.js\n'use strict';\nvar STACK = false; // set true to print the Java stack for each call\n",
        r.app.package, r.app.package));
    s.push_str(r##"
function tag(t, m) { console.log('[' + t + '] ' + m); }
function str(a) {
  try {
    if (a === null || a === undefined) return 'null';
    if (a.$className === undefined && a.length !== undefined && typeof a !== 'string') {
      var o = [];
      for (var i = 0; i < Math.min(a.length, 32); i++) o.push(a[i]);
      return '[' + o.join(',') + (a.length > 32 ? ',...' : '') + ']';
    }
    return String(a);
  } catch (e) { return '<unprintable>'; }
}
function trace(cls, method, t) {
  try {
    var C = Java.use(cls);
    var m = C[method];
    if (m === undefined) return;
    m.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var args = [];
        for (var i = 0; i < arguments.length; i++) args.push(str(arguments[i]));
        tag(t, cls + '.' + method + '(' + args.join(', ') + ')');
        if (STACK) tag(t, Java.use('android.util.Log').getStackTraceString(Java.use('java.lang.Exception').$new()));
        return ov.apply(this, arguments);
      };
    });
  } catch (e) { /* class not present in this app */ }
}
Java.perform(function () {
"##);
    let mut sec = |name: &str, on: bool, body: &str| {
        if on {
            s.push_str(&format!("  // ---- {name}\n{body}\n"));
        }
    };
    let c = |names: &[&str]| all || names.iter().any(|n| cats.contains(n));
    sec("WebView", c(&["WebView"]) || prot(r, "WebView usage"),
        "  ['loadUrl','loadData','loadDataWithBaseURL','evaluateJavascript','addJavascriptInterface'].forEach(function (m) { trace('android.webkit.WebView', m, 'WEBVIEW'); });");
    sec("SQL", c(&["SQL Injection"]),
        "  ['rawQuery','execSQL','query','insert','update','delete'].forEach(function (m) { trace('android.database.sqlite.SQLiteDatabase', m, 'SQL'); });\n  trace('android.database.sqlite.SQLiteQueryBuilder', 'appendWhere', 'SQL');");
    sec("Crypto", c(&["Cryptography"]),
        "  trace('javax.crypto.Cipher', 'getInstance', 'CRYPTO'); trace('javax.crypto.Cipher', 'init', 'CRYPTO'); trace('javax.crypto.Cipher', 'doFinal', 'CRYPTO');\n  trace('javax.crypto.spec.SecretKeySpec', '$init', 'CRYPTO-KEY'); trace('javax.crypto.spec.IvParameterSpec', '$init', 'CRYPTO-IV');\n  trace('java.security.MessageDigest', 'getInstance', 'CRYPTO-HASH');");
    sec("Files / paths", c(&["Path Traversal", "Storage"]),
        "  trace('java.io.File', '$init', 'FILE'); trace('java.io.FileOutputStream', '$init', 'FILE'); trace('java.io.FileInputStream', '$init', 'FILE');\n  trace('android.content.ContextWrapper', 'openFileOutput', 'FILE');");
    sec(
        "Prefs",
        c(&["Storage"]),
        "  trace('android.app.SharedPreferencesImpl$EditorImpl', 'putString', 'PREFS');",
    );
    sec("Exec / dynamic code", c(&["Code Execution", "Deserialization"]),
        "  trace('java.lang.Runtime', 'exec', 'EXEC'); trace('java.lang.ProcessBuilder', 'start', 'EXEC');\n  trace('dalvik.system.DexClassLoader', '$init', 'DEXLOAD'); trace('java.io.ObjectInputStream', 'readObject', 'DESER');");
    let reflect_or_native = c(&["Code Execution", "Deserialization", "Resilience"])
        || prot(r, "Reflection usage")
        || prot(r, "JNI native methods")
        || !r.reflection_targets.is_empty()
        || !r.native_libs.is_empty()
        || !r.native_jni.is_empty()
        || !r.embedded_code.is_empty();
    sec("Reflection / class loading / native", reflect_or_native,
        "  trace('java.lang.Class', 'forName', 'REFLECT'); trace('java.lang.reflect.Method', 'invoke', 'REFLECT');\n  trace('java.lang.reflect.Constructor', 'newInstance', 'REFLECT'); trace('java.lang.ClassLoader', 'loadClass', 'DEXLOAD');\n  trace('dalvik.system.PathClassLoader', '$init', 'DEXLOAD'); trace('dalvik.system.InMemoryDexClassLoader', '$init', 'DEXLOAD');\n  trace('java.lang.System', 'loadLibrary', 'NATIVE'); trace('java.lang.System', 'load', 'NATIVE');");
    sec("Intents / IPC", c(&["Intent/IPC", "Component Exposure"]),
        "  ['startActivity','startActivityForResult','startService','sendBroadcast'].forEach(function (m) { trace('android.content.ContextWrapper', m, 'INTENT'); });\n  trace('android.app.Activity', 'startActivity', 'INTENT'); trace('android.app.Activity', 'startActivityForResult', 'INTENT');");
    sec("TLS (log only)", c(&["Network/TLS"]),
        "  trace('javax.net.ssl.HttpsURLConnection', 'setHostnameVerifier', 'TLS'); trace('javax.net.ssl.HttpsURLConnection', 'setDefaultHostnameVerifier', 'TLS'); trace('javax.net.ssl.SSLContext', 'init', 'TLS');");
    sec(
        "Clipboard",
        c(&["Storage"]),
        "  trace('android.content.ClipboardManager', 'setPrimaryClip', 'CLIPBOARD');",
    );
    s.push_str("  tag('droidsweep', 'tracing hooks installed');\n});\n");
    s
}
