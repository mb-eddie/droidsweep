//! Rule catalogue. Each rule is a regex plus metadata. Rules are matched over whole files
//! (so multi-line JADX statements work) and are classed as sources, sinks, weaknesses,
//! secrets or indicators (presence of a protection / framework, used for dynamic planning).

use crate::model::Severity;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Source,
    Sink,
    Weakness,
    Secret,
    Indicator,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scope {
    /// .java / .kt only
    Code,
    /// every text file (code, smali, xml, json, js, html, properties ...)
    Text,
}

pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub kind: Kind,
    pub severity: Severity,
    pub cwe: &'static str,
    pub pattern: &'static str,
    pub desc: &'static str,
    pub fix: &'static str,
    pub dynamic: &'static str,
    pub scope: Scope,
    /// sink whose confidence depends on a tainted value reaching it
    pub taint: bool,
    /// very common API: only reported at medium+ confidence when taint is proven
    pub broad: bool,
    /// matched line's method parameters are attacker controlled (onReceive, query, ...)
    pub param_taint: bool,
    /// source usable as an *inline* taint seed (e.g. loadUrl(getIntent()...))
    pub inline_seed: bool,
    pub sanitizers: &'static [&'static str],
    pub exclude: Option<&'static str>,
    pub capture: Option<usize>,
    pub min_entropy: Option<f64>,
}

impl Rule {
    fn new(
        id: &'static str,
        title: &'static str,
        category: &'static str,
        kind: Kind,
        severity: Severity,
        cwe: &'static str,
        pattern: &'static str,
    ) -> Self {
        Rule {
            id,
            title,
            category,
            kind,
            severity,
            cwe,
            pattern,
            desc: "",
            fix: "",
            dynamic: "",
            scope: Scope::Code,
            taint: false,
            broad: false,
            param_taint: false,
            inline_seed: true,
            sanitizers: &[],
            exclude: None,
            capture: None,
            min_entropy: None,
        }
    }
    fn d(mut self, s: &'static str) -> Self {
        self.desc = s;
        self
    }
    fn f(mut self, s: &'static str) -> Self {
        self.fix = s;
        self
    }
    fn dy(mut self, s: &'static str) -> Self {
        self.dynamic = s;
        self
    }
    fn taint(mut self) -> Self {
        self.taint = true;
        self
    }
    fn broad(mut self) -> Self {
        self.taint = true;
        self.broad = true;
        self
    }
    fn params(mut self) -> Self {
        self.param_taint = true;
        self
    }
    fn no_inline(mut self) -> Self {
        self.inline_seed = false;
        self
    }
    fn san(mut self, s: &'static [&'static str]) -> Self {
        self.sanitizers = s;
        self
    }
    fn excl(mut self, s: &'static str) -> Self {
        self.exclude = Some(s);
        self
    }
    fn cap(mut self, n: usize) -> Self {
        self.capture = Some(n);
        self
    }
    fn entropy(mut self, e: f64) -> Self {
        self.min_entropy = Some(e);
        self
    }
    fn text(mut self) -> Self {
        self.scope = Scope::Text;
        self
    }
}

const SENSITIVE: &str = r"password|passwd|pwd|token|secret|session|\botp\b|credential|apikey|api_key|bearer|cookie|jwt|cvv|\bssn\b|\bpin\b|authorization";
const ARG: &str = r"(?:[^,()]|\([^()]*\))+";

pub fn all() -> Vec<Rule> {
    use Kind::*;
    use Severity::*;
    let mut r: Vec<Rule> = Vec::new();

    // ------------------------------------------------------------------ SOURCES
    r.push(Rule::new("SRC-INTENT-EXTRA", "Intent extra read", "Intent/IPC", Source, Info, "CWE-20",
        r#"\b(?:get(?:String|Int|Boolean|Long|Float|Double|Short|Byte|Char|Parcelable|Serializable|Bundle|CharSequence|ByteArray|StringArray|IntArray|ParcelableArray|StringArrayList)\w*Extra|getExtras)\s*\(\s*(?:"([^"]+)")?"#)
        .cap(1).d("Data read from an Intent's extras; attacker-controlled if the component is exported."));
    r.push(Rule::new("SRC-INTENT-DATA", "Intent data / action read", "Intent/IPC", Source, Info, "CWE-20",
        r"(?:getIntent\(\)|\b[iI]ntent\w*)\s*\.\s*get(?:Data|DataString|Action|ClipData|Scheme)\s*\(\s*\)"));
    r.push(Rule::new("SRC-DEEPLINK", "Deep-link URI component read", "Intent/IPC", Source, Info, "CWE-20",
        r#"\.(?:getQueryParameter|getQueryParameters|getBooleanQueryParameter)\s*\(\s*(?:"([^"]+)")?|\.getQueryParameterNames\s*\(|\.getLastPathSegment\s*\(|\.getPathSegments\s*\(|\.getEncodedFragment\s*\(|\.getFragment\s*\("#)
        .cap(1));
    r.push(
        Rule::new(
            "SRC-URI-PARSE",
            "Uri.parse on dynamic value",
            "Intent/IPC",
            Source,
            Info,
            "CWE-20",
            r#"\bUri\.parse\s*\(\s*[^"\s)]"#,
        )
        .no_inline(),
    );
    r.push(
        Rule::new(
            "SRC-BINDER",
            "Bound service entry point (onBind)",
            "Intent/IPC",
            Source,
            Info,
            "CWE-20",
            r"\bIBinder\s+onBind\s*\(",
        )
        .params(),
    );
    r.push(
        Rule::new(
            "SRC-RECEIVER",
            "BroadcastReceiver.onReceive",
            "Intent/IPC",
            Source,
            Info,
            "CWE-20",
            r"\bvoid\s+onReceive\s*\(",
        )
        .params(),
    );
    r.push(Rule::new("SRC-PROVIDER", "ContentProvider entry point", "Intent/IPC", Source, Info, "CWE-20",
        r"\b(?:Cursor\s+query|Uri\s+insert|int\s+update|int\s+delete|ParcelFileDescriptor\s+openFile|AssetFileDescriptor\s+openAssetFile|Bundle\s+call)\s*\(").params());
    r.push(
        Rule::new(
            "SRC-ACTIVITY-IN",
            "onNewIntent / onActivityResult",
            "Intent/IPC",
            Source,
            Info,
            "CWE-20",
            r"\bvoid\s+(?:onNewIntent|onActivityResult)\s*\(",
        )
        .params(),
    );
    r.push(
        Rule::new(
            "SRC-JSBRIDGE",
            "@JavascriptInterface method (JS -> native)",
            "WebView",
            Source,
            Info,
            "CWE-749",
            r"@JavascriptInterface",
        )
        .params(),
    );
    r.push(
        Rule::new(
            "SRC-CLIPBOARD",
            "Clipboard read",
            "Intent/IPC",
            Source,
            Info,
            "CWE-20",
            r"Context\.CLIPBOARD_SERVICE|\.getPrimaryClip\s*\(",
        )
        .no_inline(),
    );
    r.push(Rule::new("SRC-EXT-STORAGE", "External storage path", "Storage", Source, Info, "CWE-20",
        r"\b(?:getExternalStorageDirectory|getExternalFilesDirs?|getExternalCacheDirs?|getExternalStoragePublicDirectory|getExternalMediaDirs)\s*\(").no_inline());

    // ------------------------------------------------------------------ WEBVIEW
    r.push(Rule::new("WV-LOADURL", "WebView.loadUrl with dynamic value", "WebView", Sink, Medium, "CWE-79",
        r"\.loadUrl\s*\(").broad()
        .d("A WebView loads a URL that may be attacker influenced. With JavaScript enabled this can lead to XSS in the app origin, phishing, or file:// / content:// access.")
        .f("Allow-list scheme+host before loading (parse with Uri, compare host exactly); never load external input with JavaScript or file access enabled.")
        .dy("Drive the exposed entry point (intent extra / deep link) with a URL you control and watch the WebView; check chrome://inspect if debugging is on.")
        .san(&[r"getHost\s*\(\s*\)", r"URLUtil\.is(?:Https|Http|Network)Url", r"\.equals\(\s*\w*\.getHost", r"startsWith\s*\("]));
    r.push(Rule::new("WV-LOADDATA", "WebView.loadData / loadDataWithBaseURL", "WebView", Sink, Medium, "CWE-79",
        r"\.loadData(?:WithBaseURL)?\s*\(").taint()
        .d("HTML is injected into a WebView; unsanitised input becomes script execution, and a permissive base URL widens the origin.")
        .f("Escape/encode untrusted content; use a unique non-privileged base URL.")
        .dy("Send markup containing a harmless marker element through the source and confirm it renders.")
        .san(&[r"escapeHtml", r"Html\.escape", r"TextUtils\.htmlEncode", r"Jsoup\.clean"]));
    r.push(Rule::new("WV-EVALJS", "Dynamic JavaScript evaluation in WebView", "WebView", Sink, Medium, "CWE-95",
        r#"\.evaluateJavascript\s*\(|\.loadUrl\s*\(\s*"javascript:"#).taint()
        .d("JavaScript built from dynamic values is executed inside the WebView.")
        .f("Pass data via JSON.stringify-style encoding or postMessage rather than string concatenation.")
        .dy("Hook WebView.evaluateJavascript with Frida to see the final script string.")
        .san(&[r"JSONObject\.quote", r"Gson\(\)\.toJson", r"JSONObject"]));
    r.push(Rule::new("WV-JSIFACE", "addJavascriptInterface bridge", "WebView", Sink, Medium, "CWE-749",
        r"\.addJavascriptInterface\s*\(").taint()
        .d("Exposes native methods to JS. Any page that renders in that WebView (including via redirects or injected HTML) can call them.")
        .f("Remove the bridge or restrict to trusted origins (WebViewCompat.addWebMessageListener with allowed origin rules).")
        .dy("Enumerate @JavascriptInterface methods; load a local test page and call each one; check which origins are reachable."));
    r.push(
        Rule::new(
            "WV-JS-ENABLED",
            "JavaScript enabled in WebView",
            "WebView",
            Weakness,
            Low,
            "CWE-79",
            r"setJavaScriptEnabled\s*\(\s*true\s*\)",
        )
        .d("JS is enabled; risk depends on whether untrusted content can be loaded.")
        .f("Enable only for trusted origins.")
        .dy("Correlate with WV-LOADURL findings."),
    );
    r.push(Rule::new("WV-FILE-ACCESS", "WebView file access enabled", "WebView", Weakness, Medium, "CWE-200",
        r"setAllowFileAccess\s*\(\s*true\s*\)|setAllowContentAccess\s*\(\s*true\s*\)")
        .d("file:// or content:// access from the WebView can expose app-private files if untrusted content is rendered.")
        .f("setAllowFileAccess(false) unless required; serve local assets with WebViewAssetLoader."));
    r.push(Rule::new("WV-UNIVERSAL-FILE", "Universal / file-URL cross-origin access in WebView", "WebView", Weakness, High, "CWE-200",
        r"setAllow(?:UniversalAccess|FileAccess)FromFileURLs\s*\(\s*true\s*\)")
        .d("A file:// page can read other local files / any origin: classic local-file-theft chain.")
        .f("Keep both settings false (default on API 16+)."));
    r.push(
        Rule::new(
            "WV-MIXED",
            "WebView allows mixed content",
            "WebView",
            Weakness,
            Medium,
            "CWE-319",
            r"setMixedContentMode\s*\(\s*(?:0|WebSettings\.MIXED_CONTENT_ALWAYS_ALLOW)\s*\)",
        )
        .f("Use MIXED_CONTENT_NEVER_ALLOW."),
    );
    r.push(
        Rule::new(
            "WV-DEBUG",
            "WebView remote debugging enabled",
            "WebView",
            Weakness,
            Medium,
            "CWE-489",
            r"setWebContentsDebuggingEnabled\s*\(\s*true\s*\)",
        )
        .d("Debugging via chrome://inspect lets anyone with ADB access read/modify page content.")
        .f("Enable only behind BuildConfig.DEBUG.")
        .dy("Use chrome://inspect to inspect WebView contents and JS bridges."),
    );
    r.push(
        Rule::new(
            "WV-SSL-PROCEED",
            "WebView ignores SSL errors (proceed())",
            "Network/TLS",
            Weakness,
            High,
            "CWE-295",
            r"onReceivedSslError\s*\([^)]*\)\s*\{[^}]*\.proceed\s*\(\s*\)",
        )
        .d("TLS certificate errors are silently accepted in a WebView -> trivial MITM.")
        .f("Call handler.cancel(); never proceed on SSL errors.")
        .dy("Intercept with a proxy using an untrusted CA and observe whether pages load."),
    );
    r.push(Rule::new(
        "WV-SAFEBROWSING-OFF",
        "Safe Browsing disabled",
        "WebView",
        Weakness,
        Low,
        "CWE-693",
        r"setSafeBrowsingEnabled\s*\(\s*false\s*\)",
    ));

    // ------------------------------------------------------------------ SQL
    r.push(Rule::new("SQL-RAW", "Raw SQL API (rawQuery/execSQL)", "SQL Injection", Sink, Medium, "CWE-89",
        r"\.(?:rawQuery|rawQueryWithFactory|execSQL)\s*\(").taint()
        .d("Raw SQL is executed. If any part of the statement is built from external input, SQL injection is possible.")
        .f("Use '?' placeholders with selectionArgs / bindArgs.")
        .dy("Through the exported provider/activity send a lone single-quote and watch logcat for SQLiteException.")
        .san(&[r#"\?\s*"|"\s*\?"#, r"new\s+String\s*\[\s*\]\s*\{", r"bindArgs", r"DatabaseUtils\.sqlEscapeString"]));
    r.push(Rule::new("SQL-CONCAT-API", "SQL API called with string concatenation", "SQL Injection", Weakness, High, "CWE-89",
        r#"(?:rawQuery|execSQL|rawQueryWithFactory)\s*\(\s*[^;]*?(?:"\s*\+|\+\s*")"#)
        .d("The statement passed to a raw SQL API is built with '+': injection is likely if the operand is external.")
        .f("Parameterise with '?' placeholders.")
        .dy("Trace the concatenated variable back to its source (JADX Find Usage), then test that entry point.")
        .san(&[r"sqlEscapeString"]));
    r.push(Rule::new("SQL-CONCAT-STR", "String-concatenated SQL statement", "SQL Injection", Weakness, Medium, "CWE-89",
        r#""\s*(?i:SELECT\s[^"]*\sFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)[^"]*"\s*\+|\+\s*"\s*(?i:\s*WHERE|\s*AND|\s*OR|\s*ORDER\s+BY|\s*LIKE)"#)
        .f("Parameterise with '?' placeholders."));
    r.push(
        Rule::new(
            "SQL-APPENDWHERE",
            "SQLiteQueryBuilder.appendWhere",
            "SQL Injection",
            Sink,
            Medium,
            "CWE-89",
            r"\.appendWhere(?:Escaped)?\s*\(",
        )
        .taint()
        .f("Use appendWhereEscapeString or placeholders; call setStrict(true).")
        .dy("Typical ContentProvider injection point (uri path segment / selection)."),
    );
    r.push(
        Rule::new(
            "SQL-PROVIDER-QUERY-CONCAT",
            "ContentProvider selection concatenated",
            "SQL Injection",
            Weakness,
            High,
            "CWE-89",
            r#"\.(?:query|update|delete)\s*\(\s*[^;]*?\bselection\w*\s*\+|"\s*\+\s*selection\w*\b"#,
        )
        .f("Bind selection args; never concatenate selection or uri segments."),
    );

    // ------------------------------------------------------------------ PATH
    r.push(Rule::new("PATH-NEW-FILE", "File built from concatenated path", "Path Traversal", Sink, Medium, "CWE-22",
        r"new\s+File\s*\([^;]*\+|\bFile\s*\([^;)]*\$\{?\w").broad()
        .d("A File path is assembled from a variable; without canonicalisation '../' sequences escape the intended directory.")
        .f("Resolve with getCanonicalPath() and verify it startsWith() the expected base directory.")
        .dy("Send ../ sequences through the entry point and look for file reads/writes outside the app directory.")
        .san(&[r"getCanonicalPath", r"getCanonicalFile", r"\.normalize\s*\(", r#"contains\s*\(\s*"\.\.""#, r"startsWith\s*\("]));
    r.push(Rule::new("PATH-STREAM", "File stream on dynamic path", "Path Traversal", Sink, Low, "CWE-22",
        r"new\s+(?:FileOutputStream|FileInputStream|FileWriter|FileReader|RandomAccessFile)\s*\(").broad()
        .san(&[r"getCanonicalPath", r"getCanonicalFile", r"startsWith\s*\("]));
    r.push(Rule::new("PATH-ZIPSLIP", "Zip extraction (zip-slip)", "Path Traversal", Sink, Medium, "CWE-22",
        r"\bZipInputStream\b|\.getNextEntry\s*\(\s*\)|\bZipFile\b").taint()
        .d("Archive entry names are used to build output paths; names containing '../' can overwrite files outside the target directory.")
        .f("Canonicalise each entry path and reject entries outside the target directory.")
        .dy("Craft an archive with an entry name containing ../ and deliver it through the import feature.")
        .san(&[r"getCanonicalPath", r#"contains\s*\(\s*"\.\.""#, r"startsWith\s*\("]));
    r.push(Rule::new("PATH-PROVIDER-OPENFILE", "ParcelFileDescriptor.open (provider file exposure)", "Path Traversal", Sink, Medium, "CWE-22",
        r"ParcelFileDescriptor\.open\s*\(").taint()
        .d("A ContentProvider.openFile implementation returns descriptors for paths derived from the URI.")
        .f("Canonicalise and restrict to a fixed directory; restrict provider with permissions.")
        .dy("content read --uri content://<authority>/..%2F..%2F... style traversal against the exported provider.")
        .san(&[r"getCanonicalPath", r"startsWith\s*\("]));

    // ------------------------------------------------------------------ INTENT / IPC
    r.push(Rule::new("IPC-REDIRECT", "Forwarding an external Intent (intent redirection)", "Intent/IPC", Sink, High, "CWE-926",
        r#"start(?:Activity|ActivityForResult|Service|ForegroundService)\s*\(\s*\(\s*Intent\s*\)|start\w*\([^;]*getParcelableExtra\s*\(|Intent\.parseUri\s*\(|sendBroadcast\s*\(\s*\(\s*Intent\s*\)"#)
        .d("A nested Intent received from outside is launched with this app's identity: lets another app reach non-exported components or privileged actions.")
        .f("Do not launch received Intents; rebuild with allow-listed target and extras. Use PendingIntent.FLAG_IMMUTABLE.")
        .dy("Craft a wrapper Intent whose nested extra targets a non-exported component of this app and observe whether it starts."));
    r.push(Rule::new("IPC-NESTED-INTENT", "Nested Intent extracted from extras", "Intent/IPC", Weakness, Low, "CWE-926",
        r"\(\s*Intent\s*\)\s*[\w.()]*getParcelableExtra\s*\(|getParcelableExtra\s*\(\s*\w*,?\s*Intent\.class")
        .d("An Intent object is taken from external extras. If it is later launched (startActivity/startService/sendBroadcast/setResult) the caller controls which component runs with this app's privileges.")
        .f("Do not forward received Intents; validate the resolved component against an allow-list.")
        .dy("Check what the nested Intent is used for; see IPC-START findings in the same file."));
    r.push(Rule::new("IPC-START", "startActivity/startService with tainted Intent", "Intent/IPC", Sink, Medium, "CWE-926",
        r"\bstart(?:Activity|ActivityForResult|Service|ForegroundService)\s*\(").broad()
        .d("Component launch where the Intent (or its target/extras) may derive from external input.")
        .f("Explicit, allow-listed targets only."));
    r.push(
        Rule::new(
            "IPC-SETCOMPONENT",
            "Intent target from dynamic string",
            "Intent/IPC",
            Sink,
            Medium,
            "CWE-927",
            r"\.setClassName\s*\(|\.setComponent\s*\(\s*new\s+ComponentName\s*\(|\.setAction\s*\(",
        )
        .broad()
        .f("Allow-list class/action names."),
    );
    r.push(Rule::new("IPC-PENDING-MUTABLE", "PendingIntent mutable or flagless", "Intent/IPC", Weakness, Medium, "CWE-927",
        r"PendingIntent\.get\w+\s*\([^;]*(?:FLAG_MUTABLE|,\s*0\s*\))")
        .d("Mutable/flagless PendingIntents can be modified by the receiving app (fill-in), enabling privilege abuse when the base Intent is implicit.")
        .f("Use FLAG_IMMUTABLE and explicit base Intents.")
        .dy("Capture the PendingIntent in notifications / widgets and test fill-in behaviour."));
    r.push(
        Rule::new(
            "IPC-STICKY-BROADCAST",
            "sendStickyBroadcast",
            "Intent/IPC",
            Weakness,
            Medium,
            "CWE-927",
            r"\bsendSticky(?:Ordered)?Broadcast\w*\s*\(",
        )
        .f("Remove sticky broadcasts; any app can read them."),
    );
    r.push(Rule::new("IPC-BROADCAST-NOPERM", "Broadcast sent without receiver permission", "Intent/IPC", Weakness, Low, "CWE-927",
        format!(r"\bsendBroadcast\s*\(\s*{ARG}\s*\)").leak())
        .d("Any installed app can register to receive this broadcast; sensitive extras leak.")
        .f("Use sendBroadcast(intent, permission), explicit target package, or LocalBroadcastManager / in-process Flow."));
    r.push(
        Rule::new(
            "IPC-RECEIVER-NOPERM",
            "Runtime receiver registered without permission/export flag",
            "Intent/IPC",
            Weakness,
            Low,
            "CWE-926",
            format!(r"\bregisterReceiver\s*\(\s*{ARG}\s*,\s*{ARG}\s*\)").leak(),
        )
        .f("Pass RECEIVER_NOT_EXPORTED (API 33+) or a broadcast permission."),
    );
    r.push(Rule::new("IPC-FRAGMENT-INJ", "PreferenceActivity (fragment injection)", "Intent/IPC", Weakness, Medium, "CWE-470",
        r"extends\s+PreferenceActivity|isValidFragment\s*\(")
        .d("PreferenceActivity accepts a fragment class name from Intent extras (:android:show_fragment). Without isValidFragment() an exported subclass loads arbitrary classes.")
        .f("Override isValidFragment() with an allow-list; target API 19+.")
        .dy("am start -n <activity> --es :android:show_fragment <class> against the exported subclass."));

    // ------------------------------------------------------------------ DESERIALIZATION / EXEC / DYNAMIC CODE
    r.push(Rule::new("DESER-JAVA", "Java object deserialization", "Deserialization", Sink, Medium, "CWE-502",
        r"\bnew\s+ObjectInputStream\s*\(|\.readObject\s*\(\s*\)|\.readSerializable\s*\(").taint()
        .d("Native deserialization of attacker influenced bytes can run gadget chains available on the classpath.")
        .f("Use a data-only format (JSON/protobuf) or an ObjectInputFilter allow-list.")
        .dy("Check if a Serializable extra / file import reaches this code; inspect classpath for known gadget libraries."));
    r.push(
        Rule::new(
            "DESER-TYPING",
            "Polymorphic JSON / YAML deserialization",
            "Deserialization",
            Weakness,
            High,
            "CWE-502",
            r"enableDefaultTyping|activateDefaultTyping|new\s+Yaml\s*\(|XMLDecoder\s*\(",
        )
        .f("Disable default typing; use SafeConstructor for YAML."),
    );
    r.push(Rule::new("EXEC-COMMAND", "OS command execution", "Code Execution", Sink, Medium, "CWE-78",
        r"Runtime\.getRuntime\(\)\s*\.exec\s*\(|new\s+ProcessBuilder\s*\(").taint()
        .d("A process is spawned; unvalidated input in the command line leads to command injection.")
        .f("Avoid shell invocation; pass argument arrays; allow-list inputs.")
        .dy("Hook Runtime.exec / ProcessBuilder.start with Frida to read the final argv.")
        .san(&[r"\.matches\s*\(", r"Pattern\.compile"]));
    r.push(Rule::new("CODE-DYNAMIC-LOAD", "Dynamic code loading", "Code Execution", Weakness, Medium, "CWE-94",
        r"\b(?:DexClassLoader|InMemoryDexClassLoader|BaseDexClassLoader)\b|\bPathClassLoader\s*\(")
        .d("Code loaded at runtime from a writable/external location can be replaced by another app.")
        .f("Load only from app-private, verified (signature/hash-checked) files.")
        .dy("Locate the loaded artifact path at runtime (Frida hook on DexClassLoader.$init) and check its permissions."));
    r.push(Rule::new("CODE-LOADCLASS", "Class loaded from a dynamic name", "Code Execution", Sink, Medium, "CWE-470",
        r"\.loadClass\s*\(").broad()
        .d("A class name is supplied at runtime; if it can be influenced externally this can instantiate unintended classes.")
        .f("Allow-list accepted class names before loading.")
        .dy("Hook ClassLoader.loadClass with Frida to see the final class names."));
    r.push(Rule::new("REFLECT-INVOKE", "Reflective method/constructor invocation", "Code Execution", Sink, Medium, "CWE-470",
        r"\.invoke\s*\(|\.newInstance\s*\(").broad()
        .d("Reflection bypasses static call-graph checks. If method/constructor names or arguments are attacker influenced, the effective call target is hidden from plain static review.")
        .f("Avoid resolving methods from untrusted strings; validate class/method names against an allow-list.")
        .dy("Hook java.lang.reflect.Method.invoke / Constructor.newInstance with Frida to log the real target and arguments."));
    r.push(Rule::new("REFLECT-DYNAMIC-NAME", "Reflection/class loading with a non-literal name", "Code Execution", Weakness, Medium, "CWE-470",
        r#"(?:Class\.forName|\.loadClass)\s*\(\s*[^"\s)]|\.get(?:Declared)?(?:Method|Constructor)\s*\(\s*[^"\s)]"#)
        .d("A class, method or constructor name is computed rather than a compile-time literal, so data flow through reflection cannot be resolved statically.")
        .f("Use compile-time constants or an allow-list; keep reflected targets out of externally influenced paths.")
        .dy("Use JADX Find Usage on the name variable and hook Class.forName / Method.invoke at runtime."));

    // ------------------------------------------------------------------ CRYPTO
    r.push(Rule::new("CRYPTO-AES-DEFAULT", "Cipher.getInstance(\"AES\") (ECB by default)", "Cryptography", Weakness, Medium, "CWE-327",
        r#"Cipher\.getInstance\s*\(\s*"AES"\s*\)"#)
        .d("'AES' alone resolves to AES/ECB/PKCS5Padding on Android: deterministic, pattern-leaking.")
        .f("Use AES/GCM/NoPadding with a fresh random IV.")
        .dy("Hook Cipher.getInstance to confirm the transformation actually used at runtime."));
    r.push(
        Rule::new(
            "CRYPTO-ECB",
            "ECB mode cipher",
            "Cryptography",
            Weakness,
            Medium,
            "CWE-327",
            r#"Cipher\.getInstance\s*\(\s*"[A-Za-z0-9]+/ECB/"#,
        )
        .f("Use an authenticated mode (GCM)."),
    );
    r.push(Rule::new("CRYPTO-WEAK-ALGO", "Weak or obsolete cipher", "Cryptography", Weakness, Medium, "CWE-327",
        r#"(?:Cipher|SecretKeyFactory|KeyGenerator)\.getInstance\s*\(\s*"(?:DES|DESede|3DES|TripleDES|RC2|RC4|ARCFOUR|Blowfish)\b"#).f("Use AES-GCM / ChaCha20-Poly1305."));
    r.push(
        Rule::new(
            "CRYPTO-RSA-PKCS1",
            "RSA without OAEP padding",
            "Cryptography",
            Weakness,
            Low,
            "CWE-780",
            r#"Cipher\.getInstance\s*\(\s*"RSA(?:/ECB/(?:NoPadding|PKCS1Padding))?"\s*\)"#,
        )
        .f("Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding."),
    );
    r.push(Rule::new("CRYPTO-WEAK-HASH", "MD5 / SHA-1 digest", "Cryptography", Weakness, Low, "CWE-328",
        r#"MessageDigest\.getInstance\s*\(\s*"(?:MD2|MD4|MD5|SHA-?1)"\s*\)"#)
        .d("Weak digest; harmless for checksums, serious if used for passwords, signatures or integrity.")
        .f("Use SHA-256+ (and a KDF such as PBKDF2/Argon2 for passwords)."));
    r.push(
        Rule::new(
            "CRYPTO-INSECURE-RANDOM",
            "java.util.Random / Math.random",
            "Cryptography",
            Weakness,
            Low,
            "CWE-338",
            r"new\s+(?:java\.util\.)?Random\s*\(|\bMath\.random\s*\(",
        )
        .d("Predictable PRNG; critical if it generates tokens, keys, IVs or OTPs.")
        .f("Use SecureRandom.")
        .dy("Check where the value is used (hook Random.nextInt / nextBytes)."),
    );
    r.push(Rule::new("CRYPTO-STATIC-IV", "Static / zero IV", "Cryptography", Weakness, Medium, "CWE-329",
        r#"new\s+IvParameterSpec\s*\(\s*(?:"[^"]*"\s*\.getBytes|new\s+byte\s*\[\s*\]\s*\{|new\s+byte\s*\[\s*\d+\s*\]\s*\))|new\s+GCMParameterSpec\s*\(\s*\d+\s*,\s*(?:"[^"]*"\s*\.getBytes|new\s+byte\s*\[\s*\d+\s*\]\s*\))"#)
        .f("Generate a fresh random IV per encryption and store it with the ciphertext."));
    r.push(
        Rule::new(
            "CRYPTO-HARDCODED-KEY",
            "SecretKeySpec from literal",
            "Cryptography",
            Weakness,
            High,
            "CWE-321",
            r#"new\s+SecretKeySpec\s*\(\s*(?:"[^"]+"\s*\.getBytes|new\s+byte\s*\[\s*\]\s*\{)"#,
        )
        .d("A symmetric key is embedded in the app; anyone with the APK can decrypt the data.")
        .f("Generate keys in Android Keystore; never ship static keys.")
        .dy("Hook SecretKeySpec.$init to dump key usage and confirm what data it protects."),
    );
    r.push(
        Rule::new(
            "CRYPTO-PBKDF-ITER",
            "Low PBKDF2 iteration count",
            "Cryptography",
            Weakness,
            Medium,
            "CWE-916",
            r"new\s+PBEKeySpec\s*\([^;]*?,\s*(\d{1,4})\s*[,)]",
        )
        .cap(1)
        .f("Use >= 600000 iterations for PBKDF2-HMAC-SHA256 (OWASP guidance) or Argon2."),
    );
    r.push(Rule::new("CRYPTO-KEY-NO-AUTH", "Keystore key without user authentication / randomisation disabled", "Cryptography", Weakness, Low, "CWE-326",
        r"setRandomizedEncryptionRequired\s*\(\s*false\s*\)|setUserAuthenticationRequired\s*\(\s*false\s*\)")
        .dy("Check whether biometric-bound keys are actually enforced at runtime."));

    // ------------------------------------------------------------------ TLS
    r.push(Rule::new("TLS-TRUSTALL", "TrustManager accepts all certificates", "Network/TLS", Weakness, High, "CWE-295",
        r"checkServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\{\s*(?:return\s*;\s*)?\}|getAcceptedIssuers\s*\(\s*\)\s*\{\s*return\s+(?:null|new\s+X509Certificate\s*\[\s*0\s*\])\s*;")
        .d("Empty checkServerTrusted: every TLS certificate is accepted, nullifying HTTPS.")
        .f("Remove the custom TrustManager; use the platform default or network-security-config.")
        .dy("Proxy the app with an untrusted CA; if traffic is visible, confirm exploitable MITM."));
    r.push(Rule::new("TLS-HOSTNAME-ALL", "HostnameVerifier accepts all hosts", "Network/TLS", Weakness, High, "CWE-297",
        r"verify\s*\(\s*String\s+\w+\s*,\s*SSLSession\s+\w+\s*\)\s*\{\s*return\s+true\s*;|ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier|NoopHostnameVerifier")
        .f("Use the default hostname verifier.").dy("Present a valid cert for a different host via a proxy."));
    r.push(
        Rule::new(
            "TLS-OLD-PROTOCOL",
            "Obsolete SSL/TLS protocol",
            "Network/TLS",
            Weakness,
            Medium,
            "CWE-327",
            r#"SSLContext\.getInstance\s*\(\s*"(?:SSL|SSLv3|TLSv1|TLSv1\.1)"\s*\)"#,
        )
        .f("Use \"TLS\" / TLSv1.2+."),
    );
    r.push(Rule::new("TLS-HTTP-URL", "Cleartext http:// URL", "Network/TLS", Weakness, Low, "CWE-319",
        r#"["']http://[A-Za-z0-9][^"'\s]*["']"#).text()
        .excl(r"(?i)^.http://(?:localhost|127\.|10\.0\.2\.2|schemas\.|www\.w3\.org|xmlpull|ns\.adobe|www\.apache|java\.sun|xml\.org|apache\.org|www\.example|example\.com|purl\.org|www\.opengis|www\.google\.com/schemas|developer\.android|tools\.android|ns\.google)")
        .f("Use HTTPS everywhere."));

    // ------------------------------------------------------------------ STORAGE / LOGGING / PRIVACY
    r.push(Rule::new("LOG-SENSITIVE", "Sensitive-looking data logged", "Logging", Weakness, Medium, "CWE-532",
        format!(r"\b(?:Log\.[dviwe]|System\.out\.print(?:ln)?)\s*\([^;]*(?i:{SENSITIVE})").leak())
        .d("Logs are readable by anyone with ADB (and by other apps on old Android). Variables named like secrets are written to logcat.")
        .f("Remove logging of secrets; strip logs in release with R8 (-assumenosideeffects).")
        .dy("Exercise login/payment flows with `adb logcat` running and grep for the flagged values."));
    r.push(
        Rule::new(
            "STORE-WORLD-MODE",
            "MODE_WORLD_READABLE/WRITEABLE",
            "Storage",
            Weakness,
            High,
            "CWE-732",
            r"MODE_WORLD_(?:READABLE|WRITEABLE)",
        )
        .f("Use MODE_PRIVATE."),
    );
    r.push(Rule::new(
        "STORE-SETREADABLE",
        "File made world readable/writable",
        "Storage",
        Weakness,
        Medium,
        "CWE-732",
        r"\.set(?:Readable|Writable)\s*\(\s*true\s*,\s*false\s*\)",
    ));
    r.push(Rule::new("STORE-PREFS-SENSITIVE", "Sensitive key written to SharedPreferences", "Storage", Weakness, Medium, "CWE-312",
        r#"\.put(?:String|StringSet)\s*\(\s*"[^"]*(?i:password|passwd|pwd|token|secret|session|pin|otp|apikey|api_key)[^"]*""#)
        .d("Sensitive values stored in plaintext XML in the app sandbox (readable on rooted device, backups, or with run-as on debuggable apps).")
        .f("Use EncryptedSharedPreferences / Keystore-wrapped keys.")
        .dy("Exercise the flow, then inspect shared_prefs/ via adb run-as or a rooted shell."));
    r.push(
        Rule::new(
            "STORE-CLIPBOARD-SET",
            "Data placed on clipboard",
            "Storage",
            Weakness,
            Low,
            "CWE-200",
            r"\.setPrimaryClip\s*\(",
        )
        .f("Mark sensitive clips (EXTRA_IS_SENSITIVE) or avoid the clipboard."),
    );
    r.push(Rule::new("STORE-EXT-WRITE", "Writes to shared external storage", "Storage", Weakness, Low, "CWE-927",
        r"Environment\.getExternalStorageDirectory\s*\(|Environment\.getExternalStoragePublicDirectory\s*\(")
        .f("Use app-specific storage or MediaStore; encrypt anything sensitive."));

    // ------------------------------------------------------------------ SECRETS (text scope)
    r.push(Rule::new("SEC-GENERIC", "Hardcoded credential-like value", "Hardcoded Secrets", Secret, Medium, "CWE-798",
        r#"(?i)["']?(?:api[_-]?key|apikey|secret(?:[_-]?key)?|client[_-]?secret|password|passwd|pwd|access[_-]?token|auth[_-]?token|private[_-]?key|encryption[_-]?key|token)["']?\s*(?:=|:|,)\s*"([A-Za-z0-9+/=_.!@#$%^&*\-]{8,})""#)
        .text().cap(1).entropy(2.6)
        .d("A value assigned to a credential-named variable looks like a literal secret.")
        .f("Remove from the client; fetch short-lived tokens from a backend; rotate the exposed secret.")
        .dy("Validate whether the secret is live (against your own/authorised backend only) and what scope it carries."));
    r.push(
        Rule::new(
            "SEC-AWS",
            "AWS access key id",
            "Hardcoded Secrets",
            Secret,
            High,
            "CWE-798",
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        )
        .text()
        .f("Rotate the key; use Cognito / STS temporary credentials."),
    );
    r.push(Rule::new("SEC-GOOGLE-KEY", "Google API key", "Hardcoded Secrets", Secret, Medium, "CWE-798", r"\bAIza[0-9A-Za-z_\-]{35}\b").text()
        .d("Google API keys are expected in apps but must be restricted (package + SHA-1, API allow-list).")
        .f("Restrict the key in Google Cloud console.").dy("Check restrictions by calling only the APIs this app legitimately uses."));
    r.push(
        Rule::new(
            "SEC-PRIVKEY",
            "Embedded private key",
            "Hardcoded Secrets",
            Secret,
            Critical,
            "CWE-321",
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----",
        )
        .text()
        .f("Remove and rotate immediately."),
    );
    r.push(
        Rule::new(
            "SEC-SERVICE-ACCOUNT",
            "Cloud service-account JSON",
            "Hardcoded Secrets",
            Secret,
            Critical,
            "CWE-798",
            r#""type"\s*:\s*"service_account""#,
        )
        .text()
        .f("Remove and rotate immediately."),
    );
    r.push(
        Rule::new(
            "SEC-SLACK",
            "Slack token",
            "Hardcoded Secrets",
            Secret,
            High,
            "CWE-798",
            r"\bxox[baprs]-[0-9A-Za-z-]{10,}",
        )
        .text(),
    );
    r.push(
        Rule::new(
            "SEC-GITHUB",
            "GitHub token",
            "Hardcoded Secrets",
            Secret,
            High,
            "CWE-798",
            r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
        )
        .text(),
    );
    r.push(
        Rule::new(
            "SEC-STRIPE",
            "Stripe live secret key",
            "Hardcoded Secrets",
            Secret,
            Critical,
            "CWE-798",
            r"\b[sr]k_live_[0-9a-zA-Z]{20,}",
        )
        .text(),
    );
    r.push(
        Rule::new(
            "SEC-SENDGRID",
            "SendGrid API key",
            "Hardcoded Secrets",
            Secret,
            High,
            "CWE-798",
            r"\bSG\.[\w-]{22}\.[\w-]{43}\b",
        )
        .text(),
    );
    r.push(
        Rule::new(
            "SEC-JWT",
            "Embedded JWT",
            "Hardcoded Secrets",
            Secret,
            Medium,
            "CWE-798",
            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        )
        .text()
        .dy("Decode the payload (base64) to see the audience, expiry and privileges."),
    );
    r.push(
        Rule::new(
            "SEC-URL-CRED",
            "Credentials embedded in URL",
            "Hardcoded Secrets",
            Secret,
            High,
            "CWE-798",
            r#"\bhttps?://[^/\s:@"']+:[^/\s@"']+@[\w.-]+"#,
        )
        .text(),
    );
    r.push(Rule::new("SEC-FIREBASE-DB", "Firebase Realtime Database URL", "Hardcoded Secrets", Secret, Info, "CWE-284",
        r"https://[a-z0-9-]+(?:-default-rtdb)?\.firebaseio\.com").text()
        .d("Firebase DB endpoint. Misconfigured rules often allow unauthenticated read/write.")
        .f("Lock down Firebase security rules; require auth.")
        .dy("Unauthenticated GET of <url>/.json (read-only check) against your own/authorised project."));

    // ------------------------------------------------------------------ INDICATORS (protections / frameworks)
    r.push(Rule::new(
        "IND-PIN-OKHTTP",
        "Certificate pinning (OkHttp)",
        "Resilience",
        Indicator,
        Info,
        "",
        r"\bCertificatePinner\b",
    ));
    r.push(Rule::new(
        "IND-PIN-LIB",
        "Certificate pinning (TrustKit/other)",
        "Resilience",
        Indicator,
        Info,
        "",
        r"\bTrustKit\b|com\.datatheorem|\bpinnedCertificates?\b|\bPublicKeyPinning\b",
    ));
    r.push(
        Rule::new(
            "IND-PIN-HASH",
            "SPKI pin literal",
            "Resilience",
            Indicator,
            Info,
            "",
            r#""sha256/[A-Za-z0-9+/=]{43,44}""#,
        )
        .text(),
    );
    r.push(Rule::new("IND-ROOT", "Root detection", "Resilience", Indicator, Info, "",
        r"(?i)\bRootBeer\b|\b(?:isDeviceRooted|isRooted|checkRoot|detectRoot|checkForRoot)\w*|/system/(?:x?bin)/su\b|Superuser\.apk|com\.topjohnwu\.magisk|\btest-keys\b"));
    r.push(Rule::new("IND-EMULATOR", "Emulator detection", "Resilience", Indicator, Info, "",
        r#"(?i)"goldfish"|"ranchu"|generic_x86|\bGenymotion\b|sdk_gphone|ro\.kernel\.qemu|vbox86|"google_sdk"|Build\.(?:HARDWARE|PRODUCT|MODEL|FINGERPRINT)[^;]{0,60}(?:generic|emulator|sdk)"#));
    r.push(Rule::new(
        "IND-FRIDA",
        "Frida / instrumentation detection",
        "Resilience",
        Indicator,
        Info,
        "",
        r"(?i)\bfrida\b|re\.frida\.server|gum-js-loop|linjector|xposed|\bsubstrate\b",
    ));
    r.push(Rule::new(
        "IND-DEBUGGER",
        "Debugger detection",
        "Resilience",
        Indicator,
        Info,
        "",
        r"Debug\.isDebuggerConnected|Debug\.waitingForDebugger|ApplicationInfo\.FLAG_DEBUGGABLE",
    ));
    r.push(Rule::new(
        "IND-INTEGRITY",
        "Play Integrity / SafetyNet attestation",
        "Resilience",
        Indicator,
        Info,
        "",
        r"\bSafetyNet\w*|play-integrity|\bIntegrityManager\w*|\bStandardIntegrity\w*",
    ));
    r.push(Rule::new(
        "IND-SIGCHECK",
        "Signature / tamper check",
        "Resilience",
        Indicator,
        Info,
        "",
        r"GET_SIGNATURES|GET_SIGNING_CERTIFICATES|\.getSigningCertificateHistory|\.signingInfo\b",
    ));
    r.push(Rule::new(
        "IND-FLAG-SECURE",
        "FLAG_SECURE screenshot protection",
        "Resilience",
        Indicator,
        Info,
        "",
        r"\bFLAG_SECURE\b|setRecentsScreenshotEnabled",
    ));
    r.push(Rule::new(
        "IND-TAPJACK",
        "Tapjacking protection",
        "Resilience",
        Indicator,
        Info,
        "",
        r"filterTouchesWhenObscured|FLAG_WINDOW_IS_OBSCURED|setHideOverlayWindows",
    ));
    r.push(Rule::new(
        "IND-BIOMETRIC",
        "BiometricPrompt usage",
        "Authentication",
        Indicator,
        Info,
        "",
        r"\bBiometricPrompt\b|\bFingerprintManager\w*",
    ));
    r.push(Rule::new(
        "IND-BIO-CRYPTO",
        "BiometricPrompt bound to CryptoObject",
        "Authentication",
        Indicator,
        Info,
        "",
        r"BiometricPrompt\.CryptoObject|\bCryptoObject\b",
    ));
    r.push(Rule::new(
        "IND-KEYSTORE",
        "Android Keystore usage",
        "Cryptography",
        Indicator,
        Info,
        "",
        r#""AndroidKeyStore""#,
    ));
    r.push(
        Rule::new(
            "IND-NATIVE-LOAD",
            "Native library load",
            "Resilience",
            Indicator,
            Info,
            "",
            r#"System\.(?:loadLibrary|load)\s*\(\s*"([^"]+)""#,
        )
        .cap(1),
    );
    r.push(Rule::new(
        "IND-NATIVE-METHOD",
        "JNI native method declaration",
        "Resilience",
        Indicator,
        Info,
        "",
        r"\bnative\s+(?:[\w.$<>\[\],?]+\s+)+[A-Za-z_$][\w$]*\s*\(",
    ));
    r.push(Rule::new(
        "IND-WEBVIEW",
        "WebView usage",
        "WebView",
        Indicator,
        Info,
        "",
        r"\bandroid\.webkit\.WebView\b|\bextends\s+WebView\b|\bnew\s+WebView\s*\(",
    ));
    r.push(Rule::new(
        "IND-OKHTTP",
        "OkHttp client",
        "Network/TLS",
        Indicator,
        Info,
        "",
        r"\bokhttp3\.OkHttpClient\b|\bOkHttpClient\.Builder\b",
    ));
    r.push(Rule::new("IND-REFLECTION", "Reflection usage", "Code Execution", Indicator, Info, "", r"\bClass\.forName\s*\(|\.getDeclaredMethod\s*\(|\.getMethod\s*\(|\.getDeclaredField\s*\(|\.getDeclaredConstructor\s*\(|\.newInstance\s*\("));
    r.push(
        Rule::new(
            "IND-REFLECT-CLASS",
            "Literal class name loaded via reflection",
            "Code Execution",
            Indicator,
            Info,
            "",
            r#"(?:Class\.forName|\.loadClass)\s*\(\s*"([^"]+)""#,
        )
        .cap(1),
    );
    r.push(
        Rule::new(
            "IND-REFLECT-METHOD",
            "Literal method/constructor resolved via reflection",
            "Code Execution",
            Indicator,
            Info,
            "",
            r#"\.get(?:Declared)?(?:Method|Constructor)\s*\(\s*"([^"]+)""#,
        )
        .cap(1),
    );
    r
}
