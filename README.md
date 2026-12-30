# droidsweep

Automates the Android static-analysis checklist (manifest -> sources -> sinks -> trace -> report) and finishes with a prioritised **dynamic-analysis plan**. Single Rust binary, parallel scanning (30k files in ~5 s on one core).

> Use only on apps you own or are authorised to test. Findings are triage leads, not confirmed vulnerabilities.

## Build
Needs a recent Rust toolchain (1.80+; tested on 1.89).

    cargo build --release        # binary: target/release/droidsweep
    cargo test                   # unit tests for extraction / propagation

## Run
    jadx -d app_out app.apk                      # or let droidsweep call jadx/apktool for you
    droidsweep app_out -o report_dir             # decompiled dir (jadx or apktool layout)
    droidsweep app.apk -o report_dir             # needs jadx or apktool on PATH

When given an APK, droidsweep resolves input/output paths to absolute paths before invoking external tools (the jadx/apktool wrappers change directory). If JADX fails without usable output it automatically falls back to apktool; if JADX exits non-zero after producing a manifest and sources (common on large apps), that partial decompilation is used with a warning. Use `--decompiler apktool` to force apktool.

Useful flags: `--min-severity`, `--min-confidence low|medium|high` (default medium), `--include-libs`, `--app-only`,
`--ignore RULE,PREFIX-`, `--fail-on high` (exit 2, for CI), `--format md,json,sarif`, `--no-frida`, `--threads N`.

## Outputs (in `-o` dir)
| File | Content |
|---|---|
| `report.md` | summary, attack paths (including helper files), cross-file taint flows, manifest/component table, findings with snippets, source inventory (intent extra keys, query params), protections, reflection targets / JNI entry points / embedded code artifacts, network inventory, **dynamic plan with commands**, JADX triage workflow, limitations |
| `report.json` | everything, machine-readable (`taint_flows`, `native_jni`, `embedded_code`, `reflection_targets`, ...) |
| `report.sarif` | SARIF 2.1.0 for GitHub code scanning / IDEs |
| `frida_trace.js` | observational Frida hooks for the sink classes found, plus reflection (`Class.forName`, `Method.invoke`, `Constructor.newInstance`), class-loader (`loadClass`, `DexClassLoader`) and native-library loading |

## What it checks
* **Manifest:** exported/implicit-exported components, permission strength (custom `protectionLevel`), providers (grantUriPermissions, broad grants), deep links/app links (autoVerify), debuggable, backup, cleartext, min/target SDK, task hijacking settings, intent-filter priority, dangerous permissions.
* **network-security-config:** cleartext, user-CA trust, pinning.
* **Sources:** intent extras/data, URI params, onBind/onReceive/provider methods, JS bridge, clipboard, external storage.
* **Sinks/weaknesses:** WebView (loadUrl/loadData/JS bridge/file access/SSL errors), SQL injection, path traversal & zip-slip, intent redirection/PendingIntent/broadcasts, deserialization, command exec, dynamic code loading / dynamic class loading, crypto (ECB, static key/IV, weak hash/PRNG, PBKDF iterations), TLS bypass, logging and storage of sensitive data.
* **Reflection & native visibility:** reflection/class-loading indicators with literal target inventory (`Class.forName("...")`, `getMethod("...")`, ...), dynamic-name warnings, `Method.invoke`/`Constructor.newInstance` sinks, JNI native method declarations, native library loads, and `.so` marker inventory (`JNI_OnLoad`, `RegisterNatives`, `Java_*` exports). Embedded `.dex` / `.jar` / `.apk` files under `assets/` or `res/raw/` are reported as derived findings.
* **Secrets:** generic (entropy filtered), AWS, Google, private keys, JWT, Slack/GitHub/Stripe/SendGrid, creds in URLs, Firebase endpoints. Values are redacted in reports.
* **Protections (inputs to the dynamic plan):** pinning, root/emulator/Frida/debugger detection, integrity checks, FLAG_SECURE, biometrics (CryptoObject-bound or not), Keystore, native libs and Flutter / React Native / Xamarin / Unity.
* **Project-wide heuristic taint:** while scanning, each Java/Kotlin file is reduced to compact facts (methods, assignments, calls, fields, sources, sinks). A fixed-point pass links calls and propagates taint across files through:
  * call arguments -> callee parameters and callee returns -> assignment targets / return values,
  * field writes/reads (including constructor field stores and getters/setters),
  * inline source arguments (e.g. `sink(getIntent().getStringExtra(...))`),
  * literal reflection chains (`Class.forName("X").getMethod("m", ...).invoke(obj, arg)` -> `X.m(arg)`).
  Tainted sinks are escalated, both intra-file and cross-file flows are listed in `report.md` / `report.json`, and sanitiser detection lowers confidence.
* **Correlation:** exported components are mapped to sinks in their own class and transitively in helper files reachable through resolved method calls (bounded call-graph BFS), producing ranked **attack paths** with helper-file lists.

## Limitations
Taint is **heuristic, not a sound whole-program analysis**. It follows Java/Kotlin calls, arguments, returns, fields and constant reflection targets, but interface/dynamic dispatch, callbacks, reflection stored in intermediate variables or with runtime-computed names, obfuscation-heavy code, native `.so` code and runtime dynamic loading are still not fully traced - use JADX "Find Usage" and the generated Frida hooks/runtime tracing for those. Field symbols use simple class names, so same-named classes in different packages can alias. Findings remain triage leads, not proof of exploitability. Obfuscated names reduce readability, not API detection.

## Extending
Rules live in `src/rules.rs` (regex + metadata, builder style). Add a rule, rebuild, done.
