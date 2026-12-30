# droidsweep

Automates the Android static-analysis checklist (manifest -> sources -> sinks -> trace -> report) and finishes with a prioritised **dynamic-analysis plan**. 
Single Rust binary, parallel scanning (30k files in ~5 s on one core).

> Use only on apps you own or are authorised to test. Findings are triage leads, not confirmed vulnerabilities.

## Build
Needs a recent Rust toolchain (1.80+; tested on 1.89).

    cargo build --release        # binary: target/release/droidsweep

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
| `report.md` | summary, attack paths, manifest/component table, findings with snippets, source inventory (intent extra keys, query params), protections, network inventory, **dynamic plan with commands**, JADX triage workflow, limitations |
| `report.json` | everything, machine-readable |
| `report.sarif` | SARIF 2.1.0 for GitHub code scanning / IDEs |
| `frida_trace.js` | observational Frida hooks generated for the sink classes that were found |

## What it checks
* **Manifest:** exported/implicit-exported components, permission strength (custom `protectionLevel`), providers (grantUriPermissions, broad grants), deep links/app links (autoVerify), debuggable, backup, cleartext, min/target SDK, task hijacking settings, intent-filter priority, dangerous permissions.
* **network-security-config:** cleartext, user-CA trust, pinning.
* **Sources:** intent extras/data, URI params, onBind/onReceive/provider methods, JS bridge, clipboard, external storage.
* **Sinks/weaknesses:** WebView (loadUrl/loadData/JS bridge/file access/SSL errors), SQL injection, path traversal & zip-slip, intent redirection/PendingIntent/broadcasts, deserialization, command exec, dynamic code loading, crypto (ECB, static key/IV, weak hash/PRNG, PBKDF iterations), TLS bypass, logging and storage of sensitive data.
* **Secrets:** generic (entropy filtered), AWS, Google, private keys, JWT, Slack/GitHub/Stripe/SendGrid, creds in URLs, Firebase endpoints. Values are redacted in reports.
* **Protections (inputs to the dynamic plan):** pinning, root/emulator/Frida/debugger detection, integrity checks, FLAG_SECURE, biometrics (CryptoObject-bound or not), Keystore, native libs and Flutter / React Native / Xamarin / Unity.
* **Correlation:** heuristic intra-file taint (source -> variable -> sink), sanitiser detection that lowers confidence, and mapping of exported components to the sinks in their own class -> ranked **attack paths**.

## Limitations
Taint is tracked within one file only; cross-file flows, reflection, native code and dynamic loading need JADX "Find Usage" or runtime tracing. Obfuscated names reduce readability, not API detection.

## Extending
Rules live in `src/rules.rs` (regex + metadata, builder style). Add a rule, rebuild, done.
