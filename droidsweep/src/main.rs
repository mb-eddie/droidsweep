mod dynamic;
mod manifest;
mod model;
mod report;
mod rules;
mod scanner;
mod taint;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, ValueEnum};
use model::*;
use rayon::prelude::*;
use rules::Kind;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use walkdir::WalkDir;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum, Debug)]
enum Format {
    Md,
    Json,
    Sarif,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum, Debug)]
enum Decompiler {
    Auto,
    Jadx,
    Apktool,
}

/// Automated Android static-analysis triage: manifest -> sources -> sinks -> heuristic taint -> dynamic plan.
#[derive(Parser, Debug)]
#[command(name = "droidsweep", version, about)]
struct Cli {
    /// Decompiled directory (JADX or apktool output) or an .apk (decompiled with jadx/apktool if installed)
    target: PathBuf,
    /// Output directory for reports
    #[arg(short, long, default_value = "droidsweep_out")]
    out: PathBuf,
    /// Report formats (comma separated)
    #[arg(short, long, value_enum, value_delimiter = ',', default_values_t = [Format::Md, Format::Json, Format::Sarif])]
    format: Vec<Format>,
    /// Hide findings below this severity
    #[arg(long, value_enum, default_value_t = Severity::Info)]
    min_severity: Severity,
    /// Hide heuristic code findings below this confidence (manifest findings are always high)
    #[arg(long, value_enum, default_value_t = Confidence::Medium)]
    min_confidence: Confidence,
    /// Also scan third-party library packages (androidx, okhttp, gms ...). Noisy.
    #[arg(long)]
    include_libs: bool,
    /// Only scan code under the app's own package path
    #[arg(long)]
    app_only: bool,
    /// Decompiler preference when TARGET is an .apk (jadx falls back to apktool on failure; apktool forces apktool)
    #[arg(long, value_enum, default_value_t = Decompiler::Auto)]
    decompiler: Decompiler,
    /// Exit with status 2 if any finding at/above this severity exists (CI gate)
    #[arg(long, value_enum)]
    fail_on: Option<Severity>,
    /// Rule ids (or id prefixes) to ignore, comma separated, e.g. CRYPTO-INSECURE-RANDOM,LOG-
    #[arg(long, value_delimiter = ',')]
    ignore: Vec<String>,
    /// Max matches per rule per file
    #[arg(long, default_value_t = 25)]
    max_per_file: usize,
    /// Max reported code findings per rule
    #[arg(long, default_value_t = 100)]
    max_per_rule: usize,
    /// Do not generate frida_trace.js
    #[arg(long)]
    no_frida: bool,
    /// Disable colour output
    #[arg(long)]
    no_color: bool,
    /// Suppress console summary
    #[arg(short, long)]
    quiet: bool,
    /// Worker threads (default: all cores)
    #[arg(long)]
    threads: Option<usize>,
}

const LIB_PREFIXES: &[&str] = &[
    "/androidx/",
    "/android/support/",
    "/kotlin/",
    "/kotlinx/",
    "/com/google/android/gms/",
    "/com/google/android/material/",
    "/com/google/firebase/",
    "/okhttp3/",
    "/okio/",
    "/retrofit2/",
    "/com/squareup/",
    "/org/apache/",
    "/org/bouncycastle/",
    "/com/bumptech/",
    "/io/reactivex/",
    "/dagger/",
    "/javax/",
    "/com/google/gson/",
    "/com/fasterxml/",
    "/org/jetbrains/",
    "/org/intellij/",
    "/com/facebook/react/",
    "/io/flutter/",
    "/com/airbnb/",
    "/org/slf4j/",
    "/com/google/protobuf/",
    "/com/google/common/",
    "/io/sentry/",
    "/com/google/android/exoplayer2/",
    "/org/greenrobot/",
    "/com/google/crypto/tink/",
    "/org/conscrypt/",
    "/com/google/errorprone/",
    "/j$/",
];
const SKIP_RES_DIRS: &[&str] = &[
    "/res/layout",
    "/res/drawable",
    "/res/anim",
    "/res/color",
    "/res/mipmap",
    "/res/menu",
    "/res/animator",
    "/res/interpolator",
    "/res/transition",
];
const TEXT_EXT: &[&str] = &[
    "smali",
    "xml",
    "json",
    "js",
    "html",
    "htm",
    "properties",
    "txt",
    "cfg",
    "conf",
    "yml",
    "yaml",
    "gradle",
    "kts",
    "ini",
    "env",
    "pem",
    "plist",
];
const MAX_FILE: u64 = 4 * 1024 * 1024;

struct FileEntry {
    abs: PathBuf,
    rel: String,
    is_code: bool,
}

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(1);
        }
    }
}

fn run() -> Result<i32> {
    let cli = Cli::parse();
    if let Some(t) = cli.threads {
        rayon::ThreadPoolBuilder::new()
            .num_threads(t)
            .build_global()
            .ok();
    }
    let start = Instant::now();
    std::fs::create_dir_all(&cli.out)
        .with_context(|| format!("cannot create output directory '{}'", cli.out.display()))?;
    let color = !cli.no_color && std::io::stdout().is_terminal();

    // 1. locate / decompile
    let root = if cli.target.is_file() {
        decompile(&cli.target, &cli.out, cli.decompiler)?
    } else if cli.target.is_dir() {
        cli.target.clone()
    } else {
        bail!("{} does not exist", cli.target.display());
    };
    let manifest_path = find_manifest(&root).ok_or_else(|| {
        anyhow!(
            "AndroidManifest.xml not found under {} (expected JADX 'resources/' or apktool layout)",
            root.display()
        )
    })?;

    // 2. manifest first
    let mf = manifest::analyze(&manifest_path, &root)?;
    let app = mf.app.clone();

    // 3. collect files
    let app_path = format!("/{}/", app.package.replace('.', "/"));
    let mut files: Vec<FileEntry> = Vec::new();
    let mut stats = Stats::default();
    let mut native: BTreeSet<String> = BTreeSet::new();
    let mut native_jni: BTreeSet<String> = BTreeSet::new();
    let mut embedded_code: BTreeSet<String> = BTreeSet::new();
    let mut frameworks: BTreeSet<String> = BTreeSet::new();
    for e in WalkDir::new(&root)
        .into_iter()
        .filter_entry(|e| {
            !matches!(
                e.file_name().to_string_lossy().as_ref(),
                ".git" | "node_modules" | "__MACOSX"
            )
        })
        .filter_map(|e| e.ok())
    {
        if !e.file_type().is_file() {
            continue;
        }
        let abs = e.path().to_path_buf();
        let rel = abs
            .strip_prefix(&root)
            .unwrap_or(&abs)
            .to_string_lossy()
            .replace('\\', "/");
        let lower = format!("/{}", rel.to_ascii_lowercase());
        let ext = abs
            .extension()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let fname = abs
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();

        if ext == "so" {
            native.insert(fname.clone());
            match fname.as_str() {
                "libflutter.so" => {
                    frameworks.insert("Flutter".into());
                }
                "libreactnativejni.so" | "libhermes.so" | "libjsc.so" => {
                    frameworks.insert("React Native".into());
                }
                "libmonodroid.so" | "libxamarin-app.so" => {
                    frameworks.insert("Xamarin/.NET".into());
                }
                "libunity.so" => {
                    frameworks.insert("Unity".into());
                }
                _ => {}
            }
            // Cheap JNI bridge inventory: JNI_OnLoad / RegisterNatives indicate native entry points.
            // Only inspect the first 16 MiB so large libraries do not dominate scan memory.
            if let Ok(f) = std::fs::File::open(&abs) {
                let mut cap = Vec::new();
                if f.take(16 * 1024 * 1024).read_to_end(&mut cap).is_ok() {
                    let mut marks = Vec::new();
                    if contains_subslice(&cap, b"JNI_OnLoad") {
                        marks.push("JNI_OnLoad");
                    }
                    if contains_subslice(&cap, b"RegisterNatives") {
                        marks.push("RegisterNatives");
                    }
                    if contains_subslice(&cap, b"Java_") {
                        marks.push("Java_* exports");
                    }
                    if !marks.is_empty() {
                        native_jni.insert(format!("{fname}: {}", marks.join(", ")));
                    }
                }
            }
            continue;
        }
        if matches!(ext.as_str(), "dex" | "jar" | "apk")
            && (lower.contains("/assets/") || lower.contains("/res/raw/"))
        {
            embedded_code.insert(rel.clone());
        }
        if fname == "index.android.bundle" {
            frameworks.insert("React Native".into());
        }
        if fname == "cordova.js" {
            frameworks.insert("Cordova/Ionic".into());
        }
        if lower.contains("/flutter_assets/") {
            frameworks.insert("Flutter".into());
        }
        if lower.contains("/assemblies/") && ext == "dll" {
            frameworks.insert("Xamarin/.NET".into());
        }

        let is_code = ext == "java" || ext == "kt";
        if !is_code && !TEXT_EXT.contains(&ext.as_str()) {
            continue;
        }
        if SKIP_RES_DIRS.iter().any(|d| lower.contains(d)) {
            continue;
        }
        let is_source = is_code || ext == "smali";
        if is_source && !cli.include_libs && LIB_PREFIXES.iter().any(|p| lower.contains(p)) {
            stats.files_skipped_library += 1;
            continue;
        }
        if is_source && cli.app_only && !lower.contains(&app_path.to_ascii_lowercase()) {
            stats.files_skipped_library += 1;
            continue;
        }
        if e.metadata().map(|m| m.len() > MAX_FILE).unwrap_or(false) {
            stats.files_skipped_large += 1;
            continue;
        }
        files.push(FileEntry { abs, rel, is_code });
    }

    // 4. scan (parallel)
    let engine = scanner::Engine::new(rules::all());
    stats.rules_loaded = engine.rule_count();
    let mut results: Vec<scanner::FileResult> = files
        .par_iter()
        .filter_map(|f| engine.scan_file(&f.abs, &f.rel, f.is_code, cli.max_per_file))
        .collect();
    results.sort_by(|a, b| a.rel.cmp(&b.rel));
    let taint_out = taint::propagate(&mut results);
    stats.files_scanned = results.len();
    stats.code_files = files.iter().filter(|f| f.is_code).count();

    let code_stems: Vec<String> = files
        .iter()
        .filter(|f| f.is_code)
        .map(|f| {
            Path::new(&f.rel)
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default()
        })
        .collect();
    let obf = code_stems
        .iter()
        .filter(|s| {
            s.len() <= 2
                || (s.starts_with('C')
                    && s.len() >= 5
                    && s[1..s.len() - 1].chars().all(|c| c.is_ascii_digit()))
        })
        .count();
    stats.obfuscation_ratio = if code_stems.is_empty() {
        0.0
    } else {
        obf as f64 / code_stems.len() as f64
    };

    // 5. aggregate
    let mut findings: Vec<Finding> = mf.findings.clone();
    let mut finding_kinds: Vec<Option<Kind>> = vec![None; findings.len()];
    let mut sources = SourceInventory::default();
    let mut ind_counts: HashMap<&'static str, usize> = HashMap::new();
    let mut src_ids_by_file: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut reflection_targets: BTreeSet<String> = BTreeSet::new();
    let mut urls: BTreeSet<String> = BTreeSet::new();
    let mut suppressed = 0usize;
    let mut per_rule_n: HashMap<&'static str, usize> = HashMap::new();
    let mut truncated: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut seen: BTreeSet<(String, String, usize)> = BTreeSet::new();
    let mut sample_per_rule: HashMap<&'static str, usize> = HashMap::new();

    for fr in &results {
        stats.lines_scanned += fr.loc;
        for u in &fr.urls {
            urls.insert(u.trim_end_matches(['.', ':']).to_string());
        }
        for h in &fr.hits {
            let r = &engine.rules[h.rule].r;
            match r.kind {
                Kind::Source => {
                    *sources
                        .counts
                        .entry(format!("{} ({})", r.title, r.id))
                        .or_insert(0) += 1;
                    src_ids_by_file
                        .entry(h.file.clone())
                        .or_default()
                        .insert(r.id.to_string());
                    let n = sample_per_rule.entry(r.id).or_insert(0);
                    if *n < 4 {
                        *n += 1;
                        sources.samples.push(SourceSample {
                            kind: r.id.into(),
                            file: h.file.clone(),
                            line: h.line,
                            snippet: h.snippet.clone(),
                        });
                    }
                    if let Some(k) = &h.cap {
                        if r.id == "SRC-INTENT-EXTRA" {
                            sources
                                .intent_extra_keys
                                .entry(h.file.clone())
                                .or_default()
                                .push(k.clone());
                        } else if r.id == "SRC-DEEPLINK" {
                            sources
                                .query_params
                                .entry(h.file.clone())
                                .or_default()
                                .push(k.clone());
                        }
                    }
                }
                Kind::Indicator => {
                    *ind_counts.entry(r.id).or_insert(0) += 1;
                    if r.id == "IND-NATIVE-LOAD" {
                        if let Some(l) = &h.cap {
                            let base = l.rsplit('/').next().unwrap_or(l);
                            if base.ends_with(".so") {
                                native.insert(base.to_string());
                            } else {
                                native.insert(format!("lib{base}.so"));
                            }
                        }
                    } else if r.id == "IND-REFLECT-CLASS" {
                        if let Some(c) = &h.cap {
                            reflection_targets.insert(format!("class {c}"));
                        }
                    } else if r.id == "IND-REFLECT-METHOD" {
                        if let Some(c) = &h.cap {
                            reflection_targets.insert(format!("method {c}"));
                        }
                    }
                }
                _ => {
                    if cli.ignore.iter().any(|p| r.id.starts_with(p.as_str())) {
                        continue;
                    }
                    if h.confidence < cli.min_confidence {
                        suppressed += 1;
                        continue;
                    }
                    if !seen.insert((r.id.to_string(), h.file.clone(), h.line)) {
                        continue;
                    }
                    let n = per_rule_n.entry(r.id).or_insert(0);
                    *n += 1;
                    if *n > cli.max_per_rule {
                        *truncated.entry(r.id).or_insert(0) += 1;
                        continue;
                    }
                    let mut f =
                        Finding::new(r.id, r.title, r.category, r.severity, h.confidence, r.cwe)
                            .at(&h.file, Some(h.line))
                            .origin("code")
                            .desc(r.desc)
                            .fix(r.fix)
                            .dynamic(r.dynamic);
                    f.snippet = Some(h.snippet.clone());
                    f.tainted_by = h.tainted_by.clone();
                    f.sanitizer_nearby = h.sanitizer;
                    if h.tainted_by.is_some()
                        && r.severity < Severity::High
                        && h.confidence == Confidence::High
                        && r.kind == Kind::Sink
                        && !h.sanitizer
                    {
                        f.severity = r.severity.bump();
                    }
                    if r.kind == Kind::Secret {
                        if let Some(c) = &h.cap {
                            f.description = format!("{} (value: {})", r.desc, c);
                        }
                    }
                    findings.push(f);
                    finding_kinds.push(Some(r.kind));
                }
            }
        }
    }
    for v in sources.intent_extra_keys.values_mut() {
        v.sort();
        v.dedup();
    }
    for v in sources.query_params.values_mut() {
        v.sort();
        v.dedup();
    }

    // 6. protections
    let ic = |id: &str| ind_counts.get(id).copied().unwrap_or(0);
    let nsc_present = app.network_security_config.is_some();
    let nsc_pins = nsc_present
        && !findings
            .iter()
            .any(|f| f.id == "NSC-NO-PINNING" || f.id == "NSC-MISSING");
    let pin_ev = ic("IND-PIN-OKHTTP") + ic("IND-PIN-LIB") + ic("IND-PIN-HASH") + nsc_pins as usize;
    let prot = |name: &str, ev: usize, imp: &str| Protection {
        name: name.into(),
        detected: ev > 0,
        evidence: ev,
        implication: imp.into(),
    };
    let protections = vec![
        prot("Certificate pinning", pin_ev, "If detected, proxy interception fails until pinning is handled in your lab; if absent, a trusted proxy CA is enough."),
        prot("Root detection", ic("IND-ROOT"), "App may refuse to run or degrade on rooted/Magisk devices."),
        prot("Emulator detection", ic("IND-EMULATOR"), "App may behave differently on emulators; prefer a physical device."),
        prot("Frida / instrumentation detection", ic("IND-FRIDA"), "Expect checks for frida-server / ports / hooks; spawn-mode tracing may be needed."),
        prot("Debugger detection", ic("IND-DEBUGGER"), "Debugger attach may be detected."),
        prot("Play Integrity / SafetyNet", ic("IND-INTEGRITY"), "Server-side attestation can gate features on untouched devices."),
        prot("Signature / tamper check", ic("IND-SIGCHECK"), "Repackaged/patched APKs may be rejected; prefer runtime instrumentation over repackaging."),
        prot("FLAG_SECURE screenshot protection", ic("IND-FLAG-SECURE"), "Screenshots/screen recording of sensitive screens may be blocked."),
        prot("Tapjacking protection", ic("IND-TAPJACK"), "Overlay attacks are mitigated on protected views."),
        prot("BiometricPrompt usage", ic("IND-BIOMETRIC"), "Local authentication is present - test whether it is cryptographically enforced."),
        prot("BiometricPrompt bound to CryptoObject", ic("IND-BIO-CRYPTO"), "Binding to a Keystore key makes bypass much harder."),
        prot("Android Keystore usage", ic("IND-KEYSTORE"), "Keys may be hardware-backed; extraction unlikely, but usage can be hooked."),
        prot("WebView usage", ic("IND-WEBVIEW"), "WebViews widen the attack surface; see WebView findings."),
        prot("Reflection usage", ic("IND-REFLECTION"), "Static call graphs may be incomplete; literal reflection targets are listed in the report and checked by the taint graph."),
        prot("JNI native methods", ic("IND-NATIVE-METHOD"), "Native methods bridge Java and .so code; inspect JNI_OnLoad/RegisterNatives and trace with Frida."),
    ];

    // 7. derived findings
    let pr = |n: &str| {
        protections
            .iter()
            .find(|p| p.name == n)
            .map(|p| p.detected)
            .unwrap_or(false)
    };
    if pr("BiometricPrompt usage") && !pr("BiometricPrompt bound to CryptoObject") {
        findings.push(Finding::new("AUTH-BIOMETRIC-NO-CRYPTO", "BiometricPrompt used without a Keystore-bound CryptoObject", "Authentication", Severity::Medium, Confidence::Medium, "CWE-287")
            .at("(app-wide)", None).origin("derived")
            .desc("Biometric success is only an event the app reacts to; if no Keystore key requires user authentication, hooking the callback bypasses it.")
            .fix("Bind secrets to a Keystore key with setUserAuthenticationRequired(true) and pass a CryptoObject to authenticate().")
            .dynamic("Trace BiometricPrompt.AuthenticationCallback with Frida and check whether protected actions need a real auth result."));
        finding_kinds.push(None);
    }
    if stats.code_files > 0
        && !pr("FLAG_SECURE screenshot protection")
        && !app.permissions.is_empty()
    {
        findings.push(
            Finding::new(
                "RES-NO-FLAG-SECURE",
                "No FLAG_SECURE usage found (screens can be captured / appear in recents)",
                "Resilience",
                Severity::Info,
                Confidence::Medium,
                "CWE-200",
            )
            .at("(app-wide)", None)
            .origin("derived")
            .fix("Set FLAG_SECURE on screens showing credentials, tokens or financial data."),
        );
        finding_kinds.push(None);
    }
    if stats.code_files > 30 && stats.obfuscation_ratio < 0.05 {
        findings.push(Finding::new("RES-NO-OBFUSCATION", "Code appears unobfuscated (R8/ProGuard shrinking not evident)", "Resilience", Severity::Info, Confidence::Medium, "CWE-656")
            .at("(app-wide)", None).origin("derived").fix("Enable R8 minify + obfuscation for release builds (raises effort, does not replace server-side checks)."));
        finding_kinds.push(None);
    }
    if !embedded_code.is_empty() {
        findings.push(Finding::new("CODE-EMBEDDED-ARTIFACT", "Packaged code artifact under assets/ or res/raw/ (possible dynamic loading)", "Code Execution", Severity::Medium, Confidence::Medium, "CWE-94")
            .at("(app-wide)", None).origin("derived")
            .desc(format!("Embedded code artifacts found: {}. These are often loaded at runtime with a DexClassLoader/PathClassLoader; verify whether integrity is checked.", embedded_code.iter().take(8).cloned().collect::<Vec<_>>().join(", ")))
            .fix("Load only from app-private files after signature/hash verification; prefer shipping code in the APK.")
            .dynamic("Hook DexClassLoader.$init / ClassLoader.loadClass and confirm whether these assets are actually loaded and from which path."));
        finding_kinds.push(None);
    }

    // 8. exported component -> sink correlation (including transitively called helper files)
    let mut class_files: HashMap<String, String> = HashMap::new();
    for f in files.iter().filter(|f| f.is_code) {
        let rel = f.rel.rsplit_once('.').map(|x| x.0).unwrap_or(&f.rel);
        let key = rel.split_once("sources/").map(|x| x.1).unwrap_or(rel);
        class_files.insert(key.to_string(), f.rel.clone());
        class_files.insert(key.replace('/', "."), f.rel.clone());
    }
    #[derive(Clone)]
    struct Exposure {
        comp: usize,
        note: String,
        strong: bool,
        comp_file: String,
    }
    let mut by_file: HashMap<String, Vec<Exposure>> = HashMap::new();
    for (i, c) in mf
        .components
        .iter()
        .enumerate()
        .filter(|(_, c)| c.exported && c.enabled)
    {
        let base = c
            .name
            .split('$')
            .next()
            .unwrap_or(&c.name)
            .replace('.', "/");
        let dotted = c.name.split('$').next().unwrap_or(&c.name);
        let file = class_files
            .get(&base)
            .or_else(|| class_files.get(dotted))
            .cloned();
        if let Some(file) = file {
            let unprotected = (c.permission.is_none()
                && c.read_permission.is_none()
                && c.write_permission.is_none())
                || c.permission_weak;
            let note = format!(
                "exported {} {}{}",
                c.kind,
                c.name,
                if unprotected {
                    ""
                } else {
                    " (permission-protected)"
                }
            );
            let ex = Exposure {
                comp: i,
                note,
                strong: unprotected,
                comp_file: file.clone(),
            };
            // Direct file plus files reachable through resolved method calls (bounded BFS).
            let mut reach: BTreeSet<String> = BTreeSet::new();
            let mut q: VecDeque<String> = VecDeque::new();
            reach.insert(file.clone());
            q.push_back(file);
            let mut level = 0usize;
            while level < 6 && !q.is_empty() {
                for _ in 0..q.len() {
                    let Some(cur) = q.pop_front() else { break };
                    if let Some(nexts) = taint_out.call_graph.get(&cur) {
                        for n in nexts {
                            if reach.insert(n.clone()) {
                                q.push_back(n.clone());
                            }
                        }
                    }
                }
                level += 1;
            }
            for rf in reach {
                by_file.entry(rf).or_default().push(ex.clone());
            }
        }
    }
    let mut path_acc: BTreeMap<usize, AttackPath> = BTreeMap::new();
    for (i, f) in findings.iter_mut().enumerate() {
        if f.origin != "code" {
            continue;
        }
        let Some(exps) = by_file.get(&f.file) else {
            continue;
        };
        let kind = finding_kinds.get(i).copied().flatten();
        if !matches!(kind, Some(Kind::Sink) | Some(Kind::Weakness)) {
            continue;
        }
        for ex in exps {
            let note = if f.file == ex.comp_file {
                ex.note.clone()
            } else {
                format!("{} via helper {}", ex.note, f.file)
            };
            if !f.exposed_via.contains(&note) {
                f.exposed_via.push(note);
            }
            if kind == Some(Kind::Sink) && ex.strong && f.confidence >= Confidence::Medium {
                let comp = &mf.components[ex.comp];
                let e = path_acc.entry(ex.comp).or_insert_with(|| AttackPath {
                    component: comp.name.clone(),
                    component_kind: comp.kind.clone(),
                    file: ex.comp_file.clone(),
                    permission: comp.permission.clone(),
                    sources: src_ids_by_file
                        .get(&ex.comp_file)
                        .map(|s| s.iter().cloned().collect())
                        .unwrap_or_default(),
                    sinks: vec![],
                    tainted_sinks: 0,
                    helper_files: vec![],
                });
                let sink_label = if f.file == ex.comp_file {
                    format!("{}@L{}", f.id, f.line.unwrap_or(0))
                } else {
                    if !e.helper_files.contains(&f.file) {
                        e.helper_files.push(f.file.clone());
                    }
                    format!("{}@L{} [{}]", f.id, f.line.unwrap_or(0), f.file)
                };
                if !e.sinks.contains(&sink_label) {
                    e.sinks.push(sink_label);
                    if f.tainted_by.is_some() {
                        e.tainted_sinks += 1;
                    }
                }
            }
        }
        if f.tainted_by.is_some()
            && exps.iter().any(|e| e.strong)
            && f.severity < Severity::High
            && kind == Some(Kind::Sink)
        {
            f.severity = f.severity.bump();
        }
    }
    let mut attack_paths: Vec<AttackPath> = path_acc
        .into_values()
        .filter(|p| !p.sinks.is_empty())
        .collect();
    for p in &mut attack_paths {
        p.helper_files.sort();
        p.helper_files.dedup();
    }
    attack_paths.sort_by(|a, b| {
        b.tainted_sinks
            .cmp(&a.tainted_sinks)
            .then(b.sinks.len().cmp(&a.sinks.len()))
            .then(a.component.cmp(&b.component))
    });

    // 9. filter / sort
    findings.retain(|f| {
        f.severity >= cli.min_severity && !cli.ignore.iter().any(|p| f.id.starts_with(p.as_str()))
    });
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(b.confidence.cmp(&a.confidence))
            .then(a.id.cmp(&b.id))
            .then(a.file.cmp(&b.file))
            .then(a.line.cmp(&b.line))
    });

    // 10. network inventory
    let mut hosts: BTreeSet<String> = BTreeSet::new();
    let mut cleartext: BTreeSet<String> = BTreeSet::new();
    let mut firebase: BTreeSet<String> = BTreeSet::new();
    let noise = [
        "schemas.android.com",
        "www.w3.org",
        "schemas.xmlsoap.org",
        "xmlpull.org",
        "www.apache.org",
        "apache.org",
        "java.sun.com",
        "xml.org",
        "ns.adobe.com",
        "developer.android.com",
        "www.example.com",
        "example.com",
        "localhost",
        "tools.android.com",
        "purl.org",
    ];
    for u in &urls {
        let after = u.split_once("://").map(|x| x.1).unwrap_or(u);
        let host = after
            .split(['/', ':', '?', '#'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if host.is_empty() || !host.contains('.') || noise.iter().any(|n| host == *n) {
            continue;
        }
        if host.ends_with(".firebaseio.com") {
            firebase.insert(format!("https://{host}"));
        }
        if u.starts_with("http://") && !host.starts_with("127.") && !host.starts_with("10.0.2.2") {
            cleartext.insert(u.clone());
        }
        hosts.insert(host);
    }

    stats.duration_ms = start.elapsed().as_millis();
    let mut limitations = vec![
        "Static pattern + heuristic taint matching: flows are propagated across Java/Kotlin files through method arguments, return values, field writes/reads and literal reflection targets (Class.forName/getMethod/invoke). Dynamic dispatch, runtime-built class/method names, reflection stored in intermediate variables, native code and dynamic loading still need JADX Find Usage or runtime tracing.".to_string(),
        "Exposure correlation maps exported components to their own source file and transitively to helper files reachable via resolved method calls; dynamic/interface dispatch, inheritance and native callbacks can add more reachable code.".to_string(),
        "Field-based taint uses simple class names, so two classes with the same simple name in different packages can alias; cross-file facts are extracted from Java/Kotlin sources (JADX), not smali-only apktool output.".to_string(),
        "Obfuscated builds hide app class names, but framework API calls (WebView, SQLite, Cipher...) normally stay visible; rely on dynamic tracing for the rest.".to_string(),
        "Manifest facts come from the decompiled manifest; merged-manifest attributes from libraries are included only if present in that file.".to_string(),
        format!("Library packages are {} (use --include-libs to change).", if cli.include_libs { "included" } else { "skipped" }),
        "Secrets are redacted in reports (first/last characters only).".to_string(),
    ];
    if !truncated.is_empty() {
        limitations.push(format!(
            "Per-rule cap ({}) truncated: {}.",
            cli.max_per_rule,
            truncated
                .iter()
                .map(|(k, v)| format!("{k} (+{v})"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    let mut rep = Report {
        tool: "droidsweep".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        generated_utc: report::utc_now(),
        target: cli.target.display().to_string(),
        root: root.display().to_string(),
        app,
        stats,
        components: mf.components,
        deep_links: mf.deep_links,
        findings,
        suppressed_low_confidence: suppressed,
        sources,
        attack_paths,
        taint_flows: taint_out.flows,
        protections,
        hosts: hosts.into_iter().collect(),
        cleartext_urls: cleartext.into_iter().collect(),
        firebase_urls: firebase.into_iter().collect(),
        native_libs: native.into_iter().collect(),
        native_jni: native_jni.into_iter().collect(),
        embedded_code: embedded_code.into_iter().collect(),
        reflection_targets: reflection_targets.into_iter().collect(),
        frameworks: frameworks.into_iter().collect(),
        dynamic_plan: vec![],
        limitations,
    };
    rep.dynamic_plan = dynamic::plan(&rep);

    // 11. outputs
    for fmt in &cli.format {
        match fmt {
            Format::Md => std::fs::write(cli.out.join("report.md"), report::markdown(&rep))?,
            Format::Json => std::fs::write(cli.out.join("report.json"), report::json(&rep))?,
            Format::Sarif => std::fs::write(cli.out.join("report.sarif"), report::sarif(&rep))?,
        }
    }
    if !cli.no_frida {
        std::fs::write(cli.out.join("frida_trace.js"), dynamic::frida_script(&rep))?;
    }
    if !cli.quiet {
        print!(
            "{}",
            report::console(&rep, color, &cli.out.display().to_string(), 15)
        );
    }
    if let Some(th) = cli.fail_on {
        if rep.findings.iter().any(|f| f.severity >= th) {
            return Ok(2);
        }
    }
    Ok(0)
}

fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

fn is_text_manifest(p: &Path) -> bool {
    std::fs::read(p)
        .map(|b| !b.starts_with(&[0x03, 0x00, 0x08, 0x00]))
        .unwrap_or(false)
}

fn find_manifest(root: &Path) -> Option<PathBuf> {
    for c in [
        "resources/AndroidManifest.xml",
        "AndroidManifest.xml",
        "app/src/main/AndroidManifest.xml",
    ] {
        let p = root.join(c);
        if p.is_file() && is_text_manifest(&p) {
            return Some(p);
        }
    }
    WalkDir::new(root)
        .max_depth(5)
        .into_iter()
        .filter_map(|e| e.ok())
        .find(|e| e.file_name() == "AndroidManifest.xml" && is_text_manifest(e.path()))
        .map(|e| e.path().to_path_buf())
}

fn have(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn has_source_code(dir: &Path) -> bool {
    WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .any(|e| {
            e.file_type().is_file()
                && e.path()
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|ext| matches!(ext.to_ascii_lowercase().as_str(), "java" | "kt" | "smali"))
                    .unwrap_or(false)
        })
}

fn output_tail(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let text = if stderr.trim().is_empty() {
        stdout
    } else {
        stderr
    };
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let start = lines.len().saturating_sub(12);
    lines[start..].join("\n  ")
}

fn run_decompiler(
    name: &str,
    mut cmd: Command,
    dir: &Path,
    require_code_for_partial: bool,
) -> std::result::Result<(), String> {
    let output = cmd
        .output()
        .map_err(|e| format!("failed to start {name}: {e}"))?;
    let manifest = find_manifest(dir).is_some();
    if output.status.success() && manifest {
        return Ok(());
    }
    if output.status.success() && !manifest {
        return Err(format!(
            "{name} completed but produced no readable AndroidManifest.xml"
        ));
    }
    // Some large APKs make JADX exit non-zero after emitting useful sources.
    // Keep that partial output when a manifest and code are present; otherwise
    // treat the run as failed so the caller can fall back to apktool.
    if manifest && (!require_code_for_partial || has_source_code(dir)) {
        eprintln!(
            "[!] {name} exited with {} but produced usable partial output; continuing",
            output.status
        );
        return Ok(());
    }
    let tail = output_tail(&output);
    if tail.is_empty() {
        Err(format!(
            "{name} failed ({}) without producing AndroidManifest.xml",
            output.status
        ))
    } else {
        Err(format!(
            "{name} failed ({}) without producing AndroidManifest.xml:\n  {tail}",
            output.status
        ))
    }
}

fn try_jadx(apk: &Path, dir: &Path) -> std::result::Result<(), String> {
    let mut cmd = Command::new("jadx");
    cmd.arg("-d").arg(dir).arg(apk);
    run_decompiler("jadx", cmd, dir, true)
}

fn try_apktool(apk: &Path, dir: &Path) -> std::result::Result<(), String> {
    let mut cmd = Command::new("apktool");
    cmd.args(["d", "-f", "-o"]).arg(dir).arg(apk);
    run_decompiler("apktool", cmd, dir, false)
}

fn decompile(apk: &Path, out: &Path, which: Decompiler) -> Result<PathBuf> {
    // The Debian/Homebrew wrapper scripts for jadx and apktool `cd` into their
    // install directory before launching Java, so relative arguments would be
    // resolved there.  Always hand the tools absolute paths.
    let apk = std::fs::canonicalize(apk)
        .with_context(|| format!("cannot resolve APK path '{}'", apk.display()))?;
    let out_abs = std::fs::canonicalize(out)
        .with_context(|| format!("cannot resolve output directory '{}'", out.display()))?;
    let dir = out_abs.join("decompiled");
    let _ = std::fs::remove_dir_all(&dir);

    let mut errors: Vec<String> = Vec::new();
    let mut jadx_available = false;
    if which != Decompiler::Apktool {
        jadx_available = have("jadx");
        if jadx_available {
            eprintln!("[*] decompiling with jadx -> {}", dir.display());
            match try_jadx(&apk, &dir) {
                Ok(()) => return Ok(dir),
                Err(e) => {
                    eprintln!("[!] jadx failed: {e}");
                    errors.push(e);
                    let _ = std::fs::remove_dir_all(&dir);
                }
            }
        } else {
            errors.push("jadx not found on PATH".to_string());
        }
    }

    if have("apktool") {
        if jadx_available || which == Decompiler::Apktool {
            eprintln!("[*] decompiling with apktool -> {}", dir.display());
        } else {
            eprintln!(
                "[*] jadx unavailable; decompiling with apktool -> {}",
                dir.display()
            );
        }
        match try_apktool(&apk, &dir) {
            Ok(()) => return Ok(dir),
            Err(e) => {
                eprintln!("[!] apktool failed: {e}");
                errors.push(e);
            }
        }
    } else {
        errors.push("apktool not found on PATH".to_string());
    }

    let details = if errors.is_empty() {
        String::new()
    } else {
        format!(": {}", errors.join("; "))
    };
    bail!(
        "could not decompile '{}' (install jadx or apktool, or pass an already-decompiled directory){}",
        apk.display(),
        details
    )
}
