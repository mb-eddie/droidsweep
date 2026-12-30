//! Output renderers: console summary, Markdown, JSON, SARIF 2.1.0.

use crate::model::*;
use serde_json::json;
use std::collections::BTreeMap;
use std::fmt::Write;

pub fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn counts(r: &Report) -> BTreeMap<Severity, usize> {
    let mut m = BTreeMap::new();
    for f in &r.findings {
        *m.entry(f.severity).or_insert(0) += 1;
    }
    m
}

fn esc(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

fn loc(f: &Finding) -> String {
    match f.line {
        Some(l) => format!("{}:{}", f.file, l),
        None => f.file.clone(),
    }
}

pub fn console(r: &Report, color: bool, out_dir: &str, top: usize) -> String {
    let c = |code: &str, s: &str| {
        if color {
            format!("{code}{s}\x1b[0m")
        } else {
            s.to_string()
        }
    };
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{}",
        c(
            "\x1b[1m",
            &format!("droidsweep {} - {}", r.version, r.app.package)
        )
    );
    let _ = writeln!(
        o,
        "  v{} | minSdk {} | targetSdk {} | {} files, {} lines, {} rules, {} ms",
        r.app.version_name.clone().unwrap_or("?".into()),
        r.app.min_sdk.map(|v| v.to_string()).unwrap_or("?".into()),
        r.app
            .target_sdk
            .map(|v| v.to_string())
            .unwrap_or("?".into()),
        r.stats.files_scanned,
        r.stats.lines_scanned,
        r.stats.rules_loaded,
        r.stats.duration_ms
    );
    let cm = counts(r);
    let _ = write!(o, "\n  Findings: ");
    for s in Severity::DESC {
        let _ = write!(
            o,
            "{}  ",
            c(
                s.ansi(),
                &format!("{} {}", s.label(), cm.get(&s).copied().unwrap_or(0))
            )
        );
    }
    let exported = r
        .components
        .iter()
        .filter(|x| x.exported && x.enabled)
        .count();
    let _ = writeln!(
        o,
        "\n  Attack surface: {} exported components, {} deep links, {} attack paths",
        exported,
        r.deep_links.len(),
        r.attack_paths.len()
    );
    if !r.taint_flows.is_empty() {
        let cross = r.taint_flows.iter().filter(|f| f.cross_file).count();
        let _ = writeln!(
            o,
            "  Taint flows: {} total, {} cross-file",
            r.taint_flows.len(),
            cross
        );
    }
    let det: Vec<String> = r
        .protections
        .iter()
        .filter(|p| p.detected)
        .map(|p| p.name.clone())
        .collect();
    let _ = writeln!(
        o,
        "  Protections seen: {}",
        if det.is_empty() {
            "none".into()
        } else {
            det.join(", ")
        }
    );
    let _ = writeln!(o, "\n  Top findings:");
    for f in r
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::Low)
        .take(top)
    {
        let tag = format!("{:<8}", f.severity.label());
        let _ = writeln!(
            o,
            "   {} {} {}",
            c(f.severity.ansi(), &tag),
            f.title,
            c("\x1b[2m", &format!("({})", loc(f)))
        );
    }
    if !r.attack_paths.is_empty() {
        let _ = writeln!(
            o,
            "\n  Attack paths (exported component -> dangerous sink):"
        );
        for p in r.attack_paths.iter().take(6) {
            let _ = writeln!(
                o,
                "   - {} {} [{} tainted sink(s)]: {}",
                p.component_kind,
                p.component,
                p.tainted_sinks,
                p.sinks
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    let _ = writeln!(o, "\n  Next steps (dynamic analysis):");
    for (i, s) in r.dynamic_plan.iter().take(6).enumerate() {
        let _ = writeln!(o, "   {}. {}", i + 1, s.title);
    }
    let _ = writeln!(
        o,
        "\n  Reports written to {out_dir}/ (report.md has full detail and commands)"
    );
    o
}

pub fn markdown(r: &Report) -> String {
    let mut o = String::new();
    let cm = counts(r);
    let _ = writeln!(o, "# Android static analysis report: `{}`\n", r.app.package);
    let _ = writeln!(
        o,
        "_Generated by {} {} on {}. Target: `{}`_\n",
        r.tool, r.version, r.generated_utc, r.target
    );
    let _ = writeln!(o, "> Findings are **leads for triage, not confirmed vulnerabilities**. Confidence reflects how strongly the static evidence supports the issue. Use only on apps you own or are authorised to test.\n");

    let _ = writeln!(o, "## Executive summary\n");
    let _ = writeln!(o, "| Severity | Count |\n|---|---|");
    for s in Severity::DESC {
        let _ = writeln!(
            o,
            "| {} | {} |",
            s.label(),
            cm.get(&s).copied().unwrap_or(0)
        );
    }
    let _ = writeln!(o, "\n- **Version:** {} (code {}) | **minSdk:** {} | **targetSdk:** {} | **debuggable:** {} | **allowBackup:** {}",
        r.app.version_name.clone().unwrap_or("?".into()), r.app.version_code.clone().unwrap_or("?".into()),
        r.app.min_sdk.map(|v| v.to_string()).unwrap_or("?".into()), r.app.target_sdk.map(|v| v.to_string()).unwrap_or("?".into()),
        r.app.debuggable, r.app.allow_backup.map(|b| b.to_string()).unwrap_or("default (true)".into()));
    let _ = writeln!(o, "- **Scanned:** {} files ({} code), {} lines, {} rules, {} ms; skipped {} library files, {} oversized files",
        r.stats.files_scanned, r.stats.code_files, r.stats.lines_scanned, r.stats.rules_loaded, r.stats.duration_ms, r.stats.files_skipped_library, r.stats.files_skipped_large);
    if r.suppressed_low_confidence > 0 {
        let _ = writeln!(
            o,
            "- {} low-confidence matches hidden (use `--min-confidence low` to show).",
            r.suppressed_low_confidence
        );
    }
    let top: Vec<&Finding> = r
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::Medium)
        .take(10)
        .collect();
    if !top.is_empty() {
        let _ = writeln!(o, "\n### Top issues to look at first\n");
        for (i, f) in top.iter().enumerate() {
            let _ = writeln!(
                o,
                "{}. **[{}]** {} - `{}` ({} confidence)",
                i + 1,
                f.severity.label(),
                f.title,
                loc(f),
                f.confidence.label()
            );
        }
    }
    if !r.attack_paths.is_empty() {
        let _ = writeln!(
            o,
            "\n### Attack paths (external entry point -> dangerous sink)\n"
        );
        let _ = writeln!(o, "| Component | Kind | Permission | Inputs seen | Sinks (tainted) | Helper files |\n|---|---|---|---|---|---|");
        for p in &r.attack_paths {
            let _ = writeln!(
                o,
                "| `{}` | {} | {} | {} | {} ({}) | {} |",
                esc(&p.component),
                p.component_kind,
                p.permission.clone().unwrap_or("none".into()),
                esc(&p.sources.join(", ")),
                esc(&p
                    .sinks
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")),
                p.tainted_sinks,
                esc(&p
                    .helper_files
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "))
            );
        }
    }
    if !r.taint_flows.is_empty() {
        let cross = r.taint_flows.iter().filter(|f| f.cross_file).count();
        let _ = writeln!(
            o,
            "\n### Taint flows (source -> sink): {} total, {} cross-file\n",
            r.taint_flows.len(),
            cross
        );
        let _ = writeln!(
            o,
            "| Cross-file | Confidence | Source | Sink | Propagation path |\n|---|---|---|---|---|"
        );
        for f in r.taint_flows.iter().take(60) {
            let path = if f.path.is_empty() {
                "-".to_string()
            } else {
                f.path.join(" -> ")
            };
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} |",
                if f.cross_file { "**yes**" } else { "no" },
                f.confidence.label(),
                esc(&f.source),
                esc(&f.sink),
                esc(&path)
            );
        }
        if r.taint_flows.len() > 60 {
            let _ = writeln!(
                o,
                "\n_... {} more flows in report.json_",
                r.taint_flows.len() - 60
            );
        }
    }

    let _ = writeln!(o, "\n## 1. Manifest & attack surface\n");
    let _ = writeln!(
        o,
        "**Permissions ({}):** {}\n",
        r.app.permissions.len(),
        r.app
            .permissions
            .iter()
            .map(|p| format!("`{}`", p.rsplit('.').next().unwrap_or(p)))
            .collect::<Vec<_>>()
            .join(", ")
    );
    if !r.app.custom_permissions.is_empty() {
        let _ = writeln!(
            o,
            "**Custom permissions:** {}\n",
            r.app
                .custom_permissions
                .iter()
                .map(|(n, l)| format!("`{n}` ({l})"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let _ = writeln!(
        o,
        "| Kind | Component | Exported | Permission | Notes |\n|---|---|---|---|---|"
    );
    for c in &r.components {
        let mut notes = vec![];
        if c.launcher {
            notes.push("launcher".to_string());
        }
        if c.exported_explicit.is_none() && c.has_intent_filter {
            notes.push("implicit export".into());
        }
        if c.permission_weak {
            notes.push("weak permission".into());
        }
        if c.grant_uri_permissions {
            notes.push("grantUriPermissions".into());
        }
        if !c.authorities.is_empty() {
            notes.push(format!("authorities: {}", c.authorities.join(";")));
        }
        if !c.enabled {
            notes.push("disabled".into());
        }
        let perm = c
            .permission
            .clone()
            .or(c.read_permission.clone())
            .or(c.write_permission.clone())
            .unwrap_or("-".into());
        let _ = writeln!(
            o,
            "| {} | `{}` | {} | {} | {} |",
            c.kind,
            esc(&c.name),
            if c.exported { "**yes**" } else { "no" },
            esc(&perm),
            esc(&notes.join("; "))
        );
    }
    if !r.deep_links.is_empty() {
        let _ = writeln!(
            o,
            "\n**Deep links:**\n\n| URL | Component | Browsable | autoVerify |\n|---|---|---|---|"
        );
        for d in &r.deep_links {
            let _ = writeln!(
                o,
                "| `{}` | `{}` | {} | {} |",
                esc(&d.url),
                esc(&d.component),
                d.browsable,
                d.auto_verify
            );
        }
    }

    let _ = writeln!(o, "\n## 2. Findings\n");
    for s in Severity::DESC {
        let list: Vec<&Finding> = r.findings.iter().filter(|f| f.severity == s).collect();
        if list.is_empty() {
            continue;
        }
        let _ = writeln!(o, "### {} ({})\n", s.label(), list.len());
        if s == Severity::Info {
            let _ = writeln!(o, "| ID | Title | Location |\n|---|---|---|");
            for f in &list {
                let _ = writeln!(o, "| {} | {} | `{}` |", f.id, esc(&f.title), esc(&loc(f)));
            }
            let _ = writeln!(o);
            continue;
        }
        for f in list {
            let _ = writeln!(o, "#### {} - {}\n", f.id, f.title);
            let _ = writeln!(
                o,
                "- **Location:** `{}`  |  **Confidence:** {}  |  **{}**  |  **{}**",
                loc(f),
                f.confidence.label(),
                f.cwe,
                f.masvs
            );
            if let Some(t) = &f.tainted_by {
                let _ = writeln!(o, "- **Data flow (heuristic):** tainted via `{}`", t);
            }
            if f.sanitizer_nearby {
                let _ = writeln!(o, "- **Note:** a validation/sanitiser pattern appears nearby; confidence reduced. Verify it covers this path.");
            }
            if !f.exposed_via.is_empty() {
                let _ = writeln!(
                    o,
                    "- **Reachable from outside via:** {}",
                    f.exposed_via.join("; ")
                );
            }
            if let Some(sn) = &f.snippet {
                let _ = writeln!(o, "\n```\n{}\n```", sn);
            }
            if !f.description.is_empty() {
                let _ = writeln!(o, "\n{}", f.description);
            }
            if !f.remediation.is_empty() {
                let _ = writeln!(o, "\n**Fix:** {}", f.remediation);
            }
            if !f.dynamic_hint.is_empty() {
                let _ = writeln!(
                    o,
                    "\n**Verify dynamically:** `{}`",
                    f.dynamic_hint.replace('`', "'")
                );
            }
            let _ = writeln!(o);
        }
    }

    let _ = writeln!(o, "## 3. External input inventory (sources)\n");
    let _ = writeln!(o, "| Source type | Occurrences |\n|---|---|");
    for (k, v) in &r.sources.counts {
        let _ = writeln!(o, "| {} | {} |", esc(k), v);
    }
    if !r.sources.intent_extra_keys.is_empty() {
        let _ = writeln!(
            o,
            "\n**Intent extra keys by file** (parameters to fuzz/probe):\n"
        );
        for (f, ks) in r.sources.intent_extra_keys.iter().take(60) {
            let _ = writeln!(
                o,
                "- `{}`: {}",
                f,
                ks.iter()
                    .map(|k| format!("`{k}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    if !r.sources.query_params.is_empty() {
        let _ = writeln!(o, "\n**URI query parameters by file:**\n");
        for (f, ks) in r.sources.query_params.iter().take(60) {
            let _ = writeln!(
                o,
                "- `{}`: {}",
                f,
                ks.iter()
                    .map(|k| format!("`{k}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }

    let _ = writeln!(o, "\n## 4. Protections & hardening observed\n");
    let _ = writeln!(
        o,
        "| Control | Status | Evidence | Why it matters for dynamic testing |\n|---|---|---|---|"
    );
    for p in &r.protections {
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} |",
            p.name,
            if p.detected {
                "detected"
            } else {
                "not detected"
            },
            p.evidence,
            esc(&p.implication)
        );
    }
    if !r.frameworks.is_empty() {
        let _ = writeln!(o, "\n**Frameworks:** {}", r.frameworks.join(", "));
    }
    if !r.native_libs.is_empty() {
        let _ = writeln!(o, "\n**Native libraries:** {}", r.native_libs.join(", "));
    }
    if !r.native_jni.is_empty() {
        let _ = writeln!(
            o,
            "\n**Native JNI entry points:** {}",
            r.native_jni.join("; ")
        );
    }
    if !r.embedded_code.is_empty() {
        let _ = writeln!(
            o,
            "\n**Embedded code artifacts (assets/res/raw):** {}",
            r.embedded_code.join(", ")
        );
    }
    if !r.reflection_targets.is_empty() {
        let _ = writeln!(
            o,
            "\n**Literal reflection / class-loading targets:** {}",
            r.reflection_targets.join(", ")
        );
    }
    let _ = writeln!(
        o,
        "\n**Obfuscation estimate:** {:.0}% of app classes use short/obfuscated names.",
        r.stats.obfuscation_ratio * 100.0
    );

    let _ = writeln!(o, "\n## 5. Network inventory\n");
    let _ = writeln!(
        o,
        "**Hosts referenced ({}):** {}\n",
        r.hosts.len(),
        r.hosts
            .iter()
            .take(120)
            .map(|h| format!("`{h}`"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    if !r.cleartext_urls.is_empty() {
        let _ = writeln!(o, "**Cleartext (http://) URLs:**\n");
        for u in r.cleartext_urls.iter().take(60) {
            let _ = writeln!(o, "- `{}`", u);
        }
    }
    if !r.firebase_urls.is_empty() {
        let _ = writeln!(
            o,
            "\n**Firebase endpoints:** {}",
            r.firebase_urls
                .iter()
                .map(|u| format!("`{u}`"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    let _ = writeln!(o, "\n## 6. Next steps: dynamic analysis plan\n");
    let _ = writeln!(o, "Ordered by priority. Commands use placeholders where inputs are unknown; `frida_trace.js` is generated next to this report.\n");
    for (i, s) in r.dynamic_plan.iter().enumerate() {
        let _ = writeln!(o, "### {}. {}\n", i + 1, s.title);
        let _ = writeln!(o, "{}\n", s.why);
        if !s.tools.is_empty() {
            let _ = writeln!(o, "_Tools:_ {}\n", s.tools.join(", "));
        }
        if !s.commands.is_empty() {
            let _ = writeln!(o, "```bash\n{}\n```", s.commands.join("\n"));
        }
        if !s.related.is_empty() {
            let _ = writeln!(o, "_Related findings:_ {}\n", s.related.join(", "));
        }
    }

    let _ = writeln!(o, "## 7. Manual triage workflow (JADX)\n");
    let _ = writeln!(o, "1. Start with the attack-path table and the taint-flow table: open each component's file, locate the source (intent extra / URI / provider arg).\n2. Droidsweep already follows simple cross-file calls, return values, fields and literal reflection targets. In JADX use **Find Usage** (X) when the report shows reflection with computed names, interface/dynamic dispatch, callbacks or native bridges.\n3. For each sink finding use **Find Usage** backward on the argument; if both traces meet, mark as candidate.\n4. Look for allow-lists, `getCanonicalPath`, parameterised queries, host checks between source and sink; if present and correct, record as false positive with the reason.\n5. Promote confirmed candidates to the dynamic plan above.\n");

    let _ = writeln!(o, "## 8. Methodology & limitations\n");
    for l in &r.limitations {
        let _ = writeln!(o, "- {}", l);
    }
    o
}

pub fn json(r: &Report) -> String {
    serde_json::to_string_pretty(r).unwrap_or_default()
}

pub fn sarif(r: &Report) -> String {
    let mut seen: BTreeMap<String, &Finding> = BTreeMap::new();
    for f in &r.findings {
        seen.entry(f.id.clone()).or_insert(f);
    }
    let rules: Vec<_> = seen.values().map(|f| json!({
        "id": f.id,
        "name": f.id,
        "shortDescription": {"text": f.title},
        "fullDescription": {"text": if f.description.is_empty() { f.title.clone() } else { f.description.clone() }},
        "help": {"text": f.remediation},
        "properties": {"cwe": f.cwe, "masvs": f.masvs, "category": f.category}
    })).collect();
    let results: Vec<_> = r.findings.iter().map(|f| {
        let mut region = serde_json::Map::new();
        if let Some(l) = f.line { region.insert("startLine".into(), json!(l)); }
        json!({
            "ruleId": f.id,
            "level": f.severity.sarif_level(),
            "message": {"text": format!("{} [confidence: {}]", f.title, f.confidence.label())},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file}, "region": region}}],
            "properties": {"severity": f.severity.label(), "confidence": f.confidence.label(), "tainted_by": f.tainted_by, "exposed_via": f.exposed_via}
        })
    }).collect();
    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": r.tool, "version": r.version, "rules": rules}}, "results": results}]
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}
