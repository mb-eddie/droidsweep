//! Parallel file scanner: whole-file regex matching, light intra-file taint heuristics
//! (source -> variable -> sink), sanitiser detection and confidence scoring.

use crate::model::Confidence;
use crate::rules::{Kind, Rule, Scope};
use crate::taint::{
    field_sym, local_sym, return_sym, split_top_level, strip_generics, CallFact, EdgeFact,
    FileFacts, MethodDef, ParamDef, SeedFact, SinkFact,
};
use regex::{Regex, RegexBuilder};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

pub struct CRule {
    pub r: Rule,
    pub re: Regex,
    pub excl: Option<Regex>,
    pub san: Vec<Regex>,
}

pub struct Engine {
    pub rules: Vec<CRule>,
    source_idx: Vec<usize>,
    assign: Regex,
    assign_kt: Regex,
    params: Regex,
    url: Regex,
    placeholder: Regex,
    keylike: Regex,
}

#[derive(Debug, Clone)]
pub struct Hit {
    pub rule: usize,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    pub cap: Option<String>,
    pub tainted_by: Option<String>,
    pub sanitizer: bool,
    pub confidence: Confidence,
}

#[derive(Default)]
pub struct FileResult {
    pub rel: String,
    pub hits: Vec<Hit>,
    pub urls: Vec<String>,
    pub loc: usize,
    pub facts: Option<FileFacts>,
}

struct SrcOcc<'a> {
    line: usize,
    rule_id: &'a str,
    param_taint: bool,
}

struct SinkOcc {
    line: usize,
    hit_index: usize,
    rule_id: String,
    inline_source: Option<String>,
}

fn build(p: &str) -> Regex {
    RegexBuilder::new(p)
        .size_limit(64 << 20)
        .build()
        .unwrap_or_else(|e| panic!("bad regex {p}: {e}"))
}

impl Engine {
    pub fn new(rules: Vec<Rule>) -> Self {
        let mut crules = Vec::new();
        for r in rules {
            let re = build(r.pattern);
            let excl = r.exclude.map(build);
            let san = r.sanitizers.iter().map(|s| build(s)).collect();
            crules.push(CRule { r, re, excl, san });
        }
        let source_idx = crules
            .iter()
            .enumerate()
            .filter(|(_, c)| c.r.kind == Kind::Source && c.r.inline_seed && !c.r.param_taint)
            .map(|(i, _)| i)
            .collect();
        Engine {
            rules: crules,
            source_idx,
            assign: build(r"^\s*(?:final\s+)?(?:[\w.$<>\[\],?]+\s+)?([A-Za-z_]\w*)\s*=[^=]"),
            assign_kt: build(r"^\s*(?:val|var)\s+([A-Za-z_]\w*)"),
            params: build(r"\(([^()]*)\)"),
            url: build(r#"https?://[A-Za-z0-9][A-Za-z0-9.\-]*(?::\d+)?[^\s"'<>\\)\],;]*"#),
            placeholder: build(
                r"(?i)^(?:your|example|test|dummy|placeholder|changeme|change_me|xxxx|\*+|null|none|true|false|default|sample|insert|enter|todo|secret$|password$|token$)",
            ),
            keylike: build(r"^[a-z0-9]+(?:[_.\-][a-z0-9]+)+$"),
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn scan_file(
        &self,
        abs: &Path,
        rel: &str,
        is_code: bool,
        per_rule_cap: usize,
    ) -> Option<FileResult> {
        let bytes = fs::read(abs).ok()?;
        if bytes[..bytes.len().min(8192)].contains(&0) {
            return None;
        }
        let content = String::from_utf8_lossy(&bytes);
        let content: &str = &content;

        let mut starts: Vec<usize> = vec![0];
        for (i, b) in content.bytes().enumerate() {
            if b == b'\n' {
                starts.push(i + 1);
            }
        }
        let line_of = |off: usize| starts.partition_point(|&s| s <= off);
        let line_text = |ln: usize| -> &str {
            if ln == 0 || ln > starts.len() {
                return "";
            }
            let s = starts[ln - 1];
            let e = starts.get(ln).copied().unwrap_or(content.len());
            content[s..e].trim_end_matches(['\n', '\r'])
        };

        let mut res = FileResult {
            rel: rel.to_string(),
            loc: starts.len(),
            ..Default::default()
        };
        if content.contains("http") {
            for m in self.url.find_iter(content).take(400) {
                res.urls.push(m.as_str().to_string());
            }
        }

        struct Raw {
            idx: usize,
            start: usize,
            end: usize,
            line: usize,
            cap: Option<String>,
        }
        let mut raws: Vec<Raw> = Vec::new();
        for idx in 0..self.rules.len() {
            let c = &self.rules[idx];
            if c.r.scope == Scope::Code && !is_code {
                continue;
            }
            if !c.re.is_match(content) {
                continue;
            }
            let mut n = 0usize;
            if c.r.capture.is_some() {
                for caps in c.re.captures_iter(content) {
                    let m = caps.get(0).unwrap();
                    let cap =
                        c.r.capture
                            .and_then(|g| caps.get(g))
                            .map(|x| x.as_str().to_string());
                    raws.push(Raw {
                        idx,
                        start: m.start(),
                        end: m.end(),
                        line: line_of(m.start()),
                        cap,
                    });
                    n += 1;
                    if n >= per_rule_cap * 4 {
                        break;
                    }
                }
            } else {
                for m in c.re.find_iter(content) {
                    raws.push(Raw {
                        idx,
                        start: m.start(),
                        end: m.end(),
                        line: line_of(m.start()),
                        cap: None,
                    });
                    n += 1;
                    if n >= per_rule_cap * 4 {
                        break;
                    }
                }
            }
        }
        if raws.is_empty() {
            // Even a file with no rule matches can be a helper in a cross-file
            // flow (field store, return value, call-graph hop), so still extract facts.
            if is_code {
                res.facts = Some(extract_facts(rel, content, &starts, &[], &[], &[]));
            }
            return Some(res);
        }

        raws.retain(|r| {
            let c = &self.rules[r.idx];
            let lt = line_text(r.line).trim_start();
            if is_code
                && c.r.kind != Kind::Secret
                && (lt.starts_with("//") || lt.starts_with('*') || lt.starts_with("/*"))
            {
                return false;
            }
            if let Some(ex) = &c.excl {
                if ex.is_match(&content[r.start..r.end]) {
                    return false;
                }
            }
            if c.r.id == "CRYPTO-PBKDF-ITER" {
                return r
                    .cap
                    .as_deref()
                    .and_then(|v| v.parse::<u32>().ok())
                    .map(|v| v < 10000)
                    .unwrap_or(false);
            }
            if c.r.kind == Kind::Secret && c.r.capture.is_some() {
                let Some(v) = r.cap.as_deref() else {
                    return false;
                };
                if self.placeholder.is_match(v) || self.keylike.is_match(v) || v.contains("${") {
                    return false;
                }
                if let Some(min) = c.r.min_entropy {
                    if shannon(v) < min {
                        return false;
                    }
                }
            }
            true
        });

        // ---- taint seeds
        let source_occs: Vec<SrcOcc> = raws
            .iter()
            .filter_map(|r| {
                let c = &self.rules[r.idx];
                (c.r.kind == Kind::Source).then_some(SrcOcc {
                    line: r.line,
                    rule_id: c.r.id,
                    param_taint: c.r.param_taint,
                })
            })
            .collect();
        let inline_sources: Vec<(&str, &Regex)> = self
            .source_idx
            .iter()
            .map(|&i| (self.rules[i].r.id, &self.rules[i].re))
            .collect();
        let has_taint_sink = raws.iter().any(|r| self.rules[r.idx].r.taint);
        let mut tainted: BTreeMap<String, String> = BTreeMap::new();
        let source_lines: HashSet<usize> = raws
            .iter()
            .filter(|r| self.rules[r.idx].r.kind == Kind::Source)
            .map(|r| r.line)
            .collect();
        let any_source = !source_lines.is_empty();
        if has_taint_sink && any_source {
            for r in raws
                .iter()
                .filter(|r| self.rules[r.idx].r.kind == Kind::Source)
            {
                let c = &self.rules[r.idx];
                let tag = format!("{} @L{}", c.r.id, r.line);
                if c.r.param_taint {
                    let text = if c.r.id == "SRC-JSBRIDGE" {
                        line_text(r.line + 1)
                    } else {
                        line_text(r.line)
                    };
                    if let Some(p) = self.params.captures(text) {
                        for piece in p[1].split(',') {
                            let piece = piece.trim();
                            let name = if let Some((l, _)) = piece.split_once(':') {
                                l.trim().rsplit(' ').next().unwrap_or("").to_string()
                            } else {
                                piece.rsplit(' ').next().unwrap_or("").to_string()
                            };
                            if !name.is_empty()
                                && name != "context"
                                && name != "Context"
                                && name.chars().all(|ch| ch.is_alphanumeric() || ch == '_')
                            {
                                tainted.entry(name).or_insert_with(|| tag.clone());
                            }
                        }
                    }
                } else if let Some(v) = self.assigned(line_text(r.line)) {
                    tainted.entry(v).or_insert(tag);
                }
            }
            for _ in 0..2 {
                for ln in 1..=starts.len() {
                    let t = line_text(ln);
                    if !t.contains('=') {
                        continue;
                    }
                    if let Some(lhs) = self.assigned(t) {
                        if tainted.contains_key(&lhs) {
                            continue;
                        }
                        let rhs = t.split_once('=').map(|x| x.1).unwrap_or("");
                        if let Some((v, tag)) = tainted.iter().find(|(v, _)| contains_word(rhs, v))
                        {
                            let via = format!("{} -> {} (L{})", tag, v, ln);
                            tainted.insert(lhs, via);
                        }
                    }
                }
            }
        }

        // ---- build hits
        let mut counts: HashMap<usize, usize> = HashMap::new();
        let mut sink_occs: Vec<SinkOcc> = Vec::new();
        for r in &raws {
            let c = &self.rules[r.idx];
            let n = counts.entry(r.idx).or_insert(0);
            *n += 1;
            if *n > per_rule_cap && c.r.kind != Kind::Source && c.r.kind != Kind::Indicator {
                continue;
            }
            let span = &content[r.start..r.end];
            let ltxt = line_text(r.line);
            let mut tainted_by: Option<String> = None;
            let mut conf = match c.r.kind {
                Kind::Weakness => Confidence::High,
                Kind::Secret => {
                    if c.r.capture.is_some() {
                        Confidence::Medium
                    } else {
                        Confidence::High
                    }
                }
                _ => Confidence::Medium,
            };
            if c.r.taint {
                for &si in &self.source_idx {
                    if si != r.idx
                        && (self.rules[si].re.is_match(span) || self.rules[si].re.is_match(ltxt))
                    {
                        tainted_by = Some(format!("{} (inline)", self.rules[si].r.id));
                        break;
                    }
                }
                if tainted_by.is_none() {
                    for (v, tag) in &tainted {
                        if contains_word(span, v) || contains_word(ltxt, v) {
                            tainted_by = Some(format!("{v} <= {tag}"));
                            break;
                        }
                    }
                }
                conf = if tainted_by.is_some() {
                    Confidence::High
                } else if c.r.broad {
                    Confidence::Low
                } else if any_source {
                    Confidence::Medium
                } else {
                    Confidence::Low
                };
            }
            let mut sanitizer = false;
            if !c.san.is_empty() {
                let lo = r.line.saturating_sub(3).max(1);
                let hi = (r.line + 2).min(starts.len());
                let window: String = (lo..=hi).map(line_text).collect::<Vec<_>>().join("\n");
                sanitizer = c.san.iter().any(|s| s.is_match(&window));
                if sanitizer {
                    conf = conf.down();
                }
            }
            let snippet: String = ltxt.trim().chars().take(200).collect();
            let cap = match (&r.cap, c.r.kind) {
                (Some(v), Kind::Secret) => Some(redact(v)),
                (v, _) => v.clone(),
            };
            let snippet = if c.r.kind == Kind::Secret {
                redact_line(&snippet, r.cap.as_deref().or(Some(span)))
            } else {
                snippet
            };
            if c.r.taint {
                let inline_source = tainted_by
                    .as_ref()
                    .filter(|t| t.trim_end().ends_with("(inline)"))
                    .cloned();
                sink_occs.push(SinkOcc {
                    line: r.line,
                    hit_index: res.hits.len(),
                    rule_id: c.r.id.to_string(),
                    inline_source,
                });
            }
            res.hits.push(Hit {
                rule: r.idx,
                file: rel.to_string(),
                line: r.line,
                snippet,
                cap,
                tainted_by,
                sanitizer,
                confidence: conf,
            });
        }
        if is_code {
            res.facts = Some(extract_facts(
                rel,
                content,
                &starts,
                &source_occs,
                &sink_occs,
                &inline_sources,
            ));
        }
        Some(res)
    }

    fn assigned(&self, line: &str) -> Option<String> {
        if let Some(c) = self.assign_kt.captures(line) {
            return Some(c[1].to_string());
        }
        self.assign
            .captures(line)
            .map(|c| c[1].to_string())
            .filter(|v| {
                !matches!(
                    v.as_str(),
                    "return" | "if" | "else" | "while" | "for" | "new" | "this"
                )
            })
    }
}

// ---------------------------------------------------------------------------
// Extraction of lightweight per-file taint facts (used by crate::taint).
// ---------------------------------------------------------------------------

fn static_re<'a>(cell: &'a OnceLock<Regex>, pat: &str) -> &'a Regex {
    cell.get_or_init(|| Regex::new(pat).expect("bad internal regex"))
}

fn line_of_off(starts: &[usize], off: usize) -> usize {
    starts.partition_point(|&s| s <= off)
}

fn line_text_for<'a>(content: &'a str, starts: &[usize], ln: usize) -> &'a str {
    if ln == 0 || ln > starts.len() {
        return "";
    }
    let s = starts[ln - 1];
    let e = starts.get(ln).copied().unwrap_or(content.len());
    content[s..e].trim_end_matches(['\n', '\r'])
}

fn derive_class(rel: &str, content: &str) -> String {
    static RE_PKG: OnceLock<Regex> = OnceLock::new();
    let pkg = static_re(&RE_PKG, r"(?m)^\s*package\s+([A-Za-z_][\w.]*)")
        .captures(content)
        .map(|c| c[1].to_string());
    let no_ext = rel
        .rsplit_once('.')
        .map(|x| x.0)
        .unwrap_or(rel)
        .replace('\\', "/");
    let mut path_class: Option<String> = None;
    for marker in [
        "sources/",
        "src/main/java/",
        "src/main/kotlin/",
        "kotlin/",
        "java/",
        "smali/",
    ] {
        if let Some(pos) = no_ext.find(marker) {
            let rest = &no_ext[pos + marker.len()..];
            if !rest.is_empty() {
                path_class = Some(rest.replace('/', "."));
                break;
            }
        }
    }
    let mut class = match path_class {
        Some(c) => c,
        None => {
            let stem = no_ext.rsplit('/').next().unwrap_or(&no_ext).to_string();
            match &pkg {
                Some(p) => format!("{p}.{stem}"),
                None => stem,
            }
        }
    };
    if let Some(p) = pkg {
        if !class.contains('.') {
            class = format!("{p}.{class}");
        } else if !class.starts_with(&format!("{p}.")) {
            // Path-derived name without a package prefix (e.g. custom layout).
            if !class.contains('.') || class.matches('.').count() == 1 {
                // leave as-is; package may be an aggregate for a subpackage
            }
        }
    }
    class
}

/// Track brace depth (ignoring strings/comments) for method/field discovery.
fn brace_delta(line: &str, in_block: &mut bool) -> i32 {
    let b = line.as_bytes();
    let mut i = 0usize;
    let mut d = 0i32;
    let mut quote: u8 = 0;
    while i < b.len() {
        if *in_block {
            if i + 1 < b.len() && b[i] == b'*' && b[i + 1] == b'/' {
                *in_block = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if quote != 0 {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if b[i] == quote {
                quote = 0;
            }
            i += 1;
            continue;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            break;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            *in_block = true;
            i += 2;
            continue;
        }
        match b[i] {
            b'"' | b'\'' | b'`' => quote = b[i],
            b'{' => d += 1,
            b'}' => d -= 1,
            _ => {}
        }
        i += 1;
    }
    d
}

fn strip_line_comment(line: &str) -> &str {
    let b = line.as_bytes();
    let mut i = 0usize;
    let mut quote: u8 = 0;
    while i < b.len() {
        if quote != 0 {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if b[i] == quote {
                quote = 0;
            }
            i += 1;
            continue;
        }
        if b[i] == b'"' || b[i] == b'\'' || b[i] == b'`' {
            quote = b[i];
            i += 1;
            continue;
        }
        if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'$'
}
fn is_ident_part(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}
fn is_ident_token(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && is_ident_start(b[0]) && b.iter().all(|&c| is_ident_part(c))
}

fn is_modifier(s: &str) -> bool {
    matches!(
        s,
        "public"
            | "private"
            | "protected"
            | "static"
            | "final"
            | "abstract"
            | "synchronized"
            | "native"
            | "default"
            | "strictfp"
            | "transient"
            | "volatile"
            | "sealed"
            | "non-sealed"
            | "internal"
            | "open"
            | "override"
            | "suspend"
            | "inline"
            | "operator"
            | "infix"
            | "tailrec"
            | "external"
            | "actual"
            | "expect"
            | "data"
            | "inner"
            | "companion"
            | "annotation"
            | "value"
            | "fun"
            | "lateinit"
            | "const"
    )
}

fn is_call_keyword(s: &str) -> bool {
    matches!(
        s,
        "if" | "else"
            | "for"
            | "while"
            | "do"
            | "switch"
            | "case"
            | "default"
            | "try"
            | "catch"
            | "finally"
            | "return"
            | "new"
            | "throw"
            | "throws"
            | "assert"
            | "super"
            | "this"
            | "class"
            | "interface"
            | "enum"
            | "record"
            | "package"
            | "import"
            | "extends"
            | "implements"
            | "instanceof"
            | "fun"
            | "when"
            | "typeof"
            | "sizeof"
            | "yield"
            | "await"
            | "delete"
            | "void"
            | "synchronized"
            | "constructor"
    )
}

fn is_expr_keyword(s: &str) -> bool {
    is_call_keyword(s)
        || matches!(
            s,
            "true"
                | "false"
                | "null"
                | "public"
                | "private"
                | "protected"
                | "static"
                | "final"
                | "abstract"
                | "native"
                | "transient"
                | "volatile"
                | "strictfp"
                | "boolean"
                | "int"
                | "long"
                | "short"
                | "byte"
                | "char"
                | "float"
                | "double"
                | "var"
                | "val"
                | "object"
                | "companion"
                | "data"
                | "sealed"
                | "internal"
                | "open"
                | "override"
                | "suspend"
                | "inline"
                | "operator"
                | "infix"
                | "tailrec"
                | "external"
                | "actual"
                | "expect"
                | "annotation"
                | "inner"
                | "lateinit"
                | "const"
                | "as"
                | "is"
                | "in"
                | "out"
                | "by"
                | "where"
                | "reified"
                | "vararg"
                | "crossinline"
                | "noinline"
                | "break"
                | "continue"
                | "goto"
                | "package"
                | "import"
        )
}

/// Hard keywords that can never be a parameter/variable name in Java or Kotlin.
/// Contextual keywords such as `data`, `value`, `out`, `open`, `get` or `set`
/// are deliberately excluded because decompiled code uses them as identifiers.
fn is_reserved_ident(s: &str) -> bool {
    matches!(
        s,
        "public"
            | "private"
            | "protected"
            | "static"
            | "final"
            | "abstract"
            | "native"
            | "transient"
            | "volatile"
            | "synchronized"
            | "strictfp"
            | "class"
            | "interface"
            | "enum"
            | "record"
            | "extends"
            | "implements"
            | "return"
            | "if"
            | "else"
            | "for"
            | "while"
            | "do"
            | "switch"
            | "case"
            | "default"
            | "try"
            | "catch"
            | "finally"
            | "throw"
            | "throws"
            | "new"
            | "this"
            | "super"
            | "package"
            | "import"
            | "void"
            | "boolean"
            | "int"
            | "long"
            | "short"
            | "byte"
            | "char"
            | "float"
            | "double"
            | "true"
            | "false"
            | "null"
            | "fun"
            | "val"
            | "var"
            | "when"
            | "object"
            | "in"
            | "is"
            | "as"
            | "typeof"
            | "instanceof"
            | "assert"
    )
}

fn skip_leading_annotations(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if !s.starts_with('@') {
            return s;
        }
        let b = s.as_bytes();
        let mut i = 1usize;
        while i < b.len() && (is_ident_part(b[i]) || b[i] == b'.') {
            i += 1;
        }
        if i < b.len() && b[i] == b'(' {
            let mut d = 1i32;
            i += 1;
            while i < b.len() && d > 0 {
                match b[i] {
                    b'(' => d += 1,
                    b')' => d -= 1,
                    _ => {}
                }
                i += 1;
            }
        }
        s = &s[i..];
    }
}

fn simple_type(t: &str) -> Option<String> {
    let stripped = strip_generics(t);
    let cut = stripped
        .split('=')
        .next()
        .unwrap_or(&stripped)
        .split(['(', ')'])
        .next()
        .unwrap_or(&stripped)
        .replace("...", " ")
        .replace("[]", " ");
    let toks: Vec<&str> = cut
        .split_whitespace()
        .filter(|w| {
            !w.starts_with('@')
                && !matches!(
                    *w,
                    "final"
                        | "vararg"
                        | "noinline"
                        | "crossinline"
                        | "out"
                        | "in"
                        | "suspend"
                        | "public"
                        | "private"
                        | "protected"
                )
        })
        .collect();
    let last = toks.last()?.trim_end_matches('?').trim_start_matches('?');
    let last = last.rsplit('.').next().unwrap_or(last);
    if last.is_empty() || matches!(last, "var" | "val") {
        None
    } else {
        Some(last.to_string())
    }
}

fn find_matching_paren(s: &str, open: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut d = 0i32;
    let mut i = open;
    let mut quote: u8 = 0;
    while i < b.len() {
        let c = b[i];
        if quote != 0 {
            if c == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if c == quote {
                quote = 0;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' | b'\'' => quote = c,
            b'(' => d += 1,
            b')' => {
                d -= 1;
                if d == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_params(params: &str, kotlin: bool) -> Vec<ParamDef> {
    let mut out = Vec::new();
    for raw in split_top_level(params, ',') {
        let p = skip_leading_annotations(raw.trim());
        if p.is_empty() {
            continue;
        }
        if kotlin {
            if let Some((left, right)) = p.split_once(':') {
                let name = left
                    .split_whitespace()
                    .rfind(|w| !matches!(*w, "vararg" | "noinline" | "crossinline" | "val" | "var"))
                    .unwrap_or("");
                if is_ident_token(name) && !is_reserved_ident(name) {
                    out.push(ParamDef {
                        name: name.to_string(),
                        ty: simple_type(right.split('=').next().unwrap_or(right)),
                    });
                }
                continue;
            }
        }
        // Java / Kotlin-without-type fallback: the parameter name is the last identifier.
        let q = p.trim_end().trim_end_matches([']', '[']).trim_end();
        let b = q.as_bytes();
        let mut end = b.len();
        while end > 0 && !is_ident_part(b[end - 1]) {
            end -= 1;
        }
        let mut start = end;
        while start > 0 && is_ident_part(b[start - 1]) {
            start -= 1;
        }
        if start >= end {
            continue;
        }
        let name = &q[start..end];
        if !is_ident_token(name) || is_reserved_ident(name) {
            continue;
        }
        out.push(ParamDef {
            name: name.to_string(),
            ty: if start > 0 {
                simple_type(&q[..start])
            } else {
                None
            },
        });
    }
    out
}

struct Header {
    name: String,
    params: Vec<ParamDef>,
    is_ctor: bool,
    close_paren: usize,
    kotlin: bool,
}

fn find_keyword(s: &str, kw: &str) -> Option<usize> {
    let b = s.as_bytes();
    let k = kw.as_bytes();
    if k.len() > b.len() {
        return None;
    }
    for i in 0..=b.len() - k.len() {
        if &b[i..i + k.len()] == k {
            let before_ok = i == 0 || !is_ident_part(b[i - 1]);
            let after = i + k.len();
            let after_ok = after >= b.len() || !is_ident_part(b[after]);
            if before_ok && after_ok {
                return Some(i);
            }
        }
    }
    None
}

fn parse_method_header(s: &str, class_simple: &str) -> Option<Header> {
    let t = skip_leading_annotations(s);
    if t.is_empty() {
        return None;
    }
    let base = s.len() - t.len();

    if let Some(fi) = find_keyword(t, "fun") {
        let mut p = fi + 3;
        let b = t.as_bytes();
        while p < b.len() && b[p].is_ascii_whitespace() {
            p += 1;
        }
        if p < b.len() && b[p] == b'<' {
            let mut d = 1i32;
            p += 1;
            while p < b.len() && d > 0 {
                match b[p] {
                    b'<' => d += 1,
                    b'>' => d -= 1,
                    _ => {}
                }
                p += 1;
            }
            while p < b.len() && b[p].is_ascii_whitespace() {
                p += 1;
            }
        }
        let open_rel = t[p..].find('(')?;
        let open = p + open_rel;
        let prefix = t[p..open].trim();
        let name = prefix.rsplit('.').next().unwrap_or(prefix).trim();
        let name = name.rsplit('?').next().unwrap_or(name);
        if !is_ident_token(name) || is_reserved_ident(name) {
            return None;
        }
        let close = find_matching_paren(t, open)?;
        return Some(Header {
            name: name.to_string(),
            params: parse_params(&t[open + 1..close], true),
            is_ctor: false,
            close_paren: close + base,
            kotlin: true,
        });
    }

    if let Some(ci) = find_keyword(t, "constructor") {
        let open_rel = t[ci..].find('(')?;
        let open = ci + open_rel;
        let close = find_matching_paren(t, open)?;
        return Some(Header {
            name: "<init>".into(),
            params: parse_params(&t[open + 1..close], true),
            is_ctor: true,
            close_paren: close + base,
            kotlin: true,
        });
    }

    // Java-style header.
    let open = t.find('(')?;
    let prefix = t[..open].trim_end();
    if prefix.is_empty() || prefix.contains('=') || prefix.contains("->") || prefix.contains(';') {
        return None;
    }
    let tokens: Vec<&str> = prefix
        .split_whitespace()
        .filter(|w| !w.starts_with('@'))
        .collect();
    let name = *tokens.last()?;
    if !is_ident_token(name) || is_reserved_ident(name) {
        return None;
    }
    let before: Vec<&str> = tokens[..tokens.len().saturating_sub(1)]
        .iter()
        .copied()
        .filter(|w| !is_modifier(w))
        .collect();
    let is_ctor = before.is_empty() && name == class_simple;
    if before.is_empty() && !is_ctor {
        return None;
    }
    let close = find_matching_paren(t, open)?;
    Some(Header {
        name: if is_ctor {
            "<init>".to_string()
        } else {
            name.to_string()
        },
        params: parse_params(&t[open + 1..close], false),
        is_ctor,
        close_paren: close + base,
        kotlin: false,
    })
}

fn looks_like_method_start(s: &str, class_simple: &str) -> bool {
    let t = skip_leading_annotations(s).trim_start();
    if t.is_empty() || t.starts_with("//") || t.starts_with('*') {
        return false;
    }
    let first = t
        .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
        .next()
        .unwrap_or("");
    if matches!(
        first,
        "package"
            | "import"
            | "class"
            | "interface"
            | "enum"
            | "record"
            | "object"
            | "return"
            | "if"
            | "for"
            | "while"
            | "switch"
            | "catch"
            | "try"
            | "throw"
            | "else"
            | "new"
            | "do"
            | "case"
            | "assert"
            | "break"
            | "continue"
            | "extends"
            | "implements"
    ) {
        return false;
    }
    if find_keyword(t, "fun").is_some() || find_keyword(t, "constructor").is_some() {
        return true;
    }
    let Some(open) = t.find('(') else {
        return false;
    };
    let prefix = &t[..open];
    if prefix.contains('=') || prefix.contains("->") || prefix.contains("::") {
        return false;
    }
    let tokens: Vec<&str> = prefix
        .split_whitespace()
        .filter(|w| !w.starts_with('@'))
        .collect();
    let Some(name) = tokens.last() else {
        return false;
    };
    if !is_ident_token(name) || is_reserved_ident(name) {
        return false;
    }
    let non_mod: Vec<&str> = tokens.iter().copied().filter(|w| !is_modifier(w)).collect();
    if non_mod.len() <= 1 {
        return *name == class_simple
            || name
                .chars()
                .next()
                .map(|c| c.is_ascii_uppercase())
                .unwrap_or(false);
    }
    true
}

fn parse_methods_fields(
    content: &str,
    starts: &[usize],
    class: &str,
) -> (Vec<MethodDef>, HashMap<String, Option<String>>) {
    static RE_JAVA_FIELD: OnceLock<Regex> = OnceLock::new();
    static RE_KT_FIELD: OnceLock<Regex> = OnceLock::new();
    let re_jf = static_re(
        &RE_JAVA_FIELD,
        r"^\s*(?:(?:public|private|protected|static|final|volatile|transient)\s+)*(?:@\w+(?:\([^)]*\))?\s+)*([A-Za-z_$][\w.$]*(?:\s*<[^;=(){}]*>)?(?:\s*\[\s*\])*)\s+([A-Za-z_$][\w$]*)\s*(?:=|;|,)",
    );
    let re_kf = static_re(
        &RE_KT_FIELD,
        r"^\s*(?:(?:public|private|protected|internal|open|override|lateinit|const|abstract|final)\s+)*(?:val|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*([A-Za-z_$][\w.$<>,? ]*))?",
    );

    let class_simple = crate::taint::class_simple(class).to_string();
    let mut methods: Vec<MethodDef> = Vec::new();
    let mut fields: HashMap<String, Option<String>> = HashMap::new();
    let mut depth = 0i32;
    let mut block_comment = false;
    let mut active: Option<(usize, i32)> = None;
    let mut pending: Option<(String, usize, i32)> = None; // text, start_line, start_depth
    let line_count = starts.len();

    for ln in 1..=line_count {
        let raw = line_text_for(content, starts, ln);
        let trimmed = raw.trim();
        let before_depth = depth;
        let line_end = starts.get(ln).copied().unwrap_or(content.len());

        let mut created_block: Option<(usize, i32)> = None;
        let mut text_to_parse: Option<(String, usize, i32)> = None;
        let mut pending_start_line = ln;

        if let Some((ptxt, pln, pdepth)) = pending.take() {
            let joined = format!("{ptxt} {}", trimmed.trim());
            pending_start_line = pln;
            if joined.matches('(').count() <= joined.matches(')').count()
                && (joined.contains('{')
                    || joined.trim_end().ends_with(';')
                    || joined.contains("= "))
            {
                text_to_parse = Some((joined, pln, pdepth));
            } else if ln - pln < 5 {
                pending = Some((joined, pln, pdepth));
            } else {
                text_to_parse = Some((joined, pln, pdepth));
            }
        } else if active.is_none()
            && before_depth <= 2
            && looks_like_method_start(trimmed, &class_simple)
        {
            let balanced = trimmed.matches('(').count() <= trimmed.matches(')').count();
            let has_marker = trimmed.contains('{')
                || trimmed.trim_end().ends_with(';')
                || trimmed.contains("= ");
            if balanced && has_marker {
                text_to_parse = Some((trimmed.to_string(), ln, before_depth));
            } else {
                pending = Some((trimmed.to_string(), ln, before_depth));
            }
        }

        if let Some((sig, start_line, start_depth)) = text_to_parse {
            if let Some(h) = parse_method_header(&sig, &class_simple) {
                let suffix = &sig[h.close_paren + 1..];
                let suffix_t = suffix.trim_start();
                let is_block = suffix.contains('{');
                let is_expr = !is_block && h.kotlin && find_assignment(suffix).is_some();
                let is_abstract = !is_block
                    && !is_expr
                    && (sig.trim_end().ends_with(';') || suffix_t.starts_with(';'));
                if is_block || is_expr || is_abstract {
                    let (body_start, body_end) = if is_block {
                        let brace_in_line = raw.rfind('{').unwrap_or(0);
                        (starts[ln - 1] + brace_in_line + 1, line_end)
                    } else if is_expr {
                        // Locate the '=' after the parameter list (avoid '=' in
                        // default parameters or '==' inside the expression).
                        let leading = raw.len() - raw.trim_start().len();
                        let close_col = leading + h.close_paren;
                        let eq_in_line = if start_line == ln && close_col < raw.len() {
                            find_assignment(&raw[close_col..]).map(|(p, _)| close_col + p)
                        } else {
                            None
                        }
                        .or_else(|| find_assignment(raw).map(|(p, _)| p))
                        .map(|p| p + 1)
                        .unwrap_or(raw.len());
                        (starts[ln - 1] + eq_in_line.min(raw.len()), line_end)
                    } else {
                        (line_end, line_end)
                    };
                    let idx = methods.len();
                    methods.push(MethodDef {
                        class: class.to_string(),
                        name: h.name,
                        params: h.params,
                        start_line,
                        end_line: ln,
                        body_start,
                        body_end,
                        is_ctor: h.is_ctor,
                        var_types: HashMap::new(),
                        expr_body: is_expr,
                    });
                    if is_block {
                        created_block = Some((idx, start_depth));
                    }
                } else {
                    // Not a complete method header yet; keep accumulating if recent.
                    if ln - pending_start_line < 5 && start_line == line_count {
                        pending = Some((sig, start_line, start_depth));
                    }
                }
            }
        }

        if active.is_none()
            && before_depth <= 1
            && !looks_like_method_start(trimmed, &class_simple)
            && !trimmed.is_empty()
        {
            if let Some(c) = re_jf.captures(trimmed) {
                fields
                    .entry(c[2].to_string())
                    .or_insert_with(|| simple_type(&c[1]));
            } else if let Some(c) = re_kf.captures(trimmed) {
                fields
                    .entry(c[1].to_string())
                    .or_insert_with(|| c.get(2).and_then(|m| simple_type(m.as_str())));
            }
        }

        depth += brace_delta(raw, &mut block_comment);
        if let Some((idx, sdepth)) = active {
            if depth <= sdepth {
                methods[idx].end_line = ln;
                methods[idx].body_end = line_end;
                active = None;
            }
        }
        if let Some((idx, sdepth)) = created_block {
            if depth <= sdepth {
                methods[idx].end_line = ln;
                methods[idx].body_end = line_end;
            } else {
                active = Some((idx, sdepth));
            }
        }
    }
    (methods, fields)
}

fn populate_var_types(content: &str, starts: &[usize], methods: &mut [MethodDef]) {
    static RE_JAVA_VAR: OnceLock<Regex> = OnceLock::new();
    static RE_KT_VAR: OnceLock<Regex> = OnceLock::new();
    let re_jv = static_re(
        &RE_JAVA_VAR,
        r"^\s*(?:final\s+)?(?:@\w+(?:\([^)]*\))?\s+)*([A-Za-z_$][\w.$]*(?:\s*<[^;=(){}]*>)?(?:\s*\[\s*\])*)\s+([a-z_$][\w$]*)\s*(?:=|;|,|:)",
    );
    let re_kv = static_re(
        &RE_KT_VAR,
        r"\b(?:val|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*([A-Za-z_$][\w.$<>,? ]*))?",
    );
    for m in methods.iter_mut() {
        for p in &m.params {
            if let Some(t) = &p.ty {
                m.var_types.insert(p.name.clone(), t.clone());
            }
        }
        let start = line_of_off(starts, m.body_start).max(m.start_line);
        let end =
            line_of_off(starts, m.body_end.saturating_sub(1).max(m.body_start)).min(starts.len());
        for ln in start..=end {
            let raw = line_text_for(content, starts, ln);
            let line = strip_line_comment(raw);
            if let Some(c) = re_jv.captures(line) {
                if let Some(t) = simple_type(&c[1]) {
                    m.var_types.entry(c[2].to_string()).or_insert(t);
                }
            }
            for c in re_kv.captures_iter(line) {
                if let Some(t) = c.get(2).and_then(|x| simple_type(x.as_str())) {
                    m.var_types.entry(c[1].to_string()).or_insert(t);
                }
            }
        }
    }
}

/// Find the assignment operator in a statement (returns byte position of lhs end and operator length).
fn find_assignment(s: &str) -> Option<(usize, usize)> {
    let b = s.as_bytes();
    let mut i = 0usize;
    let mut quote: u8 = 0;
    while i < b.len() {
        let c = b[i];
        if quote != 0 {
            if c == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if c == quote {
                quote = 0;
            }
            i += 1;
            continue;
        }
        if c == b'"' || c == b'\'' || c == b'`' {
            quote = c;
            i += 1;
            continue;
        }
        if c == b'=' {
            let prev = if i > 0 { b[i - 1] } else { 0 };
            let next = if i + 1 < b.len() { b[i + 1] } else { 0 };
            if next == b'='
                || prev == b'='
                || prev == b'!'
                || prev == b'<'
                || prev == b'>'
                || next == b'>'
                || prev == b':'
            {
                i += 1;
                continue;
            }
            if matches!(prev, b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^') && i >= 1 {
                return Some((i - 1, 2));
            }
            return Some((i, 1));
        }
        i += 1;
    }
    None
}

fn method_at_line(methods: &[MethodDef], line: usize) -> Option<usize> {
    methods
        .iter()
        .position(|m| m.start_line <= line && line <= m.end_line)
}

fn resolve_ident(word: &str, mi: usize, m: &MethodDef, facts: &FileFacts) -> Option<String> {
    // Check known locals/fields before contextual keywords: names like `data`,
    // `out`, `open`, `get` or `set` are valid identifiers in decompiled code.
    if m.var_types.contains_key(word) {
        return Some(local_sym(&facts.file, mi, word));
    }
    if facts.fields.contains_key(word) {
        return Some(field_sym(&facts.class, word));
    }
    if is_expr_keyword(word) {
        return None;
    }
    if word
        .chars()
        .next()
        .map(|c| c.is_ascii_uppercase())
        .unwrap_or(false)
    {
        return None;
    }
    Some(local_sym(&facts.file, mi, word))
}

fn resolve_field_access(
    expr: &str,
    ident_start: usize,
    word: &str,
    _mi: usize,
    m: &MethodDef,
    facts: &FileFacts,
) -> Option<String> {
    // Parse the identifier/dot chain immediately before `.<word>`.
    let b = expr.as_bytes();
    let mut i = ident_start;
    // skip backwards over whitespace, dot
    while i > 0 && (b[i - 1] == b' ' || b[i - 1] == b'\t') {
        i -= 1;
    }
    if i == 0 || b[i - 1] != b'.' {
        return None;
    }
    i -= 1;
    let end = i;
    while i > 0 && (b[i - 1] == b' ' || b[i - 1] == b'\t') {
        i -= 1;
    }
    let chain_end = i;
    while i > 0 {
        if is_ident_part(b[i - 1]) || b[i - 1] == b'.' {
            i -= 1;
        } else {
            break;
        }
    }
    let chain = expr[i..chain_end].trim();
    if chain.is_empty() {
        return None;
    }
    let _ = end;
    let chain = chain.trim_start_matches('.');
    if chain == "this" {
        return Some(field_sym(&facts.class, word));
    }
    if chain == "super" {
        return None;
    }
    if let Some(t) = m.var_types.get(chain) {
        return Some(field_sym(t, word));
    }
    if let Some(Some(t)) = facts.fields.get(chain) {
        return Some(field_sym(t, word));
    }
    if chain
        .chars()
        .next()
        .map(|c| c.is_ascii_uppercase())
        .unwrap_or(false)
    {
        return Some(field_sym(chain, word));
    }
    if let Some(pos) = chain.rfind('.') {
        let last = &chain[pos + 1..];
        if last
            .chars()
            .next()
            .map(|c| c.is_ascii_uppercase())
            .unwrap_or(false)
        {
            return Some(field_sym(last, word));
        }
        if let Some(t) = m.var_types.get(last) {
            return Some(field_sym(t, word));
        }
    }
    if facts.fields.contains_key(word) && chain.is_empty() {
        return Some(field_sym(&facts.class, word));
    }
    None
}

fn extract_expr_syms(expr: &str, mi: usize, m: &MethodDef, facts: &FileFacts) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let b = expr.as_bytes();
    let mut i = 0usize;
    let mut quote: u8 = 0;
    while i < b.len() {
        let c = b[i];
        if quote != 0 {
            if c == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if c == quote {
                quote = 0;
            }
            i += 1;
            continue;
        }
        if c == b'"' || c == b'\'' || c == b'`' {
            quote = c;
            i += 1;
            continue;
        }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            break;
        }
        if is_ident_start(c) {
            let start = i;
            i += 1;
            while i < b.len() && is_ident_part(b[i]) {
                i += 1;
            }
            let word = &expr[start..i];
            let mut p = start;
            while p > 0 && (b[p - 1] == b' ' || b[p - 1] == b'\t') {
                p -= 1;
            }
            let prev = if p > 0 { Some(b[p - 1]) } else { None };
            let mut q = i;
            while q < b.len() && (b[q] == b' ' || b[q] == b'\t') {
                q += 1;
            }
            let next = if q < b.len() { Some(b[q]) } else { None };
            if next == Some(b'.') || next == Some(b'(') {
                continue;
            }
            if prev != Some(b'.')
                && is_expr_keyword(word)
                && !m.var_types.contains_key(word)
                && !facts.fields.contains_key(word)
            {
                continue;
            }
            let sym = if prev == Some(b'.') {
                resolve_field_access(expr, start, word, mi, m, facts)
            } else {
                resolve_ident(word, mi, m, facts)
            };
            if let Some(s) = sym {
                if !out.contains(&s) {
                    out.push(s);
                }
            }
            continue;
        }
        i += 1;
    }
    out
}

fn add_line_edges(
    raw_line: &str,
    ln: usize,
    mi: usize,
    m: &MethodDef,
    facts: &FileFacts,
    edges: &mut Vec<EdgeFact>,
) {
    let line = strip_line_comment(raw_line).trim();
    if line.is_empty() {
        return;
    }
    if let Some(rest) = line.strip_prefix("return") {
        if rest.is_empty() || rest.starts_with(|c: char| c.is_whitespace() || c == '(' || c == ';')
        {
            let rhs = rest.trim_start().trim_end_matches(';');
            let syms = extract_expr_syms(rhs, mi, m, facts);
            if !syms.is_empty() {
                edges.push(EdgeFact {
                    from: syms,
                    to: vec![return_sym(&facts.file, mi)],
                    desc: None,
                    to_file: Some(facts.file.clone()),
                });
                return;
            }
        }
    }
    let Some((pos, op_len)) = find_assignment(line) else {
        return;
    };
    let lhs_txt = line[..pos].trim();
    let rhs_txt = line[(pos + op_len).min(line.len())..].trim();
    if lhs_txt.is_empty() || rhs_txt.is_empty() || lhs_txt.contains('(') || lhs_txt.contains('?') {
        return;
    }
    let lhs_syms = extract_expr_syms(lhs_txt, mi, m, facts);
    let rhs_syms = extract_expr_syms(rhs_txt, mi, m, facts);
    if lhs_syms.is_empty() || rhs_syms.is_empty() {
        return;
    }
    let has_field = lhs_syms.iter().any(|s| s.starts_with("@F:"));
    let desc = if has_field {
        Some(format!("store @{}:L{}", facts.file, ln))
    } else {
        None
    };
    edges.push(EdgeFact {
        from: rhs_syms,
        to: lhs_syms,
        desc,
        to_file: None,
    });
}

#[derive(Clone, Debug)]
struct Tok {
    text: String,
    start: usize,
    end: usize,
    ident: bool,
    punct: Option<char>,
}

fn lex_code(s: &str) -> Vec<Tok> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
            continue;
        }
        if c == b'"' || c == b'\'' || c == b'`' {
            let quote = c;
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if b[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if is_ident_start(c) {
            let start = i;
            i += 1;
            while i < b.len() && is_ident_part(b[i]) {
                i += 1;
            }
            out.push(Tok {
                text: s[start..i].to_string(),
                start,
                end: i,
                ident: true,
                punct: None,
            });
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'.' || b[i] == b'_') {
                i += 1;
            }
            out.push(Tok {
                text: s[start..i].to_string(),
                start,
                end: i,
                ident: false,
                punct: None,
            });
            continue;
        }
        out.push(Tok {
            text: (c as char).to_string(),
            start: i,
            end: i + 1,
            ident: false,
            punct: Some(c as char),
        });
        i += 1;
    }
    out
}

fn resolve_receiver_type(receiver: &str, m: &MethodDef, facts: &FileFacts) -> Option<String> {
    if receiver == "this" {
        return Some(facts.class.clone());
    }
    if let Some(t) = m.var_types.get(receiver) {
        return Some(t.clone());
    }
    if let Some(Some(t)) = facts.fields.get(receiver) {
        return Some(t.clone());
    }
    if let Some(rest) = receiver.strip_prefix("this.") {
        if let Some(Some(t)) = facts.fields.get(rest) {
            return Some(t.clone());
        }
    }
    if let Some(pos) = receiver.rfind('.') {
        let last = &receiver[pos + 1..];
        if last
            .chars()
            .next()
            .map(|c| c.is_ascii_uppercase())
            .unwrap_or(false)
        {
            return Some(last.to_string());
        }
        if let Some(t) = m.var_types.get(last) {
            return Some(t.clone());
        }
    }
    if receiver
        .chars()
        .next()
        .map(|c| c.is_ascii_uppercase())
        .unwrap_or(false)
    {
        return Some(receiver.to_string());
    }
    None
}

fn reflection_target(window: &str, callee: &str) -> Option<(Option<String>, String)> {
    static RE_M: OnceLock<Regex> = OnceLock::new();
    static RE_FORN: OnceLock<Regex> = OnceLock::new();
    static RE_CLASS: OnceLock<Regex> = OnceLock::new();
    let re_m = static_re(&RE_M, r#"get(?:Declared)?Method\s*\(\s*"([^"]+)""#);
    let re_forn = static_re(&RE_FORN, r#"Class\.forName\s*\(\s*"([^"]+)""#);
    let re_cls = static_re(&RE_CLASS, r#"([A-Za-z_$][\w.$]*)\.class\b"#);
    let class_hint = re_forn
        .captures_iter(window)
        .last()
        .map(|c| c[1].to_string())
        .or_else(|| {
            re_cls
                .captures_iter(window)
                .last()
                .map(|c| c[1].to_string())
        });
    if callee == "invoke" {
        let name = re_m
            .captures_iter(window)
            .last()?
            .get(1)?
            .as_str()
            .to_string();
        Some((class_hint, name))
    } else if callee == "newInstance" {
        Some((class_hint, "<init>".to_string()))
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_calls(
    body: &str,
    body_start: usize,
    mi: usize,
    m: &MethodDef,
    facts: &FileFacts,
    starts: &[usize],
    inline_sources: &[(&str, &Regex)],
    calls: &mut Vec<CallFact>,
    edges: &mut Vec<EdgeFact>,
) {
    let toks = lex_code(body);
    let mut i = 0usize;
    while i < toks.len() {
        if toks[i].ident && toks[i].text == "new" {
            let mut j = i + 1;
            if j < toks.len() && toks[j].ident {
                let mut cname = toks[j].text.clone();
                j += 1;
                while j + 1 < toks.len() && toks[j].punct == Some('.') && toks[j + 1].ident {
                    cname.push('.');
                    cname.push_str(&toks[j + 1].text);
                    j += 2;
                }
                if j < toks.len() && toks[j].punct == Some('<') {
                    let mut ang = 1i32;
                    j += 1;
                    while j < toks.len() && ang > 0 {
                        match toks[j].punct {
                            Some('<') => ang += 1,
                            Some('>') => ang -= 1,
                            _ => {}
                        }
                        j += 1;
                    }
                }
                if j < toks.len() && toks[j].punct == Some('(') {
                    let open_idx = j;
                    if let Some(close_idx) = find_close_paren_tok(&toks, open_idx) {
                        emit_call(
                            body,
                            body_start,
                            &toks,
                            i,
                            open_idx,
                            close_idx,
                            &cname,
                            true,
                            None,
                            Some(cname.clone()),
                            mi,
                            m,
                            facts,
                            starts,
                            inline_sources,
                            calls,
                            edges,
                        );
                    }
                    i = open_idx;
                    continue;
                }
            }
        }
        if toks[i].ident
            && !is_call_keyword(&toks[i].text)
            && i + 1 < toks.len()
            && toks[i + 1].punct == Some('(')
        {
            let callee = toks[i].text.clone();
            let mut receiver: Option<String> = None;
            let mut start_tok = i;
            if i >= 2
                && toks[i - 1].punct == Some('.')
                && toks[i - 2].ident
                && !is_call_keyword(&toks[i - 2].text)
            {
                let mut parts = vec![toks[i - 2].text.clone()];
                let mut k = i - 2;
                while k >= 2
                    && toks[k - 1].punct == Some('.')
                    && toks[k - 2].ident
                    && !is_call_keyword(&toks[k - 2].text)
                {
                    parts.push(toks[k - 2].text.clone());
                    k -= 2;
                }
                parts.reverse();
                receiver = Some(parts.join("."));
                start_tok = k;
            }
            let open_idx = i + 1;
            if let Some(close_idx) = find_close_paren_tok(&toks, open_idx) {
                let rtype = receiver
                    .as_deref()
                    .and_then(|r| resolve_receiver_type(r, m, facts));
                emit_call(
                    body,
                    body_start,
                    &toks,
                    start_tok,
                    open_idx,
                    close_idx,
                    &callee,
                    false,
                    receiver,
                    rtype,
                    mi,
                    m,
                    facts,
                    starts,
                    inline_sources,
                    calls,
                    edges,
                );
            }
        }
        i += 1;
    }
}

fn find_close_paren_tok(toks: &[Tok], open_idx: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (k, t) in toks.iter().enumerate().skip(open_idx) {
        match t.punct {
            Some('(') => depth += 1,
            Some(')') => {
                depth -= 1;
                if depth == 0 {
                    return Some(k);
                }
            }
            _ => {}
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn emit_call(
    body: &str,
    body_start: usize,
    toks: &[Tok],
    start_tok: usize,
    open_idx: usize,
    close_idx: usize,
    callee: &str,
    is_ctor: bool,
    receiver: Option<String>,
    receiver_type: Option<String>,
    mi: usize,
    m: &MethodDef,
    facts: &FileFacts,
    starts: &[usize],
    inline_sources: &[(&str, &Regex)],
    calls: &mut Vec<CallFact>,
    edges: &mut Vec<EdgeFact>,
) {
    let raw_args = &body[toks[open_idx].end..toks[close_idx].start];
    let arg_strs = split_top_level(raw_args, ',');
    let global_call_off = body_start + toks[start_tok].start;
    let line = line_of_off(starts, global_call_off);

    let mut args_syms = Vec::new();
    let mut arg_inline = Vec::new();
    for a in &arg_strs {
        let syms = extract_expr_syms(a, mi, m, facts);
        let inline = inline_sources
            .iter()
            .find(|(_, re)| re.is_match(a))
            .map(|(id, _)| format!("{} (inline) @{}:L{}", id, facts.file, line));
        args_syms.push(syms);
        arg_inline.push(inline);
    }
    if let Some(r) = &receiver {
        let mutates = matches!(
            callee,
            "append"
                | "add"
                | "addAll"
                | "put"
                | "putAll"
                | "insert"
                | "push"
                | "offer"
                | "concat"
                | "replace"
                | "addFirst"
                | "addLast"
        );
        if mutates {
            let all_args: Vec<String> = args_syms.iter().flatten().cloned().collect();
            if r != "this" && !all_args.is_empty() {
                if let Some(rsym) = extract_expr_syms(r, mi, m, facts).into_iter().next() {
                    edges.push(EdgeFact {
                        from: all_args,
                        to: vec![rsym],
                        desc: Some(format!("{}.{}() @{}:L{}", r, callee, facts.file, line)),
                        to_file: None,
                    });
                }
            }
        }
    }

    // Statement prefix -> assignment target / return value.
    let before_body = &body[..toks[start_tok].start];
    let stmt_start = before_body
        .rfind([';', '{', '}', '\n'])
        .map(|p| p + 1)
        .unwrap_or(0);
    let stmt_prefix = &before_body[stmt_start..];
    let mut lhs: Vec<String> = Vec::new();
    if let Some(trimmed_prefix) = stmt_prefix.trim_start().strip_prefix("return") {
        if trimmed_prefix.is_empty()
            || trimmed_prefix.starts_with(|c: char| c.is_whitespace() || c == '(')
        {
            lhs.push(return_sym(&facts.file, mi));
        }
    } else if let Some((pos, _)) = find_assignment(stmt_prefix) {
        let lhs_txt = stmt_prefix[..pos].trim();
        if !lhs_txt.is_empty() && !lhs_txt.contains('(') && !lhs_txt.contains('?') {
            lhs = extract_expr_syms(lhs_txt, mi, m, facts);
        }
    }

    // Limit the reflection lookup to the current statement (max 600 bytes) and
    // keep the slice on a UTF-8 boundary.
    let stmt_begin = before_body.rfind(';').map(|p| p + 1).unwrap_or(0);
    let mut win_start = before_body.len().saturating_sub(600).max(stmt_begin);
    while win_start > 0 && !body.is_char_boundary(win_start) {
        win_start -= 1;
    }
    let reflect_target = reflection_target(&body[win_start..before_body.len()], callee);

    calls.push(CallFact {
        line,
        callee: callee.to_string(),
        receiver,
        receiver_type,
        is_ctor,
        args: args_syms,
        arg_inline,
        lhs,
        reflect_target,
    });
}

/// Join continuation lines of a call/statement so argument identifiers are
/// still found when JADX wraps a long sink call over several lines.
fn statement_from_line(content: &str, starts: &[usize], line: usize) -> String {
    let mut out = String::new();
    let max_line = (line + 12).min(starts.len());
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    for ln in line..=max_line {
        let raw = line_text_for(content, starts, ln);
        let t = strip_line_comment(raw).trim();
        if ln > line {
            out.push(' ');
        }
        out.push_str(t);
        for b in t.as_bytes() {
            match b {
                b'(' => paren += 1,
                b')' => paren -= 1,
                b'[' => bracket += 1,
                b']' => bracket -= 1,
                b'{' => brace += 1,
                b'}' => brace -= 1,
                _ => {}
            }
        }
        let balanced = paren <= 0 && bracket <= 0 && brace <= 0;
        if balanced
            && (t.contains(';')
                || t.ends_with('}')
                || !t.ends_with(['(', ',', '+', '&', '|', '.', '=']))
        {
            break;
        }
    }
    out
}

fn extract_facts(
    rel: &str,
    content: &str,
    starts: &[usize],
    source_occs: &[SrcOcc],
    sink_occs: &[SinkOcc],
    inline_sources: &[(&str, &Regex)],
) -> FileFacts {
    let class = derive_class(rel, content);
    let (methods, fields) = parse_methods_fields(content, starts, &class);
    let mut facts = FileFacts {
        file: rel.to_string(),
        class,
        methods,
        fields,
        ..Default::default()
    };
    populate_var_types(content, starts, &mut facts.methods);

    let mut edges: Vec<EdgeFact> = Vec::new();
    let mut calls: Vec<CallFact> = Vec::new();
    for mi in 0..facts.methods.len() {
        let m = facts.methods[mi].clone();
        let bs = m.body_start.min(content.len());
        let be = m.body_end.min(content.len()).max(bs);
        // assignment / return flows (line based)
        let first_ln = line_of_off(starts, bs).max(m.start_line);
        let last_ln = line_of_off(starts, be.saturating_sub(1).max(bs)).min(starts.len());
        for ln in first_ln..=last_ln {
            if ln < 1 {
                continue;
            }
            let raw = line_text_for(content, starts, ln);
            let slice_owned;
            let slice = if ln == first_ln {
                let line_start = starts[ln - 1];
                let off = bs.saturating_sub(line_start).min(raw.len());
                if m.expr_body {
                    slice_owned = format!("return {}", &raw[off..]);
                    &slice_owned[..]
                } else {
                    &raw[off..]
                }
            } else {
                raw
            };
            add_line_edges(slice, ln, mi, &m, &facts, &mut edges);
        }
        if be > bs {
            extract_calls(
                &content[bs..be],
                bs,
                mi,
                &m,
                &facts,
                starts,
                inline_sources,
                &mut calls,
                &mut edges,
            );
        }
    }
    facts.edges = edges;
    facts.calls = calls;

    // source seeds
    let mut seeds: Vec<SeedFact> = Vec::new();
    for so in source_occs {
        let tag = format!("{} @{}:L{}", so.rule_id, rel, so.line);
        if so.param_taint {
            let mi = (so.line..=so.line + 4).find_map(|l| method_at_line(&facts.methods, l));
            if let Some(mi) = mi {
                for p in &facts.methods[mi].params {
                    seeds.push(SeedFact {
                        sym: local_sym(rel, mi, &p.name),
                        tag: tag.clone(),
                        via: Some(format!(
                            "entry parameter '{}' @{}:L{}",
                            p.name, rel, so.line
                        )),
                    });
                }
            }
            continue;
        }
        let Some(mi) = method_at_line(&facts.methods, so.line) else {
            continue;
        };
        let m = &facts.methods[mi];
        let line = strip_line_comment(line_text_for(content, starts, so.line)).trim();
        if let Some(rest) = line.strip_prefix("return") {
            if rest.is_empty()
                || rest.starts_with(|c: char| c.is_whitespace() || c == '(' || c == ';')
            {
                seeds.push(SeedFact {
                    sym: return_sym(rel, mi),
                    tag: tag.clone(),
                    via: None,
                });
            }
        } else if m.expr_body {
            seeds.push(SeedFact {
                sym: return_sym(rel, mi),
                tag: tag.clone(),
                via: None,
            });
        }
        if let Some((pos, _)) = find_assignment(line) {
            let lhs_txt = line[..pos].trim();
            if !lhs_txt.is_empty() && !lhs_txt.contains('(') {
                for sym in extract_expr_syms(lhs_txt, mi, m, &facts) {
                    let via = sym
                        .starts_with("@F:")
                        .then(|| format!("store {lhs_txt} @{}:L{}", rel, so.line));
                    seeds.push(SeedFact {
                        sym,
                        tag: tag.clone(),
                        via,
                    });
                }
            }
        }
    }
    facts.seeds = seeds;

    // sink references
    let mut sinks: Vec<SinkFact> = Vec::new();
    for sk in sink_occs {
        let mi = method_at_line(&facts.methods, sk.line);
        let stmt = statement_from_line(content, starts, sk.line);
        let syms = match mi {
            Some(mi) => extract_expr_syms(&stmt, mi, &facts.methods[mi], &facts),
            None => Vec::new(),
        };
        let inline_source = sk.inline_source.as_ref().map(|s| {
            if s.contains('@') {
                s.clone()
            } else {
                format!("{} @{}:L{}", s, rel, sk.line)
            }
        });
        sinks.push(SinkFact {
            hit_index: sk.hit_index,
            syms,
            line: sk.line,
            rule: sk.rule_id.clone(),
            inline_source,
        });
    }
    facts.sinks = sinks;
    facts
}

pub fn shannon(s: &str) -> f64 {
    let mut freq: HashMap<char, usize> = HashMap::new();
    for c in s.chars() {
        *freq.entry(c).or_default() += 1;
    }
    let n = s.chars().count() as f64;
    freq.values()
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

pub fn contains_word(hay: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let ident = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    hay.match_indices(word).any(|(i, _)| {
        let before = hay[..i].chars().next_back().map(ident).unwrap_or(false);
        let after = hay[i + word.len()..]
            .chars()
            .next()
            .map(ident)
            .unwrap_or(false);
        !before && !after
    })
}

/// Keep first/last characters only so reports don't re-leak the secret.
pub fn redact(v: &str) -> String {
    let n = v.chars().count();
    if n <= 8 {
        return "*".repeat(n);
    }
    let head: String = v.chars().take(4).collect();
    let tail: String = v.chars().skip(n - 2).collect();
    format!("{head}…{tail} ({n} chars)")
}

fn redact_line(line: &str, secret: Option<&str>) -> String {
    match secret {
        Some(s) if !s.is_empty() => line.replace(s, &redact(s)),
        _ => line.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::taint::propagate;

    fn line_with(content: &str, needle: &str) -> usize {
        content
            .lines()
            .position(|l| l.contains(needle))
            .map(|p| p + 1)
            .unwrap_or_else(|| panic!("needle {needle:?} not found"))
    }

    fn make_result(
        rel: &str,
        content: &str,
        sources: &[(usize, &str)],
        sinks: &[(usize, &str)],
    ) -> FileResult {
        let mut starts = vec![0usize];
        for (i, b) in content.bytes().enumerate() {
            if b == b'\n' {
                starts.push(i + 1);
            }
        }
        let src = sources
            .iter()
            .map(|&(line, id)| SrcOcc {
                line,
                rule_id: id,
                param_taint: false,
            })
            .collect::<Vec<_>>();
        let mut hits = Vec::new();
        let mut sink_occs = Vec::new();
        for (hit_index, &(line, id)) in sinks.iter().enumerate() {
            hits.push(Hit {
                rule: 0,
                file: rel.to_string(),
                line,
                snippet: String::new(),
                cap: None,
                tainted_by: None,
                sanitizer: false,
                confidence: Confidence::Low,
            });
            sink_occs.push(SinkOcc {
                line,
                hit_index,
                rule_id: id.to_string(),
                inline_source: None,
            });
        }
        let facts = extract_facts(rel, content, &starts, &src, &sink_occs, &[]);
        FileResult {
            rel: rel.to_string(),
            hits,
            urls: vec![],
            loc: starts.len(),
            facts: Some(facts),
        }
    }

    #[test]
    fn propagates_across_calls_returns_fields_and_constructors() {
        let main = r#"package com.test.app;
public class MainActivity extends Activity {
    private Helper helper;
    void onCreate() {
        String q = getIntent().getStringExtra("q");
        helper.data = getIntent().getStringExtra("d");
        helper.doSink();
        Holder h = new Holder(q);
        h.use();
        String out = SourceUtil.getInput(getIntent());
        SinkUtil.exec(out);
    }
}"#;
        let helper = r#"package com.test.app;
public class Helper {
    public String data;
    public void doSink() {
        db.rawQuery(data, null);
    }
}"#;
        let holder = r#"package com.test.app;
public class Holder {
    public String value;
    public Holder(String value) {
        this.value = value;
    }
    public void use() {
        db.rawQuery(value, null);
    }
}"#;
        let source_util = r#"package com.test.app;
public class SourceUtil {
    public static String getInput(Intent intent) {
        return intent.getStringExtra("returned");
    }
}"#;
        let sink_util = r#"package com.test.app;
public class SinkUtil {
    public static void exec(String html) {
        WebView wv = null;
        wv.loadData(html, "text/html", "utf-8");
    }
}"#;
        let mut files = vec![
            make_result(
                "MainActivity.java",
                main,
                &[
                    (line_with(main, "getStringExtra(\"q\")"), "SRC-INTENT-EXTRA"),
                    (line_with(main, "getStringExtra(\"d\")"), "SRC-INTENT-EXTRA"),
                ],
                &[],
            ),
            make_result(
                "Helper.java",
                helper,
                &[],
                &[(line_with(helper, "db.rawQuery(data"), "SQL-RAW")],
            ),
            make_result(
                "Holder.java",
                holder,
                &[],
                &[(line_with(holder, "db.rawQuery(value"), "SQL-RAW")],
            ),
            make_result(
                "SourceUtil.java",
                source_util,
                &[(
                    line_with(source_util, "getStringExtra(\"returned\")"),
                    "SRC-INTENT-EXTRA",
                )],
                &[],
            ),
            make_result(
                "SinkUtil.java",
                sink_util,
                &[],
                &[(line_with(sink_util, "wv.loadData"), "WV-LOADDATA")],
            ),
        ];

        let out = propagate(&mut files);
        for expected in [
            "SQL-RAW @Helper.java",
            "SQL-RAW @Holder.java",
            "WV-LOADDATA @SinkUtil.java",
        ] {
            assert!(
                out.flows
                    .iter()
                    .any(|f| f.cross_file && f.sink.starts_with(expected)),
                "missing cross-file flow to {expected}: {:#?}",
                out.flows
            );
        }
        // Field stored from a source must taint the sink in the declaring class.
        assert!(files[1].hits[0].tainted_by.is_some());
        // Call graph is available for transitive attack-path expansion.
        let from_main = out
            .call_graph
            .get("MainActivity.java")
            .expect("main call graph");
        assert!(from_main.contains("Helper.java"));
        assert!(from_main.contains("Holder.java"));
        assert!(from_main.contains("SinkUtil.java"));
    }

    #[test]
    fn handles_kotlin_expression_body_and_multiline_sink() {
        let main = r#"package com.test.app;
public class MainActivity extends Activity {
    void go() {
        String q = getIntent().getStringExtra("q");
        KtUtil.flow(q);
        String k = KtUtil.getInput(getIntent());
        KtSink.render(k);
    }
}"#;
        let kt_util = r#"package com.test.app
object KtUtil {
    fun getInput(intent: Intent): String = intent.getStringExtra("kt")
    fun flow(input: String) {
        val db: SQLiteDatabase? = null
        db?.rawQuery(
            "SELECT * FROM x WHERE y=" + input,
            null
        )
    }
}"#;
        let kt_sink = r#"package com.test.app
object KtSink {
    fun render(html: String) {
        val wv = WebView(null)
        wv.loadData(html, "text/html", "utf-8")
    }
}"#;
        let mut files = vec![
            make_result(
                "MainActivity.java",
                main,
                &[(line_with(main, "getStringExtra(\"q\")"), "SRC-INTENT-EXTRA")],
                &[],
            ),
            make_result(
                "KtUtil.kt",
                kt_util,
                &[(
                    line_with(kt_util, "getStringExtra(\"kt\")"),
                    "SRC-INTENT-EXTRA",
                )],
                &[(line_with(kt_util, "rawQuery("), "SQL-RAW")],
            ),
            make_result(
                "KtSink.kt",
                kt_sink,
                &[],
                &[(line_with(kt_sink, "wv.loadData"), "WV-LOADDATA")],
            ),
        ];

        let out = propagate(&mut files);
        assert!(
            out.flows
                .iter()
                .any(|f| f.sink.starts_with("SQL-RAW @KtUtil.kt") && f.cross_file),
            "multiline Kotlin sink missing: {:#?}",
            out.flows
        );
        assert!(
            out.flows
                .iter()
                .any(|f| f.sink.starts_with("WV-LOADDATA @KtSink.kt") && f.cross_file),
            "Kotlin expression-body return missing: {:#?}",
            out.flows
        );
    }
}
