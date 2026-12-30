//! Project-wide heuristic taint propagation.
//!
//! Each code file is reduced to a compact set of facts (methods, assignments,
//! call sites, fields, sources and sink references) while it is scanned.  This
//! module links those facts across files/methods and propagates attacker-
//! controlled tags from sources to sinks.  It is intentionally conservative:
//! it is a triage aid, not a sound whole-program data-flow analysis.

use crate::model::{Confidence, TaintFlow};
use crate::scanner::FileResult;
use std::collections::{BTreeSet, HashMap, VecDeque};

#[derive(Clone, Debug)]
pub struct ParamDef {
    pub name: String,
    pub ty: Option<String>,
}

#[derive(Clone, Debug)]
pub struct MethodDef {
    pub class: String,
    pub name: String,
    pub params: Vec<ParamDef>,
    pub start_line: usize,
    pub end_line: usize,
    pub body_start: usize,
    pub body_end: usize,
    pub is_ctor: bool,
    /// Kotlin expression body (`= expr`): the value flows to the return symbol.
    pub expr_body: bool,
    /// Local / parameter name -> simple type name (used to resolve receivers).
    pub var_types: HashMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct EdgeFact {
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub desc: Option<String>,
    /// File owning the destination symbol, when known (fields can live in another file).
    pub to_file: Option<String>,
}

#[derive(Clone, Debug)]
pub struct CallFact {
    pub line: usize,
    pub callee: String,
    pub receiver: Option<String>,
    pub receiver_type: Option<String>,
    pub is_ctor: bool,
    pub args: Vec<Vec<String>>,
    pub arg_inline: Vec<Option<String>>,
    pub lhs: Vec<String>,
    /// Reflection target extracted from a constant name, if this is invoke/newInstance.
    pub reflect_target: Option<(Option<String>, String)>,
}

#[derive(Clone, Debug)]
pub struct SeedFact {
    pub sym: String,
    pub tag: String,
    /// Optional propagation-step label for seeds that enter at a field store or parameter.
    pub via: Option<String>,
}

#[derive(Clone, Debug)]
pub struct SinkFact {
    pub hit_index: usize,
    pub syms: Vec<String>,
    pub line: usize,
    pub rule: String,
    pub inline_source: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct FileFacts {
    pub file: String,
    pub class: String,
    pub methods: Vec<MethodDef>,
    pub fields: HashMap<String, Option<String>>,
    pub seeds: Vec<SeedFact>,
    pub edges: Vec<EdgeFact>,
    pub calls: Vec<CallFact>,
    pub sinks: Vec<SinkFact>,
}

pub fn local_sym(file: &str, method: usize, name: &str) -> String {
    format!("{file}#m{method}.{name}")
}

pub fn return_sym(file: &str, method: usize) -> String {
    format!("{file}#m{method}.<return>")
}

pub fn field_sym(class: &str, name: &str) -> String {
    // Simple class names keep field references resolvable across declarations
    // (`Helper helper; helper.data`) and the declaring file without a full type solver.
    format!("@F:{}:{name}", class_simple(class))
}

pub fn class_simple(class: &str) -> &str {
    class.rsplit('.').next().unwrap_or(class)
}

#[derive(Clone, Debug)]
struct Tag {
    source: String,
    path: Vec<String>,
    files: Vec<String>,
    last_file: String,
    cross_file: bool,
}

#[derive(Clone, Debug)]
struct Adj {
    to: String,
    desc: Option<String>,
    to_file: String,
}

#[derive(Default)]
pub struct TaintResult {
    pub flows: Vec<TaintFlow>,
    /// file -> files whose methods it calls (used to expand attack paths).
    pub call_graph: HashMap<String, BTreeSet<String>>,
}

const MAX_HOPS: usize = 14;
const MAX_UPDATES: usize = 2_000_000;

fn method_display(m: &MethodDef) -> String {
    let cls = class_simple(&m.class);
    if m.is_ctor {
        format!("{cls}.<init>")
    } else {
        format!("{cls}.{}", m.name)
    }
}

pub fn propagate(files: &mut [FileResult]) -> TaintResult {
    // facts are indexed in the same order as files; only code files have them.
    let mut fact_idx: Vec<usize> = Vec::new();
    for (i, f) in files.iter().enumerate() {
        if f.facts.is_some() {
            fact_idx.push(i);
        }
    }
    let fact_count = fact_idx.len();
    if fact_count == 0 {
        return TaintResult::default();
    }
    let mut facts: Vec<&FileFacts> = Vec::with_capacity(fact_count);
    for &fi in &fact_idx {
        facts.push(files[fi].facts.as_ref().unwrap());
    }

    let mut class_to_file: HashMap<String, String> = HashMap::new();
    for f in &facts {
        if !f.class.is_empty() {
            class_to_file
                .entry(f.class.clone())
                .or_insert_with(|| f.file.clone());
            class_to_file
                .entry(class_simple(&f.class).to_string())
                .or_insert_with(|| f.file.clone());
        }
    }

    // method lookup tables
    let mut by_class_name: HashMap<(String, String), Vec<(usize, usize)>> = HashMap::new();
    let mut by_name: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    for (fi, f) in facts.iter().enumerate() {
        for (mi, m) in f.methods.iter().enumerate() {
            by_class_name
                .entry((m.class.clone(), m.name.clone()))
                .or_default()
                .push((fi, mi));
            by_name.entry(m.name.clone()).or_default().push((fi, mi));
        }
    }

    let mut adj: HashMap<String, Vec<Adj>> = HashMap::new();
    let mut add_edge = |from: &str, to: &str, desc: Option<String>, to_file: &str| {
        if from == to || from.is_empty() || to.is_empty() {
            return;
        }
        adj.entry(from.to_string()).or_default().push(Adj {
            to: to.to_string(),
            desc,
            to_file: to_file.to_string(),
        });
    };

    // 1. intra-file edges
    for f in &facts {
        for e in &f.edges {
            for from in &e.from {
                for to in &e.to {
                    let to_file = if let Some(tf) = &e.to_file {
                        tf.clone()
                    } else if let Some(cls) = to
                        .strip_prefix("@F:")
                        .and_then(|x| x.split_once(':').map(|(c, _)| c))
                    {
                        class_to_file
                            .get(cls)
                            .cloned()
                            .unwrap_or_else(|| f.file.clone())
                    } else {
                        f.file.clone()
                    };
                    add_edge(from, to, e.desc.clone(), &to_file);
                }
            }
        }
    }

    // 2. resolve cross-method / cross-file calls
    let mut call_graph: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut inline_seeds: Vec<(String, String, String, String)> = Vec::new(); // sym, tag, caller file, callee file
    for f in facts.iter() {
        for call in &f.calls {
            let targets = resolve_call(f, call, &facts, &by_class_name, &by_name);
            for (tfi, tmi) in targets {
                let tf = facts[tfi];
                let tm = &tf.methods[tmi];
                if tf.file != f.file {
                    call_graph
                        .entry(f.file.clone())
                        .or_default()
                        .insert(tf.file.clone());
                }
                // Arguments -> callee parameters.
                for (ai, arg_syms) in call.args.iter().enumerate() {
                    if let Some(p) = tm.params.get(ai) {
                        let psym = local_sym(&tf.file, tmi, &p.name);
                        let desc = Some(format!(
                            "call {}(arg '{}') @{}:L{} -> {}:L{}",
                            method_display(tm),
                            p.name,
                            f.file,
                            call.line,
                            tf.file,
                            tm.start_line
                        ));
                        for s in arg_syms {
                            add_edge(s, &psym, desc.clone(), &tf.file);
                        }
                        if let Some(Some(tag)) = call.arg_inline.get(ai) {
                            inline_seeds.push((
                                psym.clone(),
                                tag.clone(),
                                f.file.clone(),
                                tf.file.clone(),
                            ));
                        }
                    }
                }
                // Callee return value -> assignment target.
                if !call.lhs.is_empty() && !tm.is_ctor {
                    let rsym = return_sym(&tf.file, tmi);
                    let desc = Some(format!(
                        "return {} @{}:L{} -> @{}:L{}",
                        method_display(tm),
                        tf.file,
                        tm.start_line,
                        f.file,
                        call.line
                    ));
                    for lhs in &call.lhs {
                        add_edge(&rsym, lhs, desc.clone(), &f.file);
                    }
                }
            }
            // Reflection resolution: try constant method names and argument mapping.
            if let Some((ref cls_hint, ref target_name)) = call.reflect_target {
                let refl_targets = resolve_reflection(
                    f,
                    cls_hint.as_deref(),
                    target_name,
                    &by_class_name,
                    &by_name,
                );
                let arg_offset = if call.callee == "invoke" { 1 } else { 0 };
                for (tfi, tmi) in refl_targets {
                    let tf = facts[tfi];
                    let tm = &tf.methods[tmi];
                    if tf.file != f.file {
                        call_graph
                            .entry(f.file.clone())
                            .or_default()
                            .insert(tf.file.clone());
                    }
                    for (ai, arg_syms) in call.args.iter().enumerate() {
                        if ai < arg_offset {
                            continue;
                        }
                        if let Some(p) = tm.params.get(ai - arg_offset) {
                            let psym = local_sym(&tf.file, tmi, &p.name);
                            let desc = Some(format!(
                                "reflective call {}(arg '{}') @{}:L{} -> {}:L{}",
                                method_display(tm),
                                p.name,
                                f.file,
                                call.line,
                                tf.file,
                                tm.start_line
                            ));
                            for s in arg_syms {
                                add_edge(s, &psym, desc.clone(), &tf.file);
                            }
                        }
                    }
                    if !call.lhs.is_empty() {
                        let rsym = return_sym(&tf.file, tmi);
                        let desc = Some(format!(
                            "reflective return {} @{}:L{} -> @{}:L{}",
                            method_display(tm),
                            tf.file,
                            tm.start_line,
                            f.file,
                            call.line
                        ));
                        for lhs in &call.lhs {
                            add_edge(&rsym, lhs, desc.clone(), &f.file);
                        }
                    }
                }
            }
        }
    }

    // 3. seeds
    let mut map: HashMap<String, Tag> = HashMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for f in &facts {
        for s in &f.seeds {
            let path: Vec<String> = s.via.iter().cloned().collect();
            add_seed(
                &mut map,
                &mut queue,
                s.sym.clone(),
                s.tag.clone(),
                path,
                vec![f.file.clone()],
                f.file.clone(),
                false,
            );
        }
    }
    for (sym, tag, caller_file, callee_file) in inline_seeds {
        let cross = caller_file != callee_file;
        let files = if cross {
            vec![caller_file, callee_file.clone()]
        } else {
            vec![callee_file.clone()]
        };
        add_seed(
            &mut map,
            &mut queue,
            sym,
            tag,
            vec!["inline source argument".to_string()],
            files,
            callee_file,
            cross,
        );
    }

    // 4. BFS propagation
    let mut updates = 0usize;
    while let Some(sym) = queue.pop_front() {
        let Some(tag) = map.get(&sym).cloned() else {
            continue;
        };
        let Some(outs) = adj.get(&sym) else { continue };
        if tag.path.len() >= MAX_HOPS {
            continue;
        }
        for e in outs {
            if updates >= MAX_UPDATES {
                break;
            }
            if map.contains_key(&e.to) {
                continue;
            }
            updates += 1;
            let mut path = tag.path.clone();
            if let Some(d) = &e.desc {
                path.push(d.clone());
            }
            let mut files_list = tag.files.clone();
            let cross = tag.cross_file || e.to_file != tag.last_file;
            if e.to_file != tag.last_file
                && files_list.last().map(|s| s != &e.to_file).unwrap_or(true)
            {
                files_list.push(e.to_file.clone());
            }
            let t = Tag {
                source: tag.source.clone(),
                path,
                files: files_list,
                last_file: e.to_file.clone(),
                cross_file: cross,
            };
            map.insert(e.to.clone(), t);
            queue.push_back(e.to.clone());
        }
    }

    // 5. apply to sinks + collect flows
    let mut flows: Vec<TaintFlow> = Vec::new();
    let mut flow_seen: BTreeSet<(String, String, String)> = BTreeSet::new();
    for (fi, f) in facts.iter().enumerate() {
        let file_idx = fact_idx[fi];
        for sink in &f.sinks {
            // Skip out-of-range (shouldn't happen).
            if sink.hit_index >= files[file_idx].hits.len() {
                continue;
            }
            let mut best: Option<&Tag> = None;
            for s in &sink.syms {
                if let Some(t) = map.get(s) {
                    let better = match best {
                        None => true,
                        Some(b) => {
                            let key_t = (
                                t.cross_file,
                                std::cmp::Reverse(t.path.len()),
                                &t.source,
                                &t.path,
                            );
                            let key_b = (
                                b.cross_file,
                                std::cmp::Reverse(b.path.len()),
                                &b.source,
                                &b.path,
                            );
                            key_t > key_b
                        }
                    };
                    if better {
                        best = Some(t);
                    }
                }
            }
            let mut source_tag = best.map(|t| {
                (
                    t.source.clone(),
                    t.path.clone(),
                    t.files.clone(),
                    t.cross_file,
                )
            });
            if source_tag.is_none() {
                if let Some(inline) = &sink.inline_source {
                    source_tag = Some((inline.clone(), vec![], vec![f.file.clone()], false));
                }
            }
            if let Some((source, path, mut flow_files, graph_cross)) = source_tag {
                let hit = &mut files[file_idx].hits[sink.hit_index];
                let display = if path.is_empty() {
                    source.clone()
                } else {
                    format!("{} -> {}", source, path.join(" -> "))
                };
                let full = format!("{display} => {} @{}:L{}", sink.rule, f.file, sink.line);
                let cross = graph_cross
                    || flow_files.iter().any(|x| x != &f.file)
                    || source
                        .split_once(" @")
                        .and_then(|(_, rest)| rest.split_once(':'))
                        .map(|(src_file, _)| src_file != f.file)
                        .unwrap_or(false);
                if cross || hit.tainted_by.is_none() {
                    hit.tainted_by = Some(full);
                }
                hit.confidence = if hit.sanitizer {
                    Confidence::Medium
                } else {
                    Confidence::High
                };
                if flow_files.last().map(|x| x != &f.file).unwrap_or(true) {
                    flow_files.push(f.file.clone());
                }
                let key = (source.clone(), sink.rule.clone(), path.join("->"));
                if flow_seen.insert(key) {
                    flows.push(TaintFlow {
                        source,
                        sink: format!("{} @{}:L{}", sink.rule, f.file, sink.line),
                        path,
                        files: flow_files,
                        cross_file: cross,
                        confidence: if hit.sanitizer {
                            Confidence::Medium
                        } else {
                            Confidence::High
                        },
                    });
                }
            }
        }
    }
    flows.sort_by(|a, b| {
        b.cross_file
            .cmp(&a.cross_file)
            .then(a.source.cmp(&b.source))
            .then(a.sink.cmp(&b.sink))
    });

    TaintResult { flows, call_graph }
}

#[allow(clippy::too_many_arguments)]
fn add_seed(
    map: &mut HashMap<String, Tag>,
    queue: &mut VecDeque<String>,
    sym: String,
    source: String,
    path: Vec<String>,
    files_list: Vec<String>,
    last_file: String,
    cross: bool,
) {
    if sym.is_empty() || map.contains_key(&sym) {
        return;
    }
    let t = Tag {
        source,
        path,
        files: files_list,
        last_file,
        cross_file: cross,
    };
    map.insert(sym.clone(), t);
    queue.push_back(sym);
}

fn add_target(out: &mut Vec<(usize, usize)>, p: (usize, usize)) {
    if !out.contains(&p) {
        out.push(p);
    }
}

fn resolve_call(
    f: &FileFacts,
    call: &CallFact,
    facts: &[&FileFacts],
    by_class_name: &HashMap<(String, String), Vec<(usize, usize)>>,
    by_name: &HashMap<String, Vec<(usize, usize)>>,
) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();

    if call.is_ctor {
        let want = class_simple(&call.callee).to_string();
        for (key, list) in by_class_name {
            if key.1 == "<init>" && class_simple(&key.0) == want {
                for &p in list {
                    add_target(&mut out, p);
                }
            }
        }
        return out;
    }

    // Try same class first (unqualified or this.receiver).
    let same_class = matches!(call.receiver.as_deref(), None | Some("this"));
    if same_class {
        if let Some(list) = by_class_name.get(&(f.class.clone(), call.callee.clone())) {
            for &p in list {
                add_target(&mut out, p);
            }
        }
        if !out.is_empty() {
            return out;
        }
    }

    // Receiver type hint (declared variable type, field type or static class name).
    let rtype = call.receiver_type.as_deref().map(strip_generics);
    if let Some(rt) = rtype {
        let rt_simple = class_simple(&rt);
        for (key, list) in by_class_name {
            if key.1 != call.callee {
                continue;
            }
            if key.0 == rt || class_simple(&key.0) == rt_simple {
                for &p in list {
                    add_target(&mut out, p);
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    }

    // Static / qualified call whose receiver looks like a class name.
    if let Some(recv) = &call.receiver {
        if recv
            .chars()
            .next()
            .map(|c| c.is_ascii_uppercase())
            .unwrap_or(false)
            || recv.contains('.')
        {
            let want = class_simple(recv.trim_end_matches(".class"));
            for (key, list) in by_class_name {
                if key.1 == call.callee && keys_class_matches(&key.0, want) {
                    for &p in list {
                        add_target(&mut out, p);
                    }
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }

    // Fallbacks: same class without receiver hint, then unique method name.
    if let Some(list) = by_class_name.get(&(f.class.clone(), call.callee.clone())) {
        for &p in list {
            add_target(&mut out, p);
        }
        if !out.is_empty() {
            return out;
        }
    }
    if let Some(list) = by_name.get(&call.callee) {
        if list.len() == 1 {
            add_target(&mut out, list[0]);
        } else if !list.is_empty() {
            // Same method name in a few classes: fan out only if the receiver is unknown
            // and there is a single implementation with a matching parameter count.
            let argc = call.args.len();
            let mut matching: Vec<(usize, usize)> = Vec::new();
            for &(fi, mi) in list {
                if let Some(m) = facts.get(fi).and_then(|x| x.methods.get(mi)) {
                    if m.params.len() == argc {
                        matching.push((fi, mi));
                    }
                }
            }
            if matching.len() == 1 {
                add_target(&mut out, matching[0]);
            }
        }
    }
    out
}

fn resolve_reflection(
    f: &FileFacts,
    cls_hint: Option<&str>,
    target_name: &str,
    by_class_name: &HashMap<(String, String), Vec<(usize, usize)>>,
    by_name: &HashMap<String, Vec<(usize, usize)>>,
) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    if let Some(h) = cls_hint {
        let hint = strip_generics(h);
        let want = class_simple(&hint);
        for (key, list) in by_class_name {
            if key.1 == target_name && keys_class_matches(&key.0, want) {
                for &p in list {
                    if !out.contains(&p) {
                        out.push(p);
                    }
                }
            }
        }
    }
    if out.is_empty() {
        if let Some(list) = by_class_name.get(&(f.class.clone(), target_name.to_string())) {
            out.extend(list.iter().copied());
        }
    }
    if out.is_empty() {
        if let Some(list) = by_name.get(target_name) {
            if list.len() == 1 {
                out.push(list[0]);
            }
        }
    }
    out
}

fn keys_class_matches(full: &str, want_simple: &str) -> bool {
    full == want_simple
        || class_simple(full) == want_simple
        || full.ends_with(&format!(".{want_simple}"))
}

pub fn strip_generics(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut depth = 0i32;
    for c in s.chars() {
        match c {
            '<' => depth += 1,
            '>' => depth = (depth - 1).max(0),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out.trim()
        .trim_start_matches("? extends ")
        .trim_start_matches("? super ")
        .trim()
        .to_string()
}

/// Utility used by extraction: split a parameter list or argument list at top-level commas.
pub fn split_top_level(s: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut angle = 0i32;
    let mut quote: Option<char> = None;
    let mut esc = false;
    for c in s.chars() {
        if let Some(q) = quote {
            cur.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' | '`' => {
                quote = Some(c);
                cur.push(c);
            }
            '(' | '[' | '{' => {
                depth += 1;
                cur.push(c);
            }
            ')' | ']' | '}' => {
                depth = (depth - 1).max(0);
                cur.push(c);
            }
            '<' => {
                angle += 1;
                cur.push(c);
            }
            '>' => {
                angle = (angle - 1).max(0);
                cur.push(c);
            }
            c if c == sep && depth == 0 && angle == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}
