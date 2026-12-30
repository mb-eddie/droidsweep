//! Shared data model: severities, findings, manifest structures and the final report.

use clap::ValueEnum;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
    pub fn bump(self) -> Self {
        match self {
            Severity::Info => Severity::Low,
            Severity::Low => Severity::Medium,
            Severity::Medium => Severity::High,
            s => s,
        }
    }
    pub fn ansi(self) -> &'static str {
        match self {
            Severity::Info => "\x1b[36m",
            Severity::Low => "\x1b[32m",
            Severity::Medium => "\x1b[33m",
            Severity::High => "\x1b[31m",
            Severity::Critical => "\x1b[1;35m",
        }
    }
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            _ => "note",
        }
    }
    pub const DESC: [Severity; 5] = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
    pub fn down(self) -> Self {
        match self {
            Confidence::High => Confidence::Medium,
            _ => Confidence::Low,
        }
    }
}

pub fn masvs_for(category: &str) -> &'static str {
    match category {
        "WebView" | "Intent/IPC" | "Platform" | "Component Exposure" => "MASVS-PLATFORM",
        "SQL Injection" | "Path Traversal" | "Deserialization" | "Code Execution" => "MASVS-CODE",
        "Cryptography" | "Hardcoded Secrets" => "MASVS-CRYPTO",
        "Network/TLS" => "MASVS-NETWORK",
        "Logging" | "Storage" | "Backup" => "MASVS-STORAGE",
        "Authentication" => "MASVS-AUTH",
        "Resilience" => "MASVS-RESILIENCE",
        _ => "MASVS-CODE",
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub category: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub cwe: String,
    pub masvs: String,
    pub origin: String,
    pub file: String,
    pub line: Option<usize>,
    pub snippet: Option<String>,
    pub description: String,
    pub remediation: String,
    pub dynamic_hint: String,
    pub tainted_by: Option<String>,
    pub exposed_via: Vec<String>,
    pub sanitizer_nearby: bool,
}

impl Finding {
    pub fn new(
        id: &str,
        title: &str,
        category: &str,
        severity: Severity,
        confidence: Confidence,
        cwe: &str,
    ) -> Self {
        Finding {
            id: id.into(),
            title: title.into(),
            category: category.into(),
            severity,
            confidence,
            cwe: cwe.into(),
            masvs: masvs_for(category).into(),
            origin: "manifest".into(),
            file: String::new(),
            line: None,
            snippet: None,
            description: String::new(),
            remediation: String::new(),
            dynamic_hint: String::new(),
            tainted_by: None,
            exposed_via: vec![],
            sanitizer_nearby: false,
        }
    }
    pub fn at(mut self, file: &str, line: Option<usize>) -> Self {
        self.file = file.into();
        self.line = line;
        self
    }
    pub fn origin(mut self, o: &str) -> Self {
        self.origin = o.into();
        self
    }
    pub fn desc(mut self, s: impl Into<String>) -> Self {
        self.description = s.into();
        self
    }
    pub fn fix(mut self, s: &str) -> Self {
        self.remediation = s.into();
        self
    }
    pub fn dynamic(mut self, s: impl Into<String>) -> Self {
        self.dynamic_hint = s.into();
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DeepLink {
    pub url: String,
    pub scheme: String,
    pub component: String,
    pub browsable: bool,
    pub auto_verify: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Component {
    pub kind: String,
    pub name: String,
    pub exported: bool,
    pub exported_explicit: Option<bool>,
    pub enabled: bool,
    pub has_intent_filter: bool,
    pub launcher: bool,
    pub permission: Option<String>,
    pub read_permission: Option<String>,
    pub write_permission: Option<String>,
    pub permission_weak: bool,
    pub authorities: Vec<String>,
    pub grant_uri_permissions: bool,
    pub actions: Vec<String>,
    pub task_affinity: Option<String>,
    pub launch_mode: Option<String>,
    pub line: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AppInfo {
    pub package: String,
    pub version_name: Option<String>,
    pub version_code: Option<String>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub debuggable: bool,
    pub allow_backup: Option<bool>,
    pub cleartext_attr: Option<bool>,
    pub network_security_config: Option<String>,
    pub application_class: Option<String>,
    pub permissions: Vec<String>,
    pub dangerous_permissions: Vec<String>,
    pub custom_permissions: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceSample {
    pub kind: String,
    pub file: String,
    pub line: usize,
    pub snippet: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SourceInventory {
    pub counts: BTreeMap<String, usize>,
    pub samples: Vec<SourceSample>,
    pub intent_extra_keys: BTreeMap<String, Vec<String>>,
    pub query_params: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Protection {
    pub name: String,
    pub detected: bool,
    pub evidence: usize,
    pub implication: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttackPath {
    pub component: String,
    pub component_kind: String,
    pub file: String,
    pub permission: Option<String>,
    pub sources: Vec<String>,
    pub sinks: Vec<String>,
    pub tainted_sinks: usize,
    pub helper_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TaintFlow {
    pub source: String,
    pub sink: String,
    pub path: Vec<String>,
    pub files: Vec<String>,
    pub cross_file: bool,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, Serialize)]
pub struct DynStep {
    pub priority: u8,
    pub title: String,
    pub why: String,
    pub tools: Vec<String>,
    pub commands: Vec<String>,
    pub related: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Stats {
    pub files_scanned: usize,
    pub code_files: usize,
    pub lines_scanned: usize,
    pub files_skipped_library: usize,
    pub files_skipped_large: usize,
    pub rules_loaded: usize,
    pub obfuscation_ratio: f64,
    pub duration_ms: u128,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: String,
    pub version: String,
    pub generated_utc: String,
    pub target: String,
    pub root: String,
    pub app: AppInfo,
    pub stats: Stats,
    pub components: Vec<Component>,
    pub deep_links: Vec<DeepLink>,
    pub findings: Vec<Finding>,
    pub suppressed_low_confidence: usize,
    pub sources: SourceInventory,
    pub attack_paths: Vec<AttackPath>,
    pub taint_flows: Vec<TaintFlow>,
    pub protections: Vec<Protection>,
    pub hosts: Vec<String>,
    pub cleartext_urls: Vec<String>,
    pub firebase_urls: Vec<String>,
    pub native_libs: Vec<String>,
    pub native_jni: Vec<String>,
    pub embedded_code: Vec<String>,
    pub reflection_targets: Vec<String>,
    pub frameworks: Vec<String>,
    pub dynamic_plan: Vec<DynStep>,
    pub limitations: Vec<String>,
}
