//! AndroidManifest.xml + network-security-config analysis (the "first things first" step).

use crate::model::*;
use anyhow::{bail, Context, Result};
use roxmltree::{Document, Node, ParsingOptions};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const NS: &str = "http://schemas.android.com/apk/res/android";
const MANIFEST_FILE: &str = "AndroidManifest.xml";

pub struct ManifestResult {
    pub app: AppInfo,
    pub components: Vec<Component>,
    pub deep_links: Vec<DeepLink>,
    pub findings: Vec<Finding>,
}

fn a<'a, 'i>(n: &Node<'a, 'i>, name: &str) -> Option<&'a str> {
    n.attribute((NS, name))
}

fn truthy(v: Option<&str>) -> Option<bool> {
    v.map(|s| s.eq_ignore_ascii_case("true") || s == "0xffffffff" || s == "-1")
}

fn line_of(doc: &Document, n: &Node) -> usize {
    doc.text_pos_at(n.range().start).row as usize
}

fn qualify(pkg: &str, name: &str) -> String {
    if name.starts_with('.') {
        format!("{pkg}{name}")
    } else if !name.contains('.') {
        format!("{pkg}.{name}")
    } else {
        name.to_string()
    }
}

const DANGEROUS: &[&str] = &[
    "READ_CALENDAR",
    "WRITE_CALENDAR",
    "CAMERA",
    "READ_CONTACTS",
    "WRITE_CONTACTS",
    "GET_ACCOUNTS",
    "ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION",
    "ACCESS_BACKGROUND_LOCATION",
    "RECORD_AUDIO",
    "READ_PHONE_STATE",
    "READ_PHONE_NUMBERS",
    "CALL_PHONE",
    "READ_CALL_LOG",
    "WRITE_CALL_LOG",
    "ANSWER_PHONE_CALLS",
    "ADD_VOICEMAIL",
    "USE_SIP",
    "BODY_SENSORS",
    "ACTIVITY_RECOGNITION",
    "SEND_SMS",
    "RECEIVE_SMS",
    "READ_SMS",
    "RECEIVE_WAP_PUSH",
    "RECEIVE_MMS",
    "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE",
    "MANAGE_EXTERNAL_STORAGE",
    "READ_MEDIA_IMAGES",
    "READ_MEDIA_VIDEO",
    "READ_MEDIA_AUDIO",
    "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES",
    "QUERY_ALL_PACKAGES",
    "BIND_ACCESSIBILITY_SERVICE",
    "BIND_DEVICE_ADMIN",
    "WRITE_SETTINGS",
    "PACKAGE_USAGE_STATS",
    "READ_LOGS",
    "INSTALL_PACKAGES",
    "BIND_NOTIFICATION_LISTENER_SERVICE",
    "USE_BIOMETRIC",
    "USE_FINGERPRINT",
    "READ_MEDIA_VISUAL_USER_SELECTED",
    "SCHEDULE_EXACT_ALARM",
    "USE_FULL_SCREEN_INTENT",
];

fn perm_is_weak(pname: &str, custom: &[(String, String)]) -> bool {
    if let Some((_, lvl)) = custom.iter().find(|(n, _)| n == pname) {
        let l = lvl.to_ascii_lowercase();
        return !(l.contains("signature") || l == "0x2" || l == "2" || l.contains("internal"));
    }
    // not declared locally: system permissions are assumed adequate, unknown third-party names are not
    !pname.starts_with("android.permission.") && !pname.starts_with("android.Manifest.")
}

pub fn analyze(path: &Path, root: &Path) -> Result<ManifestResult> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    if bytes.starts_with(&[0x03, 0x00, 0x08, 0x00]) {
        bail!(
            "{} is binary AXML - decompile first (jadx / apktool)",
            path.display()
        );
    }
    let text = String::from_utf8_lossy(&bytes).to_string();
    let doc = Document::parse_with_options(
        &text,
        ParsingOptions {
            allow_dtd: true,
            ..Default::default()
        },
    )
    .context("parsing manifest XML")?;
    let m = doc.root_element();
    if m.tag_name().name() != "manifest" {
        bail!("root element is not <manifest>");
    }

    let mut app = AppInfo {
        package: m.attribute("package").unwrap_or("").to_string(),
        version_name: a(&m, "versionName").map(String::from),
        version_code: a(&m, "versionCode").map(String::from),
        ..Default::default()
    };
    let pkg = app.package.clone();
    let mut findings: Vec<Finding> = Vec::new();

    for n in m.children().filter(|n| n.is_element()) {
        match n.tag_name().name() {
            "uses-sdk" => {
                app.min_sdk = a(&n, "minSdkVersion").and_then(|v| v.parse().ok());
                app.target_sdk = a(&n, "targetSdkVersion").and_then(|v| v.parse().ok());
            }
            "uses-permission" | "uses-permission-sdk-23" => {
                if let Some(p) = a(&n, "name") {
                    app.permissions.push(p.to_string());
                }
            }
            "permission" => {
                if let Some(p) = a(&n, "name") {
                    app.custom_permissions.push((
                        p.to_string(),
                        a(&n, "protectionLevel").unwrap_or("normal").to_string(),
                    ));
                }
            }
            _ => {}
        }
    }
    app.permissions.sort();
    app.permissions.dedup();
    for p in &app.permissions {
        let short = p.rsplit('.').next().unwrap_or(p);
        if DANGEROUS.contains(&short) {
            app.dangerous_permissions.push(p.clone());
        }
    }
    let target = app.target_sdk.unwrap_or(1);
    let f = |id: &str, title: &str, sev: Severity, cwe: &str, node: Option<&Node>| {
        Finding::new(id, title, "Platform", sev, Confidence::High, cwe)
            .at(MANIFEST_FILE, node.map(|n| line_of(&doc, n)))
            .origin("manifest")
    };

    // ---------------------------------------------------------------- permissions
    for (name, lvl) in &app.custom_permissions {
        if perm_is_weak(name, &app.custom_permissions) {
            findings.push(
                f("MF-PERM-WEAK", &format!("Custom permission '{name}' has weak protectionLevel ({lvl})"), Severity::Medium, "CWE-276", None)
                    .desc("Any app can declare/hold a 'normal' (or user-grantable 'dangerous') permission, so components guarded by it are effectively unprotected.")
                    .fix("Use protectionLevel=\"signature\" for permissions guarding sensitive IPC.")
                    .dynamic("Install a test app that requests this permission and call the protected component."),
            );
        }
    }
    for p in &app.dangerous_permissions {
        let short = p.rsplit('.').next().unwrap_or(p);
        let (sev, note) = match short {
            "MANAGE_EXTERNAL_STORAGE"
            | "BIND_ACCESSIBILITY_SERVICE"
            | "REQUEST_INSTALL_PACKAGES"
            | "SYSTEM_ALERT_WINDOW"
            | "READ_LOGS"
            | "QUERY_ALL_PACKAGES"
            | "INSTALL_PACKAGES"
            | "BIND_DEVICE_ADMIN" => (Severity::Medium, "High-risk permission; justify or remove."),
            "WRITE_EXTERNAL_STORAGE" | "READ_EXTERNAL_STORAGE" => (
                Severity::Low,
                "Shared storage is readable/writable by other apps on older Android.",
            ),
            _ => (
                Severity::Info,
                "Dangerous (runtime) permission - verify least privilege.",
            ),
        };
        findings.push(
            f(
                "MF-PERM-DANGEROUS",
                &format!("Dangerous permission requested: {short}"),
                sev,
                "CWE-250",
                None,
            )
            .desc(note),
        );
    }

    // ---------------------------------------------------------------- SDK levels
    match app.target_sdk {
        Some(t) if t < 28 => findings.push(
            f("MF-TARGET-SDK-OLD", &format!("targetSdkVersion {t} is very old"), Severity::Medium, "CWE-1104", None)
                .desc("Old targets opt out of platform hardening (cleartext allowed by default, user CAs trusted, implicit exports, permissive storage, background limits).")
                .fix("Raise targetSdkVersion to a current API level and retest."),
        ),
        Some(t) if t < 33 => findings.push(
            f("MF-TARGET-SDK-OLD", &format!("targetSdkVersion {t} lags current platform behaviour"), Severity::Low, "CWE-1104", None).fix("Raise targetSdkVersion."),
        ),
        None => findings.push(f("MF-TARGET-SDK-MISSING", "targetSdkVersion not declared", Severity::Low, "CWE-1104", None)),
        _ => {}
    }
    if let Some(min) = app.min_sdk {
        if min < 24 {
            findings.push(
                f("MF-MIN-SDK-OLD", &format!("minSdkVersion {min} supports legacy Android"), Severity::Low, "CWE-1104", None)
                    .desc("Legacy releases lack newer protections (user-CA restrictions API 24, scoped storage, background limits) and run on devices with unpatched OS bugs.")
                    .fix("Raise minSdkVersion if the install base allows."),
            );
        }
    }

    // ---------------------------------------------------------------- <application>
    let mut components: Vec<Component> = Vec::new();
    let mut deep_links: Vec<DeepLink> = Vec::new();
    let application = m
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "application");
    if let Some(ap) = application {
        let debuggable = truthy(a(&ap, "debuggable")).unwrap_or(false);
        app.debuggable = debuggable;
        app.application_class = a(&ap, "name").map(|n| qualify(&pkg, n));
        app.network_security_config = a(&ap, "networkSecurityConfig").map(String::from);
        app.cleartext_attr = truthy(a(&ap, "usesCleartextTraffic"));
        let backup = truthy(a(&ap, "allowBackup"));
        app.allow_backup = backup;

        if debuggable {
            findings.push(
                f("MF-DEBUGGABLE", "Application is debuggable", Severity::High, "CWE-489", Some(&ap))
                    .desc("android:debuggable=true lets anyone with ADB attach a debugger, run-as into the sandbox and read all app data.")
                    .fix("Remove android:debuggable from release builds.")
                    .dynamic("adb shell run-as <pkg> ls; attach jdb (am start -D) or Android Studio debugger."),
            );
        }
        if truthy(a(&ap, "testOnly")).unwrap_or(false) {
            findings.push(f(
                "MF-TESTONLY",
                "Application marked testOnly",
                Severity::Medium,
                "CWE-489",
                Some(&ap),
            ));
        }
        let has_backup_rules =
            a(&ap, "fullBackupContent").is_some() || a(&ap, "dataExtractionRules").is_some();
        if backup.unwrap_or(true) {
            let sev = if has_backup_rules {
                Severity::Low
            } else {
                Severity::Medium
            };
            let how = if backup.is_none() {
                "allowBackup is not set (defaults to true)"
            } else {
                "allowBackup=true"
            };
            findings.push(
                Finding::new("MF-BACKUP", &format!("Backups enabled: {how}"), "Backup", sev, Confidence::High, "CWE-530")
                    .at(MANIFEST_FILE, Some(line_of(&doc, &ap)))
                    .desc(if has_backup_rules {
                        "Backup is enabled but custom backup/extraction rules exist; verify they exclude tokens, databases and shared_prefs."
                    } else {
                        "App data (databases, shared_prefs, files) can be extracted with adb backup / device transfer."
                    })
                    .fix("Set allowBackup=false or add fullBackupContent/dataExtractionRules excluding sensitive files.")
                    .dynamic("adb backup -noapk <pkg> (older Android) or inspect the cloud/transfer backup rules XML."),
            );
        }
        match (app.cleartext_attr, app.network_security_config.is_some()) {
            (Some(true), _) => findings.push(
                Finding::new("MF-CLEARTEXT", "Cleartext HTTP traffic permitted (usesCleartextTraffic=true)", "Network/TLS", Severity::Medium, Confidence::High, "CWE-319")
                    .at(MANIFEST_FILE, Some(line_of(&doc, &ap)))
                    .desc("The platform allows plain HTTP; traffic can be read and modified on the network.")
                    .fix("Set usesCleartextTraffic=false and use HTTPS only (or scope exceptions in network-security-config).")
                    .dynamic("Proxy traffic and filter for http:// flows."),
            ),
            (None, false) if target < 28 => findings.push(
                Finding::new("MF-CLEARTEXT", "Cleartext allowed by default (targetSdk < 28, no network-security-config)", "Network/TLS", Severity::Medium, Confidence::High, "CWE-319")
                    .at(MANIFEST_FILE, Some(line_of(&doc, &ap))),
            ),
            _ => {}
        }
        if app.network_security_config.is_none() && target < 24 {
            findings.push(
                Finding::new(
                    "MF-USER-CA",
                    "User-installed CAs trusted by default (targetSdk < 24)",
                    "Network/TLS",
                    Severity::Low,
                    Confidence::High,
                    "CWE-295",
                )
                .at(MANIFEST_FILE, Some(line_of(&doc, &ap)))
                .dynamic("Traffic interception needs only a user-installed CA."),
            );
        }
        if truthy(a(&ap, "requestLegacyExternalStorage")).unwrap_or(false) {
            findings.push(
                f(
                    "MF-LEGACY-STORAGE",
                    "requestLegacyExternalStorage opts out of scoped storage",
                    Severity::Low,
                    "CWE-926",
                    Some(&ap),
                )
                .title_cat("Storage"),
            );
        }
        if a(&ap, "sharedUserId").is_some() || m.attribute((NS, "sharedUserId")).is_some() {
            findings.push(f(
                "MF-SHARED-UID",
                "sharedUserId in use (deprecated)",
                Severity::Low,
                "CWE-266",
                Some(&ap),
            ));
        }
        if truthy(a(&ap, "extractNativeLibs")).unwrap_or(false) {
            findings.push(f(
                "MF-EXTRACT-NATIVE",
                "extractNativeLibs=true (native libs written to disk)",
                Severity::Info,
                "CWE-489",
                Some(&ap),
            ));
        }

        // ------------------------------------------------------------ components
        for c in ap.children().filter(|n| n.is_element()) {
            let kind = c.tag_name().name();
            if !matches!(
                kind,
                "activity" | "activity-alias" | "service" | "receiver" | "provider"
            ) {
                continue;
            }
            let Some(raw_name) = a(&c, "name") else {
                continue;
            };
            let name = qualify(&pkg, raw_name);
            let filters: Vec<Node> = c
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "intent-filter")
                .collect();
            let explicit = truthy(a(&c, "exported"));
            let has_filter = !filters.is_empty();
            let exported = match explicit {
                Some(v) => v,
                None if kind == "provider" => target <= 16,
                None => has_filter,
            };
            let permission = a(&c, "permission").map(String::from);
            let read_p = a(&c, "readPermission").map(String::from);
            let write_p = a(&c, "writePermission").map(String::from);
            let weak = [&permission, &read_p, &write_p]
                .iter()
                .filter_map(|p| p.as_ref())
                .any(|p| perm_is_weak(p, &app.custom_permissions));
            let mut actions = Vec::new();
            let mut launcher = false;
            for flt in &filters {
                let mut browsable = false;
                let mut schemes = BTreeSet::new();
                let mut hosts = BTreeSet::new();
                let mut paths = BTreeSet::new();
                let mut view = false;
                for e in flt.children().filter(|n| n.is_element()) {
                    match e.tag_name().name() {
                        "action" => {
                            if let Some(n) = a(&e, "name") {
                                actions.push(n.to_string());
                                if n == "android.intent.action.VIEW" {
                                    view = true;
                                }
                            }
                        }
                        "category" => match a(&e, "name") {
                            Some("android.intent.category.BROWSABLE") => browsable = true,
                            Some("android.intent.category.LAUNCHER") => launcher = true,
                            _ => {}
                        },
                        "data" => {
                            if let Some(s) = a(&e, "scheme") {
                                schemes.insert(s.to_string());
                            }
                            if let Some(h) = a(&e, "host") {
                                hosts.insert(h.to_string());
                            }
                            for k in [
                                "path",
                                "pathPrefix",
                                "pathPattern",
                                "pathAdvancedPattern",
                                "pathSuffix",
                            ] {
                                if let Some(p) = a(&e, k) {
                                    paths.insert(p.to_string());
                                }
                            }
                        }
                        _ => {}
                    }
                }
                let auto_verify = truthy(a(flt, "autoVerify")).unwrap_or(false);
                if let Some(prio) = a(flt, "priority").and_then(|p| p.parse::<i32>().ok()) {
                    if prio > 0 && matches!(kind, "receiver" | "service") {
                        findings.push(
                            f("MF-FILTER-PRIORITY", &format!("{kind} {name} uses elevated intent-filter priority ({prio})"), Severity::Low, "CWE-926", Some(flt))
                                .desc("High priority lets the component intercept ordered broadcasts / compete for implicit intents."),
                        );
                    }
                }
                if (view || browsable) && !schemes.is_empty() && exported {
                    let hosts_v: Vec<String> = if hosts.is_empty() {
                        vec![String::new()]
                    } else {
                        hosts.iter().cloned().collect()
                    };
                    let paths_v: Vec<String> = if paths.is_empty() {
                        vec![String::new()]
                    } else {
                        paths.iter().cloned().collect()
                    };
                    for s in &schemes {
                        for h in &hosts_v {
                            for p in &paths_v {
                                let p_clean = p.replace(".*", "x").replace('*', "x");
                                let url = if h.is_empty() {
                                    format!("{s}://")
                                } else {
                                    format!(
                                        "{s}://{h}{}{}",
                                        if p_clean.starts_with('/') || p_clean.is_empty() {
                                            ""
                                        } else {
                                            "/"
                                        },
                                        p_clean
                                    )
                                };
                                deep_links.push(DeepLink {
                                    url,
                                    scheme: s.clone(),
                                    component: name.clone(),
                                    browsable,
                                    auto_verify,
                                });
                            }
                        }
                    }
                    if (schemes.contains("http") || schemes.contains("https")) && !auto_verify {
                        findings.push(
                            f("MF-APPLINK-UNVERIFIED", &format!("http(s) deep link on {name} without autoVerify"), Severity::Low, "CWE-939", Some(flt))
                                .desc("Unverified web links can be claimed by other apps (link hijacking); users may get a chooser.")
                                .fix("Add android:autoVerify=\"true\" and host assetlinks.json.")
                                .dynamic("Install a second test app registering the same host/scheme and see which app wins."),
                        );
                    }
                }
            }
            actions.sort();
            actions.dedup();
            let comp = Component {
                kind: kind.to_string(),
                name: name.clone(),
                exported,
                exported_explicit: explicit,
                enabled: truthy(a(&c, "enabled")).unwrap_or(true),
                has_intent_filter: has_filter,
                launcher,
                permission: permission.clone(),
                read_permission: read_p.clone(),
                write_permission: write_p.clone(),
                permission_weak: weak,
                authorities: a(&c, "authorities")
                    .map(|s| s.split(';').map(String::from).collect())
                    .unwrap_or_default(),
                grant_uri_permissions: truthy(a(&c, "grantUriPermissions")).unwrap_or(false),
                actions,
                task_affinity: a(&c, "taskAffinity").map(String::from),
                launch_mode: a(&c, "launchMode").map(String::from),
                line: line_of(&doc, &c),
            };

            if exported && comp.enabled {
                let protected = permission.is_some()
                    || (kind == "provider" && (read_p.is_some() || write_p.is_some()));
                let implicit = explicit.is_none() && has_filter && kind != "provider";
                let (sev, title) = if protected && !weak {
                    (
                        Severity::Info,
                        format!("Exported {kind} {name} (protected by permission)"),
                    )
                } else if protected && weak {
                    (
                        Severity::Medium,
                        format!("Exported {kind} {name} guarded by a weak permission"),
                    )
                } else {
                    match kind {
                        "provider" => (
                            Severity::High,
                            format!("Exported ContentProvider {name} with no permission"),
                        ),
                        "service" => (
                            Severity::Medium,
                            format!("Exported service {name} with no permission"),
                        ),
                        "receiver" => (
                            Severity::Medium,
                            format!("Exported receiver {name} with no permission"),
                        ),
                        _ if launcher => (
                            Severity::Info,
                            format!("Launcher activity {name} (exported by design)"),
                        ),
                        _ => (
                            Severity::Low,
                            format!("Exported {kind} {name} with no permission"),
                        ),
                    }
                };
                let mut fd = Finding::new("MF-EXPORTED", &title, "Component Exposure", sev, Confidence::High, "CWE-926")
                    .at(MANIFEST_FILE, Some(comp.line))
                    .desc(format!(
                        "Any app on the device can invoke this {kind}{}. Treat every Intent extra, URI and Binder call it handles as attacker-controlled.",
                        if implicit { " (exported implicitly because it declares an intent-filter)" } else { "" }
                    ))
                    .fix("Set android:exported=\"false\" unless external access is required; otherwise protect with a signature-level permission and validate all inputs.");
                fd = fd.dynamic(match kind {
                    "provider" => format!(
                        "adb shell content query --uri content://{}/",
                        comp.authorities
                            .first()
                            .map(String::as_str)
                            .unwrap_or("<authority>")
                    ),
                    "service" => format!("adb shell am startservice -n {pkg}/{name}"),
                    "receiver" => format!("adb shell am broadcast -n {pkg}/{name}"),
                    _ => format!("adb shell am start -n {pkg}/{name}"),
                });
                findings.push(fd);
                if implicit && target >= 31 {
                    findings.push(
                        f("MF-IMPLICIT-EXPORT", &format!("{kind} {name} lacks explicit android:exported (required for targetSdk 31+)"), Severity::Low, "CWE-926", None)
                            .at(MANIFEST_FILE, Some(comp.line)),
                    );
                }
            }
            if kind == "provider" && comp.enabled {
                if comp.grant_uri_permissions && exported {
                    findings.push(
                        f("MF-PROVIDER-GRANT", &format!("Provider {name} uses grantUriPermissions=\"true\""), Severity::Medium, "CWE-266", Some(&c))
                            .desc("Blanket URI grants allow any URI of the provider to be delegated to other apps via Intent flags.")
                            .fix("Use <grant-uri-permission> with narrow path / pathPrefix instead of a global grant."),
                    );
                }
                for g in c
                    .children()
                    .filter(|n| n.is_element() && n.tag_name().name() == "grant-uri-permission")
                {
                    if a(&g, "pathPattern")
                        .map(|p| p == ".*" || p == "*")
                        .unwrap_or(false)
                        || a(&g, "path").map(|p| p == "/").unwrap_or(false)
                        || a(&g, "pathPrefix").map(|p| p == "/").unwrap_or(false)
                    {
                        findings.push(f(
                            "MF-PROVIDER-GRANT-BROAD",
                            &format!("Provider {name} grants access to all paths"),
                            Severity::Medium,
                            "CWE-266",
                            Some(&g),
                        ));
                    }
                }
            }
            if matches!(kind, "activity" | "activity-alias") && exported {
                let ta_empty = comp.task_affinity.as_deref() == Some("");
                let single_task = matches!(
                    comp.launch_mode.as_deref(),
                    Some("singleTask") | Some("singleInstance") | Some("2") | Some("3")
                );
                let odd_affinity = comp
                    .task_affinity
                    .as_deref()
                    .map(|t| !t.is_empty() && t != pkg)
                    .unwrap_or(false);
                if ta_empty || single_task || odd_affinity {
                    findings.push(
                        f("MF-TASK-HIJACK", &format!("Exported activity {name} has risky task settings (taskAffinity/launchMode)"), Severity::Low, "CWE-1021", Some(&c))
                            .desc("Custom taskAffinity or singleTask/singleInstance on exported activities enables task hijacking / StrandHogg-style overlays on older Android.")
                            .fix("Keep default affinity, prefer standard/singleTop, set taskAffinity=\"\" only on non-exported activities.")
                            .dynamic("Install a PoC app with the same taskAffinity and check whether it can take over the task stack."),
                    );
                }
            }
            components.push(comp);
        }
    }

    if let Some(r) = app.network_security_config.clone() {
        findings.extend(analyze_nsc(root, &r));
    }

    Ok(ManifestResult {
        app,
        components,
        deep_links,
        findings,
    })
}

trait TitleCat {
    fn title_cat(self, cat: &str) -> Self;
}
impl TitleCat for Finding {
    fn title_cat(mut self, cat: &str) -> Self {
        self.category = cat.into();
        self.masvs = masvs_for(cat).into();
        self
    }
}

fn analyze_nsc(root: &Path, reference: &str) -> Vec<Finding> {
    let name = reference
        .trim_start_matches("@xml/")
        .trim_start_matches('@');
    let want = format!("{name}.xml");
    let mut out = Vec::new();
    let found = walkdir::WalkDir::new(root)
        .into_iter()
        .filter_map(|e| e.ok())
        .find(|e| {
            e.file_name().to_string_lossy() == want && e.path().to_string_lossy().contains("xml")
        });
    let Some(entry) = found else {
        out.push(
            Finding::new(
                "NSC-MISSING",
                "network-security-config referenced but file not found",
                "Network/TLS",
                Severity::Info,
                Confidence::Low,
                "CWE-295",
            )
            .at(MANIFEST_FILE, None),
        );
        return out;
    };
    let rel = entry
        .path()
        .strip_prefix(root)
        .unwrap_or(entry.path())
        .to_string_lossy()
        .to_string();
    let Ok(text) = fs::read_to_string(entry.path()) else {
        return out;
    };
    let Ok(doc) = Document::parse_with_options(
        &text,
        ParsingOptions {
            allow_dtd: true,
            ..Default::default()
        },
    ) else {
        return out;
    };
    let ln = |n: &Node| doc.text_pos_at(n.range().start).row as usize;
    let mk = |id: &str, t: &str, s: Severity, n: &Node| {
        Finding::new(id, t, "Network/TLS", s, Confidence::High, "CWE-295")
            .at(&rel, Some(ln(n)))
            .origin("netsec")
    };
    let mut any_pin = false;
    for n in doc.descendants().filter(|n| n.is_element()) {
        let in_debug = n
            .ancestors()
            .any(|p| p.tag_name().name() == "debug-overrides");
        match n.tag_name().name() {
            "base-config" | "domain-config" => {
                if n.attribute("cleartextTrafficPermitted") == Some("true") {
                    let doms: Vec<_> = n
                        .children()
                        .filter(|c| c.tag_name().name() == "domain")
                        .filter_map(|c| c.text())
                        .map(|s| s.trim().to_string())
                        .collect();
                    let global = n.tag_name().name() == "base-config";
                    let scope = if global {
                        "globally".to_string()
                    } else {
                        format!("for {}", doms.join(", "))
                    };
                    out.push(
                        mk("NSC-CLEARTEXT", &format!("network-security-config permits cleartext {scope}"), if global { Severity::Medium } else { Severity::Low }, &n)
                            .fix("Disable cleartext or limit it to development hosts.")
                            .dynamic("Verify with a proxy whether the listed hosts are really contacted over HTTP."),
                    );
                }
            }
            "certificates" => {
                if n.attribute("src") == Some("user") {
                    let (sev, t) = if in_debug {
                        (
                            Severity::Info,
                            "network-security-config trusts user CAs in debug-overrides",
                        )
                    } else {
                        (
                            Severity::High,
                            "network-security-config trusts user-installed CAs",
                        )
                    };
                    out.push(
                        mk("NSC-USER-CA", t, sev, &n)
                            .desc("User-installed certificate authorities are trusted: any user (or malware with consent) can MITM TLS.")
                            .fix("Remove src=\"user\" from release trust anchors.")
                            .dynamic("Traffic interception only requires installing your proxy CA as a user certificate."),
                    );
                }
            }
            "pin-set" => any_pin = true,
            _ => {}
        }
    }
    if !any_pin {
        out.push(
            Finding::new("NSC-NO-PINNING", "No certificate pinning in network-security-config", "Network/TLS", Severity::Info, Confidence::Medium, "CWE-295")
                .at(&rel, None)
                .desc("No <pin-set> found. Check code-level pinning (OkHttp CertificatePinner / TrustKit) before concluding pinning is absent.")
                .dynamic("Try intercepting with a system-trusted proxy CA; if traffic fails, pinning is enforced elsewhere."),
        );
    }
    out
}
