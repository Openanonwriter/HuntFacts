//! Phase 3: browser extensions. Every extension in the Chromium-family browsers' profiles
//! (Chrome, Edge, Brave), read from its manifest, and extensions a policy forces in. The facts
//! come from `win::browser`; the manifest reading and the judgement are here and are tested on
//! any machine. Firefox is not read yet.

use crate::json::Json;
use crate::model::{Finding, Severity};

#[derive(Clone, Debug, Default)]
pub struct Extension {
    pub browser: &'static str,
    /// The Windows profile folder the browser profile is in ("ann").
    pub user: String,
    /// The browser profile ("Default", "Profile 1").
    pub profile: String,
    pub id: String,
    pub name: String,
    pub version: String,
    /// What it asks for: permissions, site access and the sites its scripts run on.
    pub permissions: Vec<String>,
    /// Where it updates from; None when the manifest names nowhere.
    pub update_url: Option<String>,
}

/// An extension a policy installs and the user cannot remove.
#[derive(Clone, Debug, Default)]
pub struct Forced {
    pub browser: &'static str,
    /// "machine" or "user S-1-5-21-..."
    pub scope: String,
    /// "id;update_url" as the policy has it.
    pub entry: String,
}

#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub extensions: Vec<Extension>,
    pub forced: Vec<Forced>,
    /// Manifests that could not be read.
    pub unreadable: u32,
}

/// Reads an extension's manifest. `messages` is the text of its default-language messages file,
/// for a name given as `__MSG_key__`.
pub fn read_manifest(manifest: &str, messages: Option<&str>) -> Result<(String, String, Vec<String>, Option<String>), String> {
    let m = Json::parse(manifest)?;
    let mut name = m.get("name").and_then(Json::as_str).unwrap_or("").to_string();
    if let Some(key) = name.strip_prefix("__MSG_").and_then(|k| k.strip_suffix("__")) {
        let found = messages.and_then(|t| Json::parse(t).ok()).and_then(|j| match j {
            // Message keys are not case sensitive.
            Json::Obj(o) => o.into_iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).and_then(|(_, v)| v.get("message").and_then(Json::as_str).map(String::from)),
            _ => None,
        });
        if let Some(n) = found {
            name = n;
        }
    }
    let mut perms: Vec<String> = Vec::new();
    for key in ["permissions", "host_permissions", "optional_host_permissions"] {
        perms.extend(m.get(key).map(Json::as_arr).unwrap_or(&[]).iter().filter_map(Json::as_str).map(String::from));
    }
    for script in m.get("content_scripts").map(Json::as_arr).unwrap_or(&[]) {
        perms.extend(script.get("matches").map(Json::as_arr).unwrap_or(&[]).iter().filter_map(Json::as_str).map(String::from));
    }
    perms.sort();
    perms.dedup();
    Ok((name, m.get("version").and_then(Json::as_str).unwrap_or("").to_string(), perms, m.get("update_url").and_then(Json::as_str).map(String::from)))
}

/// Access to every website: read and change whatever the user sees and types there.
pub fn all_sites(e: &Extension) -> bool {
    e.permissions.iter().any(|p| matches!(p.as_str(), "<all_urls>" | "*://*/*" | "http://*/*" | "https://*/*" | "*://*/"))
}

/// From the browser's own store, going by where it updates from.
pub fn from_store(e: &Extension) -> bool {
    e.update_url.as_deref().is_some_and(|u| {
        let u = u.to_lowercase();
        u.starts_with("https://clients2.google.com/service/update2/crx") || u.starts_with("https://edge.microsoft.com/extensionwebstorebase/v1/crx")
    })
}

fn finding(id: &'static str, severity: Severity, title: &str, evidence: String, why: &'static str, fix: &'static str, attack: &'static str) -> Finding {
    Finding { id, severity, title: title.into(), evidence, why, fix, attack, section: "browsers", shared: "" }
}

fn show(e: &Extension) -> String {
    format!("{} {} [{} of {}, {}] {}", if e.name.is_empty() { "(no name)" } else { &e.name }, e.version, e.browser, e.user, e.profile, e.id)
}

fn joined(mut v: Vec<String>, max: usize) -> String {
    v.sort();
    v.dedup();
    let more = v.len().saturating_sub(max);
    let mut s = v.into_iter().take(max).collect::<Vec<_>>().join("; ");
    if more > 0 {
        s.push_str(&format!("; and {more} more (see the EXTENSION lines)"));
    }
    s
}

pub fn judge(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    if !f.forced.is_empty() {
        out.push(finding(
            "HF-BRW-FORCED-EXTENSION",
            Severity::Medium,
            "Browser extension(s) installed by policy, which the user cannot remove",
            joined(f.forced.iter().map(|x| format!("{} [{}, {}]", x.entry, x.browser, x.scope)).collect(), 15),
            "An organisation that manages the machine does this for its own tools. On a machine nobody manages, a policy like this is how unwanted software pins an extension in place and keeps it there.",
            "On a managed machine: check it is one of yours. Otherwise remove the policy value and the extension.",
            "T1176",
        ));
    }
    let sideloaded: Vec<String> = f.extensions.iter().filter(|e| !from_store(e)).map(show).collect();
    if !sideloaded.is_empty() {
        out.push(finding(
            "HF-BRW-EXTENSION-NOT-FROM-STORE",
            Severity::Low,
            "Browser extension(s) that do not update from the browser's own store",
            joined(sideloaded, 15),
            "Loaded from a folder or another site: nobody reviewed it and the store cannot pull it. Developers' own extensions look like this, and so do ones dropped in by other software.",
            "Check each is wanted (the id is its folder name under the profile's Extensions folder).",
            "T1176",
        ));
    }
    let wide: Vec<String> = f.extensions.iter().filter(|e| all_sites(e)).map(show).collect();
    if !wide.is_empty() {
        out.push(finding(
            "HF-BRW-EXTENSION-ALL-SITES",
            Severity::Info,
            "Browser extension(s) that can read and change every website",
            joined(wide, 25),
            "Such an extension sees every page, password field and session the user has in that browser. Ad blockers and password managers need it; so does anything that steals sessions.",
            "Keep the ones the user knows and uses; remove the rest.",
            "T1176",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests() {
        let m = r#"{ "name": "__MSG_extName__", "version": "2.1.0", "manifest_version": 3,
            "permissions": ["storage", "tabs"], "host_permissions": ["<all_urls>"],
            "content_scripts": [{ "matches": ["https://*.example.com/*", "<all_urls>"], "js": ["a.js"] }],
            "update_url": "https://clients2.google.com/service/update2/crx" }"#;
        let msgs = r#"{ "EXTNAME": { "message": "Tidy Tabs" }, "other": { "message": "x" } }"#;
        let (name, version, perms, url) = read_manifest(m, Some(msgs)).unwrap();
        assert_eq!((name.as_str(), version.as_str()), ("Tidy Tabs", "2.1.0"));
        assert_eq!(perms, ["<all_urls>", "https://*.example.com/*", "storage", "tabs"]);
        assert_eq!(url.as_deref(), Some("https://clients2.google.com/service/update2/crx"));
        // No messages file: the key is what there is to show.
        assert_eq!(read_manifest(m, None).unwrap().0, "__MSG_extName__");
        assert_eq!(read_manifest(r#"{"name":"Plain","version":"1"}"#, None).unwrap(), ("Plain".to_string(), "1".to_string(), vec![], None));
        assert!(read_manifest("not json", None).is_err());
    }

    #[test]
    fn what_is_pointed_out() {
        let ext = |name: &str, perms: &[&str], url: Option<&str>| Extension {
            browser: "Chrome",
            user: "ann".into(),
            profile: "Default".into(),
            id: "a".repeat(32),
            name: name.into(),
            version: "1.0".into(),
            permissions: perms.iter().map(|s| s.to_string()).collect(),
            update_url: url.map(String::from),
        };
        let store = Some("https://clients2.google.com/service/update2/crx");
        let quiet = Facts { extensions: vec![ext("Docs Offline", &["storage"], store)], ..Default::default() };
        assert!(judge(&quiet).is_empty());
        let f = Facts {
            extensions: vec![ext("Blocker", &["<all_urls>"], store), ext("Dropped", &["tabs"], None), ext("Edge one", &["*://*/*"], Some("https://edge.microsoft.com/extensionwebstorebase/v1/crx"))],
            forced: vec![Forced { browser: "Chrome", scope: "machine".into(), entry: "abcdefgh;https://evil.example/u.xml".into() }],
            unreadable: 0,
        };
        let got: Vec<_> = judge(&f).into_iter().map(|x| (x.id, x.severity, x.evidence)).collect();
        let id = "a".repeat(32);
        assert_eq!(got, [
            ("HF-BRW-FORCED-EXTENSION", Severity::Medium, "abcdefgh;https://evil.example/u.xml [Chrome, machine]".to_string()),
            ("HF-BRW-EXTENSION-NOT-FROM-STORE", Severity::Low, format!("Dropped 1.0 [Chrome of ann, Default] {id}")),
            ("HF-BRW-EXTENSION-ALL-SITES", Severity::Info, format!("Blocker 1.0 [Chrome of ann, Default] {id}; Edge one 1.0 [Chrome of ann, Default] {id}")),
        ]);
    }
}
