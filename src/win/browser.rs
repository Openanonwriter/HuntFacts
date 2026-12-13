//! Browser extensions on disk and in policy, for the Chromium-family browsers. Files under each
//! Windows profile are read; a profile this run may not open is counted, not guessed at.

use std::path::{Path, PathBuf};

use super::reg::{Key, Root, View};
use crate::browser::{read_manifest, Extension, Facts, Forced};

/// The browser, its folder under a profile's local AppData, and its policy key.
const BROWSERS: &[(&str, &str, &str)] =
    &[("Chrome", r"Google\Chrome\User Data", r"Google\Chrome"), ("Edge", r"Microsoft\Edge\User Data", r"Microsoft\Edge"), ("Brave", r"BraveSoftware\Brave-Browser\User Data", r"BraveSoftware\Brave")];

fn dirs(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir).map(|rd| rd.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect()).unwrap_or_default();
    v.sort();
    v
}

fn name_of(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// A manifest is small; one that is not is left alone.
fn read_small(path: &Path) -> Option<String> {
    let md = std::fs::metadata(path).ok()?;
    if md.len() > 2 * 1024 * 1024 {
        return None;
    }
    std::fs::read(path).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn forced(root: Root, prefix: &str, scope: &str, out: &mut Vec<Forced>) {
    for &(browser, _, policy) in BROWSERS {
        let path = format!(r"{prefix}Software\Policies\{policy}\ExtensionInstallForcelist");
        if let Ok(Some(k)) = Key::open(root, &path, View::Native64) {
            for (_, v) in k.values().unwrap_or_default() {
                if let Some(entry) = v.as_str().filter(|s| !s.trim().is_empty()) {
                    out.push(Forced { browser, scope: scope.to_string(), entry: entry.trim().to_string() });
                }
            }
        }
    }
}

pub fn collect(errors: &mut Vec<String>) -> Facts {
    let mut f = Facts::default();
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    for user_dir in dirs(Path::new(&format!(r"{drive}\Users"))) {
        let user = name_of(&user_dir);
        for &(browser, data, _) in BROWSERS {
            let data_dir = user_dir.join("AppData").join("Local").join(data);
            // "Default", "Profile 1", ...: the folders that have an Extensions folder.
            for profile_dir in dirs(&data_dir) {
                for ext_dir in dirs(&profile_dir.join("Extensions")) {
                    // One folder per installed version; the last by name is the newest.
                    let Some(version_dir) = dirs(&ext_dir).pop() else { continue };
                    let Some(manifest) = read_small(&version_dir.join("manifest.json")) else {
                        f.unreadable += 1;
                        continue;
                    };
                    // The language the name is written in, for a name given as a message key.
                    let locale = crate::json::Json::parse(&manifest).ok().and_then(|m| m.get("default_locale").and_then(|l| l.as_str().map(String::from)));
                    let messages = locale.and_then(|l| read_small(&version_dir.join("_locales").join(l).join("messages.json")));
                    match read_manifest(&manifest, messages.as_deref()) {
                        Ok((name, version, permissions, update_url)) => {
                            f.extensions.push(Extension { browser, user: user.clone(), profile: name_of(&profile_dir), id: name_of(&ext_dir), name, version, permissions, update_url })
                        }
                        Err(_) => f.unreadable += 1,
                    }
                }
            }
        }
    }
    if f.unreadable > 0 {
        errors.push(format!("{} browser extension manifest(s) could not be read", f.unreadable));
    }
    forced(Root::Machine, "", "machine", &mut f.forced);
    if let Ok(Some(users)) = Key::open(Root::Users, "", View::Native64) {
        for sid in users.subkeys().unwrap_or_default().into_iter().filter(|s| (s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-")) && !s.ends_with("_Classes")) {
            forced(Root::Users, &format!("{sid}\\"), &format!("user {sid}"), &mut f.forced);
        }
    }
    f.extensions.sort_by(|a, b| (&a.user, a.browser, &a.profile, a.name.to_lowercase(), &a.id).cmp(&(&b.user, b.browser, &b.profile, b.name.to_lowercase(), &b.id)));
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine() {
        // Whatever browsers the machine has: nothing panics and every extension found has an id of its own form.
        let f = collect(&mut Vec::new());
        assert!(f.extensions.iter().all(|e| e.id.len() == 32 && e.id.chars().all(|c| c.is_ascii_lowercase())), "{:?}", f.extensions.iter().map(|e| &e.id).collect::<Vec<_>>());
    }
}
