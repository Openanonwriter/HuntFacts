//! What Windows has on record as installed: the uninstall lists (64-bit, 32-bit, and each user
//! whose registry is loaded) and the packaged apps registered for the machine. Registry only.

use std::path::Path;

use super::reg::{Key, Root, View};
use super::{acl, defend::number};
use crate::perm;
use crate::software::{in_store_folders, Facts, Package, Program};

const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

fn list(root: Root, base: &str, view: View, scope: &str, out: &mut Facts, errors: &mut Vec<String>) {
    let key = match Key::open(root, base, view) {
        Ok(Some(k)) => k,
        Ok(None) => return,
        Err(e) => {
            errors.push(format!("installed programs ({scope}): {e}"));
            return;
        }
    };
    for name in key.subkeys().unwrap_or_default() {
        let Ok(Some(k)) = Key::open(root, &format!("{base}\\{name}"), view) else { continue };
        let display = k.string("DisplayName").unwrap_or_default();
        if display.trim().is_empty() {
            out.unnamed += 1;
            continue;
        }
        let location = k.string("InstallLocation").unwrap_or_default().trim().trim_matches('"').to_string();
        let b = location.as_bytes();
        let checkable = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' && !location.contains('%');
        let exists = checkable.then(|| Path::new(&location).try_exists().ok()).flatten();
        // Who can change the folder matters where the program is everybody's, not in a user's own profile.
        let writers = if exists == Some(true) && scope.starts_with("machine") { acl::read(Path::new(&location)).map(|s| perm::putters(&s).into_iter().map(|w| acl::display(&w.sid)).collect()).unwrap_or_default() } else { Vec::new() };
        out.programs.push(Program {
            name: display.trim().to_string(),
            version: k.string("DisplayVersion").unwrap_or_default(),
            publisher: k.string("Publisher").unwrap_or_default(),
            scope: scope.to_string(),
            key: name,
            location,
            location_exists: exists,
            location_writers: writers,
            installed: k.string("InstallDate").unwrap_or_default(),
            system_component: k.value("SystemComponent").ok().flatten().as_ref().and_then(number) == Some(1),
        });
    }
}

pub fn collect(errors: &mut Vec<String>) -> Facts {
    let mut f = Facts::default();
    list(Root::Machine, UNINSTALL, View::Native64, "machine", &mut f, errors);
    list(Root::Machine, UNINSTALL, View::Wow32, "machine (32-bit)", &mut f, errors);
    if let Ok(Some(users)) = Key::open(Root::Users, "", View::Native64) {
        for sid in users.subkeys().unwrap_or_default().into_iter().filter(|s| (s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-")) && !s.ends_with("_Classes")) {
            list(Root::Users, &format!("{sid}\\{UNINSTALL}"), View::Native64, &format!("user {sid}"), &mut f, errors);
        }
    }
    f.programs.sort_by(|a, b| (a.name.to_lowercase(), &a.scope, &a.version).cmp(&(b.name.to_lowercase(), &b.scope, &b.version)));

    let repo = r"SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\PackageRepository\Packages";
    match Key::open(Root::Machine, repo, View::Native64) {
        Ok(Some(k)) => {
            for full_name in k.subkeys().unwrap_or_default() {
                let path = Key::open(Root::Machine, &format!("{repo}\\{full_name}"), View::Native64).ok().flatten().and_then(|p| p.string("Path")).unwrap_or_default();
                f.packages.push(Package { outside_store: !path.is_empty() && !in_store_folders(&path), full_name, path });
            }
        }
        Ok(None) => {}
        Err(e) => errors.push(format!("packaged apps: {e}")),
    }
    f.editor_extensions = editor_extensions();
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine() {
        let mut errors = Vec::new();
        let f = collect(&mut errors);
        // Every Windows has something installed for the machine and Windows' own packaged apps.
        assert!(f.programs.iter().any(|p| p.scope.starts_with("machine")) && f.programs.iter().all(|p| !p.name.is_empty()), "{errors:?}");
        assert!(f.packages.iter().any(|p| p.path.to_lowercase().contains(r"\windows\systemapps\") && !p.outside_store), "{} packages {errors:?}", f.packages.len());
    }
}

/// Editor extensions, from the list each editor keeps in the user's own extensions folder.
/// Another user's folder needs administrator and is skipped without it.
pub(crate) fn editor_extensions() -> Vec<crate::software::EditorExtension> {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let mut out = Vec::new();
    let Ok(users) = std::fs::read_dir(format!(r"{drive}\Users")) else { return out };
    for user in users.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) {
        let name = user.file_name().to_string_lossy().into_owned();
        for (folder, editor) in [(".vscode", "VS Code"), (".vscode-insiders", "VS Code Insiders"), (".cursor", "Cursor"), (".vscode-oss", "VSCodium"), (".windsurf", "Windsurf")] {
            let file = user.path().join(folder).join("extensions").join("extensions.json");
            if let Some(text) = std::fs::metadata(&file).ok().filter(|m| m.is_file() && m.len() < 16 * 1024 * 1024).and_then(|_| std::fs::read(&file).ok()) {
                out.extend(crate::software::parse_editor_extensions(&String::from_utf8_lossy(&text), &name, editor));
            }
        }
    }
    out
}
