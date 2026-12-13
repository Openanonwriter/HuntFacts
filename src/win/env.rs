//! Environment variables as stored: the machine's, and those of each user whose registry is
//! loaded. For the search paths, each folder is looked at: is it there, who can write to it.

use std::path::Path;

use super::acl;
use super::reg::{Key, Root, Value, View};
use crate::env::{Facts, PathEntry, Var};
use crate::harden::expand;
use crate::perm;

fn read(root: Root, path: &str, scope: &str, f: &mut Facts) {
    let Ok(Some(k)) = Key::open(root, path, View::Native64) else { return };
    for (name, value) in k.values().unwrap_or_default() {
        let value = match value {
            Value::Str(s) | Value::Expand(s) => s,
            Value::Multi(m) => m.join(";"),
            Value::Dword(n) => n.to_string(),
            _ => continue,
        };
        if name.is_empty() {
            continue;
        }
        if matches!(name.to_uppercase().as_str(), "PATH" | "PSMODULEPATH") {
            for folder in value.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                let full = expand(folder.trim_matches('"'), &|n| std::env::var(n).ok());
                let b = full.as_bytes();
                let local = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' && !full.contains('%');
                let exists = local.then(|| Path::new(&full).try_exists().ok()).flatten();
                let writers = if exists == Some(true) { acl::read(Path::new(&full)).map(|s| perm::putters(&s).into_iter().map(|w| acl::display(&w.sid)).collect()).unwrap_or_default() } else { Vec::new() };
                f.paths.push(PathEntry { scope: scope.to_string(), variable: name.clone(), folder: full, exists, writers });
            }
        }
        f.vars.push(Var { scope: scope.to_string(), name, value });
    }
}

pub fn collect() -> Facts {
    let mut f = Facts::default();
    read(Root::Machine, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "machine", &mut f);
    if let Ok(Some(users)) = Key::open(Root::Users, "", View::Native64) {
        for sid in users.subkeys().unwrap_or_default().into_iter().filter(|s| (s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-")) && !s.ends_with("_Classes")) {
            // The account's name with its SID: a bare SID tells a reader nothing.
            read(Root::Users, &format!("{sid}\\Environment"), &format!("user {}", super::acl::display(&sid)), &mut f);
        }
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine() {
        let f = collect();
        // The machine's PATH has System32 on it, there and closed to users.
        let sys = f.paths.iter().find(|p| p.scope == "machine" && p.variable.eq_ignore_ascii_case("Path") && p.folder.to_lowercase().ends_with(r"\system32")).expect("System32 on the PATH");
        assert!(sys.exists == Some(true) && sys.writers.is_empty(), "{sys:?}");
        assert!(f.vars.iter().any(|v| v.scope == "machine" && v.name.eq_ignore_ascii_case("ComSpec")));
    }
}
