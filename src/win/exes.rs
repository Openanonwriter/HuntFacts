//! Walks the places a user without administrator rights can write to, looking for program files,
//! and checks each one's signature. Read only: files are opened to hash them, never run; a
//! cloud-only file is not opened at all (opening would download it).

use std::path::{Path, PathBuf};

use super::{hash, sign};
use crate::clock::Budget;
use crate::exes::{accounted_for, double_extension, is_system_name, odd_place, Exe, Facts};
use crate::software::Program;
use crate::walk::walk;

/// Files that Windows runs as programs when opened, by their name.
fn is_program(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "exe" | "scr" | "com" | "pif"))
}

/// Whether the file really is a Windows program: those start with the letters "MZ". A name alone
/// is not enough: a file called `someone@example.com` has the extension of a program and is text
/// (the first run on a real PC listed two thousand of those). None when it cannot be opened.
fn starts_like_a_program(path: &Path) -> Option<bool> {
    use std::io::Read;
    let mut two = [0u8; 2];
    let mut f = std::fs::File::open(path).ok()?;
    Some(matches!(f.read(&mut two), Ok(2)) && &two == b"MZ")
}

/// Folders at the root of the system drive that are Windows' own or are covered elsewhere.
const ROOT_KNOWN: &[&str] = &[
    "windows", "program files", "program files (x86)", "programdata", "users", "$recycle.bin", "system volume information", "recovery", "perflogs", "documents and settings", "$winreagent", "msocache",
    "config.msi", "onedrivetemp", "$windows.~bt", "$windows.~ws", "windows.old", "$sysreset", "$getcurrent", "inetpub",
];

/// Folders in Program Files that belong to Windows and have no entry of their own on the installed list.
const PF_KNOWN: &[&str] = &[
    "common files", "windowsapps", "modifiablewindowsapps", "windows defender", "windows defender advanced threat protection", "windows mail", "windows media player", "windows nt", "windows photo viewer",
    "windows portable devices", "windows security", "windows sidebar", "windowspowershell", "internet explorer", "uninstall information", "reference assemblies", "msbuild", "dotnet", "microsoft",
    "microsoft.net", "windows multimedia platform", "microsoft update health tools", "rempl", "packagemanagement", "installshield installation information", "hyper-v", "windows kits",
    "microsoft sdks", "microsoft sql server", "microsoft office 15", "microsoft office", "nuget", "difx", "microsoft visual studio", "microsoft analysis services", "microsoft help viewer", "iis",
    "iis express", "windows sidebar",
];

fn dirs_in(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir).map(|rd| rd.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect()).unwrap_or_default();
    v.sort();
    v
}

fn lower_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default()
}

/// The folders to walk, the ones most used to drop things first, so a short time budget covers them.
fn roots(drive: &str) -> Vec<(PathBuf, usize)> {
    let mut out = vec![(PathBuf::from(format!(r"{drive}\Users\Public")), 6), (PathBuf::from(format!(r"{drive}\ProgramData")), 8)];
    let profiles: Vec<PathBuf> = dirs_in(Path::new(&format!(r"{drive}\Users"))).into_iter().filter(|p| !matches!(lower_name(p).as_str(), "public" | "default" | "default user" | "all users")).collect();
    for sub in ["AppData\\Roaming", "AppData\\Local", "AppData\\LocalLow"] {
        out.extend(profiles.iter().map(|p| (p.join(sub), 10)));
    }
    // A profile's own top: only what lies loose in it (depth 0).
    out.extend(profiles.iter().map(|p| (p.clone(), 0)));
    out.extend(dirs_in(Path::new(&format!(r"{drive}\"))).into_iter().filter(|p| !ROOT_KNOWN.contains(&lower_name(p).as_str())).map(|p| (p, 6)));
    out
}

pub fn collect(budget: &Budget, programs: &[Program], errors: &mut Vec<String>) -> Facts {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let mut f = Facts::default();
    let mut signers: Vec<(String, u64)> = Vec::new();
    let mut unreadable = 0u64;
    for (root, depth) in roots(&drive) {
        if !root.is_dir() {
            continue;
        }
        if budget.expired() {
            f.out_of_time = true;
            break;
        }
        f.roots.push(root.display().to_string());
        let w = walk(&root, depth, budget, |e| {
            if e.is_dir || e.link || !is_program(&e.path) {
                return true;
            }
            let path = e.path.display().to_string();
            if e.cloud_only {
                f.seen += 1;
                f.not_checked += 1;
                return true;
            }
            if starts_like_a_program(&e.path) == Some(false) {
                return true; // a program's name on something that is not one
            }
            f.seen += 1;
            match sign::check(&e.path) {
                Ok(sig) => {
                    let odd_name = is_system_name(&path) || double_extension(&path);
                    if sig.trusted() {
                        let who = sig.signer.clone().unwrap_or_else(|| "(no name)".into());
                        match signers.iter_mut().find(|(n, _)| *n == who) {
                            Some(x) => x.1 += 1,
                            None => signers.push((who, 1)),
                        }
                    }
                    if !sig.trusted() || odd_name {
                        // A hash to look the file up by; very large files are left out to keep the run short.
                        let sha256 = if e.len <= 64 * 1024 * 1024 { hash::sha256_file(&e.path).ok() } else { None };
                        if f.listed.len() < 5000 {
                            f.listed.push(Exe { path, size: e.len, modified: e.modified, signature: sig.kind.name(), signer: sig.signer, status: sig.status, sha256 });
                        }
                    }
                }
                Err(_) => {
                    f.not_checked += 1;
                    // Loose in an odd place and unreadable is still worth a line.
                    if odd_place(&path).is_some() && f.listed.len() < 5000 {
                        f.listed.push(Exe { path, size: e.len, modified: e.modified, signature: "not checked", ..Default::default() });
                    }
                }
            }
            true
        });
        unreadable += w.error_count;
        if w.out_of_time {
            f.out_of_time = true;
            break;
        }
    }
    if unreadable > 0 {
        errors.push(format!("{unreadable} folder(s) or file(s) could not be looked into (access denied: other users' folders when run without administrator, and folders closed even to administrators)"));
    }
    if f.not_checked > 0 {
        errors.push(format!("{} program file(s) were not checked: cloud-only files are never opened, and some could not be read", f.not_checked));
    }
    signers.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    f.signers = signers;

    for pf in ["ProgramFiles", "ProgramFiles(x86)"] {
        let Ok(dir) = std::env::var(pf) else { continue };
        for d in dirs_in(Path::new(&dir)) {
            if !PF_KNOWN.contains(&lower_name(&d).as_str()) && !accounted_for(&d.display().to_string(), programs) {
                f.unregistered.push(d.display().to_string());
            }
        }
    }
    f.unregistered.sort();
    f.unregistered.dedup();
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine() {
        // This test's own program starts with MZ; a text file with a program's extension does not.
        assert_eq!(starts_like_a_program(&std::env::current_exe().unwrap()), Some(true));
        let fake = std::env::temp_dir().join(format!("huntfacts-{}@example.com", std::process::id()));
        std::fs::write(&fake, "not a program").unwrap();
        assert_eq!(starts_like_a_program(&fake), Some(false));
        std::fs::remove_file(&fake).unwrap();
        assert_eq!(starts_like_a_program(Path::new(r"C:\no\such\file.exe")), None);
        assert!(is_program(Path::new(r"C:\x\A.EXE")) && is_program(Path::new("b.scr")) && !is_program(Path::new("c.dll")) && !is_program(Path::new("noext")));
        let drive = std::env::var("SystemDrive").unwrap();
        let r = roots(&drive);
        assert!(r.iter().any(|(p, _)| p.ends_with("ProgramData")) && r.iter().any(|(p, _)| p.ends_with(r"AppData\Roaming")), "{r:?}");
        assert!(!r.iter().any(|(p, _)| lower_name(p) == "windows" || lower_name(p) == "program files"));
        // No time at all: nothing walked, and it says so.
        let f = collect(&Budget::new(0), &[], &mut Vec::new());
        assert!(f.out_of_time && f.seen == 0);
    }
}
