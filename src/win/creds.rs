//! Where credentials lie on this box: a fixed list of files in each user's profile, a few
//! registry keys in each loaded user hive, the machine's LSA settings and cached Group Policy
//! files. File and registry reads only. A file is read to tell what it holds; nothing of its
//! content is kept beyond that.

use std::path::{Path, PathBuf};

use super::acl;
use super::persist::read_text;
use super::reg::{Key, Root, View};
use crate::creds::{gpp_has_password, look, Facts, Grade, Store};
use crate::harden::expand;
use crate::perm;

/// Files in a profile: (path below the profile, what it is, cloud?, how to look at it).
/// "" as the look: its presence is the fact, with the grade given.
const FILES: &[(&str, &str, bool, &str, Grade)] = &[
    (r".azure\msal_token_cache.bin", "Azure CLI sign-in tokens", true, "", Grade::Protected),
    (r".azure\msal_token_cache.json", "Azure CLI sign-in tokens", true, "azure-json", Grade::Plain),
    (r".azure\accessTokens.json", "Azure CLI sign-in tokens (old format)", true, "azure-json", Grade::Plain),
    (r".azure\service_principal_entries.bin", "Azure CLI service principal secrets", true, "", Grade::Protected),
    (r".azure\service_principal_entries.json", "Azure CLI service principal secrets", true, "azure-json", Grade::Plain),
    (r".Azure\TokenCache.dat", "Azure PowerShell sign-in tokens", true, "", Grade::Unknown),
    (r".Azure\AzureRmContext.json", "Azure PowerShell saved context", true, "azure-json", Grade::Plain),
    (r".IdentityService\msal.cache", "Microsoft developer tools sign-in tokens", true, "", Grade::Protected),
    (r"AppData\Local\.IdentityService\msal.cache", "Microsoft developer tools sign-in tokens", true, "", Grade::Protected),
    (r".aws\credentials", "AWS access keys", true, "aws", Grade::Plain),
    (r".aws\sso\cache", "AWS single sign-on tokens", true, "dir", Grade::Plain),
    (r"AppData\Roaming\gcloud\credentials.db", "Google Cloud sign-in tokens", true, "", Grade::Plain),
    (r"AppData\Roaming\gcloud\application_default_credentials.json", "Google Cloud application credentials", true, "", Grade::Plain),
    (r".kube\config", "Kubernetes cluster access", false, "kube", Grade::Plain),
    (r".ssh\id_rsa", "SSH private key", false, "ssh", Grade::Plain),
    (r".ssh\id_ed25519", "SSH private key", false, "ssh", Grade::Plain),
    (r".ssh\id_ecdsa", "SSH private key", false, "ssh", Grade::Plain),
    (r".ssh\id_dsa", "SSH private key", false, "ssh", Grade::Plain),
    (r"AppData\Roaming\FileZilla\sitemanager.xml", "FileZilla saved servers", false, "filezilla", Grade::Plain),
    (r"AppData\Roaming\FileZilla\recentservers.xml", "FileZilla recent servers", false, "filezilla", Grade::Plain),
    (r"AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt", "PowerShell command history", false, "history", Grade::Plain),
    (r"AppData\Local\Microsoft\Credentials", "Windows Credential Manager (saved credentials)", false, "dir", Grade::Protected),
    (r"AppData\Roaming\Microsoft\Credentials", "Windows Credential Manager (saved credentials)", false, "dir", Grade::Protected),
];

fn machine_dword(path: &str, name: &str) -> Option<u32> {
    Key::open(Root::Machine, path, View::Native64).ok().flatten()?.dword(name)
}

/// Who below administrator level, other than the owner, can read it.
fn others(path: &Path, owner_sid: &str) -> Vec<String> {
    acl::read(path).map(|sec| perm::readers(&sec).into_iter().filter(|w| !w.sid.eq_ignore_ascii_case(owner_sid)).map(|w| acl::display(&w.sid)).collect()).unwrap_or_default()
}

fn files(profile: &Path, owner: &str, owner_sid: &str, f: &mut Facts, unreadable: &mut u32) {
    for (rel, kind, cloud, how, grade) in FILES {
        let path = profile.join(rel);
        let Ok(meta) = std::fs::metadata(&path) else { continue };
        let (detail, grade) = match *how {
            "dir" => {
                if !meta.is_dir() {
                    continue;
                }
                let Ok(rd) = std::fs::read_dir(&path) else {
                    *unreadable += 1;
                    continue;
                };
                match rd.flatten().filter(|e| e.path().is_file()).count() {
                    0 => continue,
                    n => (format!("{n} file(s)"), *grade),
                }
            }
            "" => {
                if !meta.is_file() || meta.len() == 0 {
                    continue;
                }
                (format!("{} bytes", meta.len()), *grade)
            }
            how => {
                if !meta.is_file() || meta.len() == 0 || meta.len() > 16 * 1024 * 1024 {
                    continue;
                }
                let Some(text) = read_text(&path) else {
                    *unreadable += 1;
                    continue;
                };
                match look(how, &text) {
                    Some(seen) => seen,
                    None => continue,
                }
            }
        };
        f.stores.push(Store { kind, cloud: *cloud, owner: owner.to_string(), path: path.display().to_string(), detail, grade, others: others(&path, owner_sid) });
    }
}

/// Saved sessions in a loaded user hive. Only whether a password value is there is looked at.
fn hive(sid: &str, owner: &str, f: &mut Facts) {
    let open = |path: &str| Key::open(Root::Users, &format!("{sid}\\{path}"), View::Native64).ok().flatten();
    let sessions = |path: &str, password: &[&str]| -> (usize, usize) {
        let Some(k) = open(path) else { return (0, 0) };
        let names = k.subkeys().unwrap_or_default();
        let with = names.iter().filter(|n| open(&format!("{path}\\{n}")).is_some_and(|s| password.iter().any(|v| s.string(v).is_some_and(|p| !p.is_empty())))).count();
        (names.len(), with)
    };
    let mut add = |kind: &'static str, path: &str, detail: String, grade: Grade| f.stores.push(Store { kind, cloud: false, owner: owner.to_string(), path: format!("HKU\\{sid}\\{path}"), detail, grade, others: Vec::new() });
    let winscp = r"Software\Martin Prikryl\WinSCP 2\Sessions";
    match sessions(winscp, &["Password"]) {
        (0, _) => {}
        (n, 0) => add("WinSCP saved sessions", winscp, format!("{n} session(s), none with a saved password"), Grade::Pointer),
        // WinSCP's own scrambling is public: as good as plain unless a master password is set.
        (n, with) => add("WinSCP saved sessions", winscp, format!("{n} session(s), {with} with a saved password"), Grade::Plain),
    }
    let putty = r"Software\SimonTatham\PuTTY\Sessions";
    match sessions(putty, &["ProxyPassword"]) {
        (0, _) => {}
        (n, 0) => add("PuTTY saved sessions", putty, format!("{n} session(s)"), Grade::Pointer),
        (n, with) => add("PuTTY saved sessions", putty, format!("{n} session(s), {with} with a proxy password in plain text"), Grade::Plain),
    }
    let rdp = r"Software\Microsoft\Terminal Server Client\Servers";
    if let Some(k) = open(rdp) {
        let hosts = k.subkeys().unwrap_or_default();
        if !hosts.is_empty() {
            let shown = hosts.iter().take(10).cloned().collect::<Vec<_>>().join(", ");
            add("Remote Desktop: servers connected to", rdp, format!("{}{}", shown, if hosts.len() > 10 { format!(", and {} more", hosts.len() - 10) } else { String::new() }), Grade::Pointer);
        }
    }
}

/// Group Policy preference files Windows keeps a copy of.
fn gpp(f: &mut Facts) {
    let root = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let mut stack: Vec<(PathBuf, u32)> = vec![(Path::new(&root).join(r"Microsoft\Group Policy\History"), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for p in rd.flatten().map(|e| e.path()) {
            if p.is_dir() {
                if depth < 8 {
                    stack.push((p, depth + 1));
                }
            } else if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("xml")) && std::fs::metadata(&p).is_ok_and(|m| m.len() < 4 * 1024 * 1024) && read_text(&p).is_some_and(|t| gpp_has_password(&t)) {
                let readers = acl::read(&p).map(|sec| perm::readers(&sec).into_iter().map(|w| acl::display(&w.sid)).collect()).unwrap_or_default();
                f.gpp.push((p.display().to_string(), readers));
            }
        }
    }
    f.gpp.sort();
}

/// Modules for administering a tenant or a domain, by the folder each is installed in.
const ADMIN_MODULES: &[&str] = &["Az.Accounts", "AzureAD", "AzureADPreview", "MSOnline", "Microsoft.Graph.Authentication", "ExchangeOnlineManagement", "MicrosoftTeams", "Microsoft.Online.SharePoint.PowerShell", "ActiveDirectory", "GroupPolicy", "AADInternals"];

fn admin_modules(roots: &[(String, String)], f: &mut Facts) {
    for (root, label) in roots {
        let found: Vec<&str> = ADMIN_MODULES.iter().copied().filter(|m| Path::new(root).join(m).is_dir()).collect();
        if !found.is_empty() {
            f.admin_modules.push(format!("{} ({label}: {root})", found.join(", ")));
        }
    }
}

/// Remote Desktop connection files (.rdp) in the folders people keep them in: where each goes,
/// as whom, and whether a password is saved in it. A cloud-only file is not opened.
fn rdp_files(profile: &Path, owner: &str, owner_sid: &str, f: &mut Facts, budget: &crate::clock::Budget) {
    let mut found = 0;
    for folder in ["Desktop", "Documents", "Downloads", r"OneDrive\Desktop", r"OneDrive\Documents"] {
        let root = profile.join(folder);
        if !root.is_dir() {
            continue;
        }
        crate::walk::walk(&root, 2, budget, |e| {
            if e.is_dir || e.link {
                return !e.link;
            }
            if found < 50 && !e.cloud_only && e.len > 0 && e.len < 256 * 1024 && e.path.extension().is_some_and(|x| x.eq_ignore_ascii_case("rdp")) {
                if let Some((detail, grade)) = read_text(&e.path).and_then(|t| look("rdp", &t)) {
                    found += 1;
                    f.stores.push(Store { kind: "Remote Desktop connection file", cloud: false, owner: owner.to_string(), path: e.path.display().to_string(), detail, grade, others: others(&e.path, owner_sid) });
                }
            }
            true
        });
    }
}

/// Looks in the folders such files are left in for copies of the password hives, dumps of the
/// sign-in process and copies of a directory database. Each file's first bytes are read, and
/// for a memory dump its list of modules; nothing else of any file is.
pub(crate) fn secret_copies(roots: &[(PathBuf, usize)], f: &mut Facts, budget: &crate::clock::Budget) {
    use std::io::{Read, Seek, SeekFrom};
    for (root, depth) in roots {
        if !root.is_dir() {
            continue;
        }
        let w = crate::walk::walk(root, *depth, budget, |e| {
            if e.is_dir || e.link {
                return !e.link;
            }
            // The smallest hive is a few kilobytes; nothing of interest is smaller.
            if e.cloud_only || e.len < 4096 || f.secret_files_checked >= 20_000 {
                return true;
            }
            let Ok(mut file) = std::fs::File::open(&e.path) else { return true };
            f.secret_files_checked += 1;
            let mut head = [0u8; 112];
            let got = file.read(&mut head).unwrap_or(0);
            let head = &head[..got];
            let name = e.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let mut read = |at: u64, len: usize| -> Option<Vec<u8>> {
                let mut buf = vec![0u8; len];
                file.seek(SeekFrom::Start(at)).ok()?;
                file.read_exact(&mut buf).ok()?;
                Some(buf)
            };
            let kind = if head.starts_with(b"regf") {
                // A hive is told by its own top-level keys, whatever the file is called; one too
                // damaged to read them from, by the path it carries or by its name.
                crate::creds::hive_top_keys(&mut read).and_then(|keys| crate::creds::hive_kind_by_keys(&keys)).or_else(|| crate::creds::hive_copy_kind(&name, head))
            } else if crate::creds::ntds_copy(&name, head) {
                Some("NTDS")
            } else if head.starts_with(b"MDMP") {
                crate::creds::dump_of(&mut read).filter(|p| crate::creds::is_lsass(p)).map(|_| "LSASS dump")
            } else {
                None
            };
            if let Some(kind) = kind {
                let readers = acl::read(&e.path).map(|sec| perm::readers(&sec).into_iter().map(|w| acl::display(&w.sid)).collect()).unwrap_or_default();
                f.secret_copies.push(crate::creds::SecretCopy { path: e.path.display().to_string(), kind, len: e.len, modified: e.modified, others: readers });
            }
            true
        });
        f.secret_check_cut_short |= w.out_of_time;
    }
    f.secret_copies.sort_by(|a, b| (a.kind, &a.path).cmp(&(b.kind, &b.path)));
}

pub fn collect(budget: &crate::clock::Budget, errors: &mut Vec<String>) -> Facts {
    let mut f = Facts {
        wdigest: machine_dword(r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential"),
        run_as_ppl: machine_dword(r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL"),
        cached_logons: Key::open(Root::Machine, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", View::Native64).ok().flatten().and_then(|k| k.string("CachedLogonsCount")),
        ..Default::default()
    };
    gpp(&mut f);
    f.sync_server = matches!(Key::open(Root::Machine, r"SYSTEM\CurrentControlSet\Services\ADSync", View::Native64), Ok(Some(_)));
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let mut module_roots = vec![(format!(r"{pf}\WindowsPowerShell\Modules"), "all users".to_string()), (format!(r"{pf}\PowerShell\Modules"), "all users".to_string()), (format!(r"{sysroot}\System32\WindowsPowerShell\v1.0\Modules"), "Windows".to_string())];
    let loaded: Vec<String> = Key::open(Root::Users, "", View::Native64).ok().flatten().and_then(|k| k.subkeys().ok()).unwrap_or_default();
    let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let mut unreadable = 0u32;
    // Where a copied hive or a dump of the sign-in process is usually left: (folder, how deep).
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let mut secret_places: Vec<(PathBuf, usize)> = super::fixed_drives().into_iter().map(|d| (d.0, 0)).collect();
    secret_places.extend([(PathBuf::from(format!(r"{sysroot}\Temp")), 1), (PathBuf::from(format!(r"{drive}\Users\Public")), 2), (PathBuf::from(format!(r"{drive}\PerfLogs")), 1), (PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| format!(r"{drive}\ProgramData"))), 1)]);
    let mut closed = 0u32;
    if let Ok(Some(list)) = Key::open(Root::Machine, base, View::Native64) {
        for sid in list.subkeys().unwrap_or_default().into_iter().filter(|s| s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-")) {
            let owner = acl::display(&sid);
            let path = Key::open(Root::Machine, &format!("{base}\\{sid}"), View::Native64).ok().flatten().and_then(|k| k.string("ProfileImagePath")).map(|p| expand(&p, &|n| std::env::var(n).ok())).unwrap_or_default();
            if !path.is_empty() {
                // A profile this run may not look into says so, instead of looking empty.
                if std::fs::read_dir(&path).is_err() {
                    closed += 1;
                } else {
                    files(Path::new(&path), &owner, &sid, &mut f, &mut unreadable);
                    rdp_files(Path::new(&path), &owner, &sid, &mut f, budget);
                    for (folder, depth) in [("Desktop", 1), ("Downloads", 1), ("Documents", 1), (r"AppData\Local\Temp", 1)] {
                        secret_places.push((Path::new(&path).join(folder), depth));
                    }
                    for docs in ["Documents", r"OneDrive\Documents"] {
                        module_roots.push((format!(r"{path}\{docs}\WindowsPowerShell\Modules"), owner.clone()));
                        module_roots.push((format!(r"{path}\{docs}\PowerShell\Modules"), owner.clone()));
                    }
                }
            }
            if loaded.iter().any(|l| l.eq_ignore_ascii_case(&sid)) {
                hive(&sid, &owner, &mut f);
            }
        }
    }
    admin_modules(&module_roots, &mut f);
    secret_copies(&secret_places, &mut f, budget);
    if closed > 0 {
        errors.push(format!("{closed} user profile(s) could not be looked into (other users' profiles need administrator)"));
    }
    if unreadable > 0 {
        errors.push(format!("{unreadable} credential file(s) or folder(s) are there but could not be read"));
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine() {
        let mut errors = Vec::new();
        let f = collect(&crate::clock::Budget::new(120), &mut errors);
        // No stored value ends up in a store's text.
        for s in &f.stores {
            assert!(!s.owner.is_empty() && !s.path.is_empty() && s.detail.len() < 300, "{s:?}");
        }
    }
}
