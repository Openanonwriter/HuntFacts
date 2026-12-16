//! Everything that starts by itself, read from where Windows keeps it: the Services key, the Run
//! keys, the startup folders, the task files, WMI's subscription namespace, and the few registry
//! values that hook into sign-in, every process or the boot. Read only.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use super::reg::{Key, Root, Value, View};
use super::{acl, sign, svc, wmi};
use crate::clock::Budget;
use crate::harden::expand;
use crate::perm;
use crate::persist::{names_a_program, parse_shortcut, parse_task, payload, split_command, switched_off, unquoted_candidates, windows_signed, Autorun, ComOverride, Facts, Hook, Place};

fn sysroot() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
}

/// A program named in a command, as a path that can be opened.
fn resolve(target: &str) -> String {
    let t = expand(target.trim().trim_matches('"'), &|n| std::env::var(n).ok());
    let root = sysroot();
    let lower = t.to_lowercase();
    if let Some(rest) = lower.strip_prefix(r"\systemroot\") {
        return format!(r"{root}\{}", &t[t.len() - rest.len()..]);
    }
    if let Some(rest) = t.strip_prefix(r"\??\") {
        return rest.to_string();
    }
    if lower.starts_with("system32\\") || lower.starts_with("syswow64\\") {
        return format!(r"{root}\{t}");
    }
    if !t.contains('\\') && !t.is_empty() {
        // A bare name: Windows looks in System32 first.
        // then in the Windows folder itself (where explorer.exe is). A 64-bit Windows never looks
        // in SysWOW64 for a bare name; it is tried last so a name found only there still resolves.
        for dir in ["System32", "", "SysWOW64"] {
            for ext in ["", ".exe"] {
                let p = if dir.is_empty() { format!(r"{root}\{t}{ext}") } else { format!(r"{root}\{dir}\{t}{ext}") };
                if Path::new(&p).is_file() {
                    return p;
                }
            }
        }
    }
    t
}

/// Signature results, kept per file: many services share one program. And who can write to a
/// folder, kept per folder.
#[derive(Default)]
struct Cache {
    signed: HashMap<String, (&'static str, Option<String>)>,
    folders: HashMap<String, Vec<String>>,
}

fn names(writers: Vec<perm::Writer>) -> Vec<String> {
    writers.into_iter().map(|w| acl::display(&w.sid)).collect()
}

impl Cache {
    /// Who below administrator level can write to a folder; nobody when it cannot be read.
    fn folder_writers(&mut self, folder: &Path) -> Vec<String> {
        let key = folder.display().to_string().to_lowercase();
        self.folders.entry(key).or_insert_with(|| acl::read(folder).map(|sec| names(perm::putters(&sec))).unwrap_or_default()).clone()
    }
}

/// Fills in what the target file is: there or not, signed by whom, changeable by whom.
fn inspect(a: &mut Autorun, cache: &mut Cache) {
    a.signature = "not checked";
    let b = a.target.as_bytes();
    if !(b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\') {
        return; // a bare name that could not be found, a network path, or nothing at all
    }
    let file = Path::new(&a.target);
    match file.try_exists() {
        Ok(true) => {
            a.exists = Some(true);
            // A shortcut is not a program; where it points is not read.
            // Nor is an add-in's manifest: it names the program, it is not one.
            if !a.target.to_lowercase().ends_with(".lnk") && !a.target.to_lowercase().ends_with(".vsto") {
                let key = a.target.to_lowercase();
                let (sig, signer) = cache.signed.entry(key).or_insert_with(|| sign::check_program(file).unwrap_or(("not checked", None))).clone();
                (a.signature, a.signer) = (sig, signer);
            }
            if let Ok(sec) = acl::read(file) {
                a.writers = names(perm::putters(&sec));
            }
            // Beside the program: a library put there is loaded by it.
            if let Some(folder) = file.parent() {
                a.folder_writers = cache.folder_writers(folder);
            }
        }
        Ok(false) => {
            a.exists = Some(false);
            if let Some(folder) = file.parent().filter(|p| p.is_dir()) {
                a.folder_writers = cache.folder_writers(folder);
            }
        }
        Err(_) => {} // may not look: neither there nor missing
    }
}

fn services(f: &mut Facts, cache: &mut Cache, budget: &Budget, errors: &mut Vec<String>) {
    let base = r"SYSTEM\CurrentControlSet\Services";
    let all = match Key::open(Root::Machine, base, View::Native64) {
        Ok(Some(k)) => k,
        Ok(None) => return,
        Err(e) => {
            errors.push(format!("services: {e}"));
            return;
        }
    };
    for name in all.subkeys().unwrap_or_default() {
        let Ok(Some(k)) = Key::open(Root::Machine, &format!("{base}\\{name}"), View::Native64) else { continue };
        // 0x10 and 0x20: a program run as a service (drivers are the `drivers` section's).
        let Some(kind) = k.dword("Type").filter(|t| t & 0x30 != 0) else { continue };
        let command = k.string("ImagePath").unwrap_or_default();
        if command.is_empty() {
            continue; // a template entry (per-user services have copies with a path)
        }
        if budget.expired() {
            f.out_of_time = true;
            return;
        }
        let start = svc::start(&name).unwrap_or("unknown");
        // A service hosted by Windows' svchost is the DLL named under Parameters.
        let dll = Key::open(Root::Machine, &format!("{base}\\{name}\\Parameters"), View::Native64).ok().flatten().and_then(|p| p.string("ServiceDll"));
        let target = resolve(&dll.or_else(|| payload(&command)).unwrap_or_else(|| split_command(&command).0));
        let mut a = Autorun {
            kind: "service",
            location: format!(r"HKLM\{base}\{name}"),
            scope: "machine".into(),
            account: k.string("ObjectName").unwrap_or_default(),
            command,
            target,
            enabled: start != "disabled",
            state: svc::state(&name),
            name,
            ..Default::default()
        };
        let _ = kind;
        inspect(&mut a, cache);
        // Who can change the service itself: its settings, or the registry key they are kept in.
        let mut entry: Vec<String> = acl::read_service(&a.name).map(|sec| names(perm::service_writers(&sec))).unwrap_or_default();
        entry.extend(acl::read_machine_key(&format!("{base}\\{}", a.name)).map(|sec| names(perm::putters(&sec))).unwrap_or_default());
        entry.sort();
        entry.dedup();
        a.entry_writers = entry;
        // A path without quotes: is one of the earlier program names really free to create?
        for candidate in unquoted_candidates(&a.command) {
            let file = Path::new(&candidate);
            if file.exists() {
                continue;
            }
            if let Some(folder) = file.parent().filter(|p| p.is_dir()) {
                let who = cache.folder_writers(folder);
                if !who.is_empty() {
                    a.plantable_prefixes.push((candidate, who));
                }
            }
        }
        f.autoruns.push(a);
    }
}

fn run_keys(f: &mut Facts, cache: &mut Cache, off: &HashMap<(String, &'static str), Vec<String>>) {
    let keys = [r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"];
    let mut places: Vec<(Root, String, View, String, String)> = Vec::new();
    for k in keys {
        places.push((Root::Machine, k.to_string(), View::Native64, "machine".into(), format!(r"HKLM\{k}")));
        places.push((Root::Machine, k.to_string(), View::Wow32, "machine".into(), format!(r"HKLM\{k} (32-bit)")));
    }
    if let Ok(Some(users)) = Key::open(Root::Users, "", View::Native64) {
        // Every loaded hive, the system accounts' and the default profile's too: a Run entry
        // there starts for SYSTEM, the service accounts, or every new user.
        for sid in users.subkeys().unwrap_or_default().into_iter().filter(|s| !s.ends_with("_Classes")) {
            for k in keys {
                places.push((Root::Users, format!("{sid}\\{k}"), View::Native64, format!("user {sid}"), format!(r"HKU\{sid}\{k}")));
            }
        }
    }
    for (root, path, view, scope, location) in places {
        let Ok(Some(k)) = Key::open(root, &path, view) else { continue };
        for (name, value) in k.values().unwrap_or_default() {
            let Some(command) = value.as_str().map(str::to_string).filter(|c| !c.trim().is_empty()) else { continue };
            let target = resolve(&payload(&command).unwrap_or_else(|| split_command(&command).0));
            let mut a = Autorun { kind: "run key", name, location: location.clone(), scope: scope.clone(), command, target, enabled: true, ..Default::default() };
            // Only the Run key has a switch in the startup list; the 32-bit one has its own list.
            let list = if !path.to_lowercase().ends_with(r"currentversion\run") { None } else if view == View::Wow32 { Some("Run32") } else { Some("Run") };
            if list.is_some_and(|l| off.get(&(scope.clone(), l)).is_some_and(|names| names.contains(&a.name.to_lowercase()))) {
                (a.enabled, a.state) = (false, SWITCHED_OFF);
            }
            inspect(&mut a, cache);
            f.autoruns.push(a);
        }
    }
}

/// What the record says for an entry that is still there but switched off in the startup list.
const SWITCHED_OFF: &str = "switched off in the startup list";

fn startup_folders(f: &mut Facts, cache: &mut Cache, off: &HashMap<(String, &'static str), Vec<String>>) {
    let owners = profile_owners();
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    // (the folder, what the record calls it, whose startup list switches its files off)
    let mut folders: Vec<(PathBuf, String, String)> = vec![(PathBuf::from(format!(r"{drive}\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")), "machine".into(), "machine".into())];
    if let Ok(rd) = std::fs::read_dir(format!(r"{drive}\Users")) {
        for user in rd.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) {
            let owner = owners.get(&user.path().display().to_string().to_lowercase()).map(|sid| format!("user {sid}")).unwrap_or_default();
            folders.push((user.path().join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"), format!("user folder {}", user.file_name().to_string_lossy()), owner));
        }
    }
    for (folder, scope, owner) in folders {
        let Ok(rd) = std::fs::read_dir(&folder) else { continue };
        let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_file() && !p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("desktop.ini"))).collect();
        files.sort();
        for file in files {
            let path = file.display().to_string();
            let mut a =
                Autorun { kind: "startup folder", name: file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), location: folder.display().to_string(), scope: scope.clone(), command: path.clone(), target: path, enabled: true, ..Default::default() };
            // A shortcut starts what it points at: that program and what it is given are the entry.
            if a.name.to_lowercase().ends_with(".lnk") {
                let link = std::fs::metadata(&file).ok().filter(|m| m.len() < 1024 * 1024).and_then(|_| std::fs::read(&file).ok()).and_then(|bytes| parse_shortcut(&bytes));
                match link {
                    Some(link) if !link.target.is_empty() => {
                        a.command = link.command();
                        a.target = resolve(&payload(&a.command).unwrap_or_else(|| link.target.clone()));
                    }
                    Some(link) if link.installer => a.state = "a Windows Installer shortcut: what it starts is not in the file",
                    _ => a.state = "what the shortcut starts could not be read from it",
                }
            }
            if off.get(&(owner.clone(), "StartupFolder")).is_some_and(|names| names.contains(&a.name.to_lowercase())) {
                (a.enabled, a.state) = (false, SWITCHED_OFF);
            }
            inspect(&mut a, cache);
            f.autoruns.push(a);
        }
    }
}

/// COM classes set in a signed-in user's own registry where the machine has the same id.
fn com_overrides(f: &mut Facts, budget: &Budget) {
    let Ok(Some(users)) = Key::open(Root::Users, "", View::Native64) else { return };
    let server = |root: Root, base: &str| -> Option<String> {
        ["InprocServer32", "LocalServer32"].iter().find_map(|kind| Key::open(root, &format!("{base}\\{kind}"), View::Native64).ok().flatten().and_then(|k| k.string("")).filter(|v| !v.trim().is_empty()))
    };
    for hive in users.subkeys().unwrap_or_default().into_iter().filter(|s| s.ends_with("_Classes") && (s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-"))) {
        let Ok(Some(classes)) = Key::open(Root::Users, &format!("{hive}\\CLSID"), View::Native64) else { continue };
        for clsid in classes.subkeys().unwrap_or_default() {
            if budget.expired() {
                f.out_of_time = true;
                return;
            }
            let Some(target) = server(Root::Users, &format!("{hive}\\CLSID\\{clsid}")) else { continue };
            let machine = format!("SOFTWARE\\Classes\\CLSID\\{clsid}");
            // Only where the machine has the same id: a class of the user's own replaces nothing.
            if !matches!(Key::open(Root::Machine, &machine, View::Native64), Ok(Some(_))) {
                continue;
            }
            let expanded = crate::harden::expand(&target, &|n| std::env::var(n).ok());
            let file = payload(&expanded).unwrap_or_else(|| expanded.trim_matches('"').to_string());
            let b = file.as_bytes();
            let local = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
            f.com.push(ComOverride { scope: format!("user {}", hive.trim_end_matches("_Classes")), clsid, target, machine_target: server(Root::Machine, &machine).unwrap_or_default(), exists: local.then(|| Path::new(&file).try_exists().ok()).flatten() });
        }
    }
}

pub(crate) fn read_text(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    // Task files are UTF-16 with a byte order mark; anything else is taken as UTF-8.
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Some(String::from_utf16_lossy(&units))
    } else {
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn tasks(f: &mut Facts, cache: &mut Cache, budget: &Budget, errors: &mut Vec<String>) {
    let root = PathBuf::from(format!(r"{}\System32\Tasks", sysroot()));
    let mut unreadable = 0u32;
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            unreadable += 1;
            continue;
        };
        let mut items: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        items.sort();
        for p in items {
            if budget.expired() {
                f.out_of_time = true;
                return;
            }
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let Some(xml) = std::fs::metadata(&p).ok().filter(|m| m.len() < 4 * 1024 * 1024).and_then(|_| read_text(&p)) else {
                unreadable += 1;
                continue;
            };
            let t = parse_task(&xml);
            let name = format!(r"\{}", p.strip_prefix(&root).unwrap_or(&p).display());
            for (program, args) in &t.actions {
                let command = if args.is_empty() { program.clone() } else { format!("{program} {args}") };
                let target = resolve(&payload(&command).unwrap_or_else(|| program.trim_matches('"').to_string()));
                let mut a = Autorun { kind: "scheduled task", name: name.clone(), location: p.display().to_string(), scope: "machine".into(), account: t.user.clone(), command, target, enabled: t.enabled, starts: t.triggers.join(", "), stored_password: t.logon_type.eq_ignore_ascii_case("Password"), ..Default::default() };
                // An account written as a SID is shown with its name.
                if a.account.starts_with("S-1-") {
                    a.account = acl::display(&a.account);
                }
                inspect(&mut a, cache);
                f.autoruns.push(a);
            }
        }
    }
    if unreadable > 0 {
        errors.push(format!("{unreadable} scheduled task file(s) or folder(s) could not be read (most need administrator)"));
    }
}

fn wmi_subscriptions(f: &mut Facts, errors: &mut Vec<String>) {
    // Refused without administrator rights, slowly: not asked then.
    if super::sys::elevated() != Ok(true) {
        errors.push("WMI event subscriptions: not asked, it needs administrator".into());
        return;
    }
    let ns = r"root\subscription";
    match wmi::query(ns, "SELECT Name, CommandLineTemplate, ExecutablePath FROM CommandLineEventConsumer", &["Name", "CommandLineTemplate", "ExecutablePath"]) {
        Ok(rows) => {
            for r in rows {
                let command = r[1].text().or_else(|| r[2].text()).unwrap_or_default();
                f.autoruns.push(Autorun { kind: "wmi subscription", name: r[0].text().unwrap_or_default(), location: format!(r"{ns}: CommandLineEventConsumer"), scope: "machine".into(), account: "SYSTEM".into(), command, enabled: true, signature: "not checked", ..Default::default() });
            }
        }
        Err(e) => errors.push(format!("WMI command subscriptions: {e}")),
    }
    match wmi::query(ns, "SELECT Name, ScriptFileName, ScriptText FROM ActiveScriptEventConsumer", &["Name", "ScriptFileName", "ScriptText"]) {
        Ok(rows) => {
            for r in rows {
                // The start of the script is enough to see what it is; the whole of it could be long.
                let text: String = r[2].text().unwrap_or_default().chars().take(300).collect();
                let command = r[1].text().filter(|s| !s.is_empty()).unwrap_or_else(|| format!("script: {}", text.replace(['\r', '\n'], " ")));
                f.autoruns.push(Autorun { kind: "wmi subscription", name: r[0].text().unwrap_or_default(), location: format!(r"{ns}: ActiveScriptEventConsumer"), scope: "machine".into(), account: "SYSTEM".into(), command, enabled: true, signature: "not checked", ..Default::default() });
            }
        }
        Err(e) => errors.push(format!("WMI script subscriptions: {e}")),
    }
}

fn text_of(v: Option<Value>) -> String {
    match v {
        Some(Value::Str(s) | Value::Expand(s)) => s,
        Some(Value::Multi(m)) => m.join(", "),
        _ => String::new(),
    }
}

fn hooks(f: &mut Facts) {
    let get = |path: &str, name: &str, view: View| Key::open(Root::Machine, path, view).ok().flatten().and_then(|k| k.value(name).ok().flatten());
    let nt = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let mut push = |what: &'static str, location: String, value: String, normal: &'static str, odd: bool| f.hooks.push(Hook { what, location, value, normal, odd });

    let shell = text_of(get(&format!(r"{nt}\Winlogon"), "Shell", View::Native64));
    push("Winlogon Shell", format!(r"HKLM\{nt}\Winlogon"), shell.clone(), "explorer.exe", !shell.trim().eq_ignore_ascii_case("explorer.exe"));
    let userinit = text_of(get(&format!(r"{nt}\Winlogon"), "Userinit", View::Native64));
    // One program, userinit.exe in System32, with or without the trailing comma.
    let u = userinit.trim().trim_end_matches(',').to_lowercase();
    push("Winlogon Userinit", format!(r"HKLM\{nt}\Winlogon"), userinit.clone(), "userinit.exe in System32, alone", !(u == "userinit.exe" || u.ends_with(r"\system32\userinit.exe")) || u.contains(','));
    for (view, label) in [(View::Native64, ""), (View::Wow32, " (32-bit)")] {
        let dlls = text_of(get(&format!(r"{nt}\Windows"), "AppInit_DLLs", view));
        push("AppInit DLLs", format!(r"HKLM\{nt}\Windows{label}"), dlls.clone(), "empty", !dlls.trim().is_empty());
    }
    for (sub, value, what) in [("Image File Execution Options", "Debugger", "Debugger set for a program"), ("SilentProcessExit", "MonitorProcess", "Program started when another exits")] {
        if let Ok(Some(k)) = Key::open(Root::Machine, &format!(r"{nt}\{sub}"), View::Native64) {
            for program in k.subkeys().unwrap_or_default() {
                let v = text_of(get(&format!(r"{nt}\{sub}\{program}"), value, View::Native64));
                if !v.trim().is_empty() {
                    push(what, format!(r"HKLM\{nt}\{sub}\{program}"), v, "not set", true);
                }
            }
        }
    }
    let lsa = r"SYSTEM\CurrentControlSet\Control\Lsa";
    let stock = |names: &str, allowed: &[&str]| names.split(',').map(|n| n.trim().trim_matches('"').to_lowercase()).filter(|n| !n.is_empty()).all(|n| allowed.contains(&n.as_str()));
    let auth = text_of(get(lsa, "Authentication Packages", View::Native64));
    push("LSA authentication packages", format!(r"HKLM\{lsa}"), auth.clone(), "msv1_0", !stock(&auth, &["msv1_0"]));
    let notify = text_of(get(lsa, "Notification Packages", View::Native64));
    push("LSA notification packages", format!(r"HKLM\{lsa}"), notify.clone(), "scecli (and rassfm on servers)", !stock(&notify, &["scecli", "rassfm"]));
    for path in [lsa.to_string(), format!(r"{lsa}\OSConfig")] {
        let sec = text_of(get(&path, "Security Packages", View::Native64));
        push("LSA security packages", format!(r"HKLM\{path}"), sec.clone(), "Windows' own (kerberos, msv1_0, schannel, wdigest, tspkg, pku2u, cloudap, livessp, negoexts)", !stock(&sec, &["kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", "livessp", "negoexts"]));
    }
    let sm = r"SYSTEM\CurrentControlSet\Control\Session Manager";
    let boot = text_of(get(sm, "BootExecute", View::Native64));
    push("Boot execute", format!(r"HKLM\{sm}"), boot.clone(), "autocheck autochk *", !boot.split(", ").all(|e| e.trim().is_empty() || e.trim().to_lowercase().starts_with("autocheck autochk")));
    if let Ok(Some(k)) = Key::open(Root::Machine, &format!(r"{sm}\AppCertDlls"), View::Native64) {
        for (name, v) in k.values().unwrap_or_default() {
            push("AppCert DLL", format!(r"HKLM\{sm}\AppCertDlls"), format!("{name} = {}", text_of(Some(v))), "none", true);
        }
    }
    // The programs reachable from the sign-in screen: a replaced one is a way in without signing in.
    for program in ["sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe"] {
        let path = format!(r"{}\System32\{program}", sysroot());
        if let Ok(sig) = sign::check(Path::new(&path)) {
            let own = windows_signed(sig.kind.name(), sig.signer.as_deref());
            push("Sign-in screen program", path, format!("{} by {}", sig.kind.name(), sig.signer.as_deref().unwrap_or("nobody")), "signed as part of Windows", !own);
        }
    }
}

/// The places that start programs for every user: who below administrator level can add to them?
fn places(f: &mut Facts, cache: &mut Cache) {
    for (key, label) in [
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Run key"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "RunOnce key"),
        (r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Run key (32-bit)"),
        (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Winlogon key"),
    ] {
        if let Ok(sec) = acl::read_machine_key(key) {
            f.places.push(Place { what: label, location: format!(r"HKLM\{key}"), writers: names(perm::putters(&sec)) });
        }
    }
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let startup = PathBuf::from(format!(r"{drive}\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"));
    if startup.is_dir() {
        f.places.push(Place { what: "Startup folder for all users", location: startup.display().to_string(), writers: cache.folder_writers(&startup) });
    }
}

/// The startup entries a user switched off in Task Manager or Settings. Windows leaves the Run
/// value or the file where it is and records the switch under Explorer\StartupApproved, by
/// list ("Run", "Run32", "StartupFolder") and by whose list it is ("machine" or "user <SID>").
fn switched_off_entries() -> HashMap<(String, &'static str), Vec<String>> {
    let base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";
    let mut out: HashMap<(String, &'static str), Vec<String>> = HashMap::new();
    let mut owners: Vec<(Root, String, String)> = vec![(Root::Machine, base.to_string(), "machine".to_string())];
    if let Ok(Some(users)) = Key::open(Root::Users, "", View::Native64) {
        for sid in users.subkeys().unwrap_or_default().into_iter().filter(|s| !s.ends_with("_Classes")) {
            owners.push((Root::Users, format!("{sid}\\{base}"), format!("user {sid}")));
        }
    }
    for (root, path, scope) in owners {
        for list in ["Run", "Run32", "StartupFolder"] {
            let Ok(Some(k)) = Key::open(root, &format!("{path}\\{list}"), View::Native64) else { continue };
            for (name, value) in k.values().unwrap_or_default() {
                if matches!(&value, Value::Binary(b) if switched_off(b)) {
                    out.entry((scope.clone(), list)).or_default().push(name.to_lowercase());
                }
            }
        }
    }
    out
}

/// The SID each profile folder belongs to, by the folder's path in lower case.
fn profile_owners() -> HashMap<String, String> {
    let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let mut out = HashMap::new();
    if let Ok(Some(all)) = Key::open(Root::Machine, base, View::Native64) {
        for sid in all.subkeys().unwrap_or_default() {
            if let Some(path) = Key::open(Root::Machine, &format!("{base}\\{sid}"), View::Native64).ok().flatten().and_then(|k| k.string("ProfileImagePath")) {
                out.insert(expand(&path, &|n| std::env::var(n).ok()).to_lowercase(), sid);
            }
        }
    }
    out
}

/// A library Windows loads because a registry value names it. A bare name is looked for in
/// `folder` under the Windows folder, which is where the loader looks; a path is taken as it is.
fn library(f: &mut Facts, cache: &mut Cache, kind: &'static str, name: String, location: String, dll: String, folder: &str, account: &str, enabled: bool) {
    let named = expand(dll.trim().trim_matches('"'), &|n| std::env::var(n).ok());
    if named.is_empty() {
        return;
    }
    let target = if named.contains('\\') { resolve(&named) } else { format!(r"{}\{folder}\{named}", sysroot()) };
    let mut a = Autorun { kind, name, location, scope: "machine".into(), account: account.into(), command: dll, target, enabled, ..Default::default() };
    inspect(&mut a, cache);
    f.autoruns.push(a);
}

/// The quieter places: Active Setup, a user's logon script and screensaver, and the libraries
/// the print spooler, the time service and netsh load because the registry names them.
fn more_places(f: &mut Facts, cache: &mut Cache) {
    for (view, label) in [(View::Native64, ""), (View::Wow32, " (32-bit)")] {
        let base = r"SOFTWARE\Microsoft\Active Setup\Installed Components";
        let Ok(Some(all)) = Key::open(Root::Machine, base, view) else { continue };
        for id in all.subkeys().unwrap_or_default() {
            let Ok(Some(k)) = Key::open(Root::Machine, &format!("{base}\\{id}"), view) else { continue };
            // Some installers leave a marker here ("U", "/UserInstall") that starts nothing.
            let Some(command) = k.string("StubPath").filter(|c| names_a_program(c)) else { continue };
            let name = k.string("").filter(|t| !t.trim().is_empty()).map_or(id.clone(), |t| format!("{t} {id}"));
            let target = resolve(&payload(&command).unwrap_or_else(|| split_command(&command).0));
            let mut a = Autorun { kind: "active setup", name, location: format!(r"HKLM\{base}\{id}{label}"), scope: "machine".into(), command, target, enabled: k.dword("IsInstalled") != Some(0), ..Default::default() };
            inspect(&mut a, cache);
            f.autoruns.push(a);
        }
    }
    if let Ok(Some(users)) = Key::open(Root::Users, "", View::Native64) {
        for sid in users.subkeys().unwrap_or_default().into_iter().filter(|s| !s.ends_with("_Classes")) {
            let text = |path: &str, name: &str| Key::open(Root::Users, &format!("{sid}\\{path}"), View::Native64).ok().flatten().and_then(|k| k.string(name)).filter(|v| !v.trim().is_empty());
            if let Some(command) = text("Environment", "UserInitMprLogonScript") {
                let target = resolve(&payload(&command).unwrap_or_else(|| split_command(&command).0));
                let mut a = Autorun { kind: "logon script", name: "UserInitMprLogonScript".into(), location: format!(r"HKU\{sid}\Environment"), scope: format!("user {sid}"), command, target, enabled: true, ..Default::default() };
                inspect(&mut a, cache);
                f.autoruns.push(a);
            }
            // A policy's screensaver wins over the user's own.
            for path in [r"Software\Policies\Microsoft\Windows\Control Panel\Desktop", r"Control Panel\Desktop"] {
                let Some(command) = text(path, "SCRNSAVE.EXE") else { continue };
                let on = text(path, "ScreenSaveActive").or_else(|| text(r"Control Panel\Desktop", "ScreenSaveActive")).is_none_or(|v| v.trim() != "0");
                let target = resolve(&split_command(&command).0);
                let mut a = Autorun { kind: "screensaver", name: "SCRNSAVE.EXE".into(), location: format!(r"HKU\{sid}\{path}"), scope: format!("user {sid}"), command, target, enabled: on, ..Default::default() };
                inspect(&mut a, cache);
                f.autoruns.push(a);
                break;
            }
        }
    }
    let print = r"SYSTEM\CurrentControlSet\Control\Print";
    if let Ok(Some(all)) = Key::open(Root::Machine, &format!(r"{print}\Monitors"), View::Native64) {
        for name in all.subkeys().unwrap_or_default() {
            let key = format!(r"{print}\Monitors\{name}");
            if let Some(dll) = Key::open(Root::Machine, &key, View::Native64).ok().flatten().and_then(|k| k.string("Driver")) {
                library(f, cache, "print monitor", name, format!(r"HKLM\{key}"), dll, "System32", "SYSTEM", true);
            }
        }
    }
    for (environment, folder) in [("Windows x64", r"System32\spool\prtprocs\x64"), ("Windows ARM64", r"System32\spool\prtprocs\ARM64")] {
        let base = format!(r"{print}\Environments\{environment}\Print Processors");
        let Ok(Some(all)) = Key::open(Root::Machine, &base, View::Native64) else { continue };
        for name in all.subkeys().unwrap_or_default() {
            let key = format!(r"{base}\{name}");
            if let Some(dll) = Key::open(Root::Machine, &key, View::Native64).ok().flatten().and_then(|k| k.string("Driver")) {
                library(f, cache, "print processor", name, format!(r"HKLM\{key}"), dll, folder, "SYSTEM", true);
            }
        }
    }
    let time = r"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders";
    if let Ok(Some(all)) = Key::open(Root::Machine, time, View::Native64) {
        for name in all.subkeys().unwrap_or_default() {
            let key = format!(r"{time}\{name}");
            let Ok(Some(k)) = Key::open(Root::Machine, &key, View::Native64) else { continue };
            if let Some(dll) = k.string("DllName") {
                library(f, cache, "time provider", name, format!(r"HKLM\{key}"), dll, "System32", "LocalService", k.dword("Enabled") != Some(0));
            }
        }
    }
    for (view, folder, label) in [(View::Native64, "System32", ""), (View::Wow32, "SysWOW64", " (32-bit)")] {
        let key = r"SOFTWARE\Microsoft\NetSh";
        let Ok(Some(k)) = Key::open(Root::Machine, key, view) else { continue };
        for (name, value) in k.values().unwrap_or_default() {
            if let Some(dll) = value.as_str() {
                library(f, cache, "netsh helper", name, format!(r"HKLM\{key}{label}"), dll.to_string(), folder, "", true);
            }
        }
    }
}

/// Winsock providers: libraries Windows loads into every program that uses the network, for
/// name lookups (namespace providers) and for the protocols themselves (transport providers).
/// Each catalog exists twice on 64-bit Windows, for 64-bit and for 32-bit programs.
fn winsock(f: &mut Facts, cache: &mut Cache) {
    let base = r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters";
    let Ok(Some(p)) = Key::open(Root::Machine, base, View::Native64) else { return };
    let names = p.string("Current_NameSpace_Catalog").unwrap_or_else(|| "NameSpace_Catalog5".into());
    let protocols = p.string("Current_Protocol_Catalog").unwrap_or_else(|| "Protocol_Catalog9".into());
    let root = sysroot();
    // A 32-bit program asking for System32 is given SysWOW64: the file it really loads.
    let for_32_bit = |path: &str| -> String {
        let expanded = expand(path.trim().trim_matches('"'), &|n| std::env::var(n).ok());
        let prefix = format!(r"{}\system32\", root.to_lowercase());
        match expanded.to_lowercase().strip_prefix(&prefix) {
            Some(_) => Some(format!(r"{root}\SysWOW64\{}", &expanded[prefix.len()..])).filter(|p| Path::new(p).is_file()).unwrap_or(expanded),
            None => expanded,
        }
    };
    for (entries, label, narrow) in [("Catalog_Entries64", "", false), ("Catalog_Entries", " (for 32-bit programs)", true)] {
        let key = format!(r"{base}\{names}\{entries}");
        if let Ok(Some(all)) = Key::open(Root::Machine, &key, View::Native64) {
            for id in all.subkeys().unwrap_or_default() {
                let Ok(Some(k)) = Key::open(Root::Machine, &format!(r"{key}\{id}"), View::Native64) else { continue };
                let Some(dll) = k.string("LibraryPath") else { continue };
                // The name is often a pointer into a resource ("@file,-1000"): the library says more.
                let shown = k.string("DisplayString").filter(|d| !d.starts_with('@') && !d.trim().is_empty()).unwrap_or_else(|| dll.rsplit('\\').next().unwrap_or(&dll).to_string());
                let path = if narrow { for_32_bit(&dll) } else { dll };
                library(f, cache, "winsock provider", format!("name lookups: {shown}{label}"), format!(r"HKLM\{key}\{id}"), path, "System32", "", k.dword("Enabled") != Some(0));
            }
        }
        // Transport providers: one entry per protocol, the library's path at the start of each.
        let key = format!(r"{base}\{protocols}\{entries}");
        if let Ok(Some(all)) = Key::open(Root::Machine, &key, View::Native64) {
            let mut seen: Vec<(String, usize, String)> = Vec::new();
            for id in all.subkeys().unwrap_or_default() {
                let Ok(Some(k)) = Key::open(Root::Machine, &format!(r"{key}\{id}"), View::Native64) else { continue };
                let Ok(Some(Value::Binary(item))) = k.value("PackedCatalogItem") else { continue };
                let Some(dll) = crate::persist::winsock_library(&item) else { continue };
                match seen.iter_mut().find(|s| s.0.eq_ignore_ascii_case(&dll)) {
                    Some(s) => s.1 += 1,
                    None => seen.push((dll, 1, format!(r"HKLM\{key}\{id}"))),
                }
            }
            for (dll, count, location) in seen {
                let path = if narrow { for_32_bit(&dll) } else { dll };
                library(f, cache, "winsock provider", format!("network protocols: {count} protocol(s){label}"), location, path, "System32", "", true);
            }
        }
    }
}

/// Shell extensions: libraries Explorer loads into itself, for the small marks on icons (loaded
/// when Explorer starts) and for right-click menus (loaded at the first right-click). One entry
/// per library and owner; a class that names no library (an app package's own) is left out.
fn shell_extensions(f: &mut Facts, cache: &mut Cache) {
    // Where a class is looked up, and whose registry the extension is registered in.
    let mut owners: Vec<(Root, String, String, String)> = vec![(Root::Machine, r"SOFTWARE\Classes".into(), "machine".into(), r"HKLM\SOFTWARE\Classes".into())];
    if let Ok(Some(users)) = Key::open(Root::Users, "", View::Native64) {
        for hive in users.subkeys().unwrap_or_default().into_iter().filter(|s| s.ends_with("_Classes")) {
            owners.push((Root::Users, hive.clone(), format!("user {}", hive.trim_end_matches("_Classes")), format!(r"HKU\{hive}")));
        }
    }
    let library_of = |clsid: &str, own: Option<(Root, &str)>| -> Option<String> {
        let places = own.into_iter().map(|(r, b)| (r, b.to_string(), View::Native64)).chain([(Root::Machine, r"SOFTWARE\Classes".to_string(), View::Native64), (Root::Machine, r"SOFTWARE\Classes".to_string(), View::Wow32)]);
        places.into_iter().find_map(|(root, base, view)| Key::open(root, &format!(r"{base}\CLSID\{clsid}\InprocServer32"), view).ok().flatten().and_then(|k| k.string("")).filter(|d| !d.trim().is_empty()))
    };
    // (scope, library in lower case) -> (handler names, kinds, first key)
    let mut found: Vec<(String, String, Vec<String>, Vec<&'static str>, String)> = Vec::new();
    let mut add = |scope: &str, dll: String, name: String, kind: &'static str, location: String| {
        let key = dll.to_lowercase();
        match found.iter_mut().find(|x| x.0 == scope && x.1.to_lowercase() == key) {
            Some(x) => {
                if !x.2.contains(&name) {
                    x.2.push(name);
                }
                if !x.3.contains(&kind) {
                    x.3.push(kind);
                }
            }
            None => found.push((scope.to_string(), dll, vec![name], vec![kind], location)),
        }
    };
    let overlays = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers";
    for (view, label) in [(View::Native64, ""), (View::Wow32, " (32-bit)")] {
        let Ok(Some(all)) = Key::open(Root::Machine, overlays, view) else { continue };
        for name in all.subkeys().unwrap_or_default() {
            let Some(clsid) = Key::open(Root::Machine, &format!(r"{overlays}\{name}"), view).ok().flatten().and_then(|k| k.string("")) else { continue };
            if let Some(dll) = library_of(clsid.trim(), None) {
                add("machine", dll, name.trim().to_string(), "icon marks", format!(r"HKLM\{overlays}{label}\{name}"));
            }
        }
    }
    for (root, base, scope, shown) in &owners {
        for class in ["*", "AllFilesystemObjects", "Directory", r"Directory\Background", "Folder", "Drive"] {
            let key = format!(r"{base}\{class}\shellex\ContextMenuHandlers");
            let Ok(Some(all)) = Key::open(*root, &key, View::Native64) else { continue };
            for name in all.subkeys().unwrap_or_default() {
                // The class id is the key's value, or the key's own name.
                let value = Key::open(*root, &format!(r"{key}\{name}"), View::Native64).ok().flatten().and_then(|k| k.string("")).unwrap_or_default();
                let clsid = if value.trim().starts_with('{') { value.trim().to_string() } else if name.starts_with('{') { name.clone() } else { continue };
                if let Some(dll) = library_of(&clsid, Some((*root, base.as_str()))) {
                    add(scope, dll, if name.starts_with('{') { clsid.clone() } else { name.trim().to_string() }, "right-click menus", format!(r"{shown}\{class}\shellex\ContextMenuHandlers\{name}"));
                }
            }
        }
    }
    for (scope, dll, names, kinds, location) in found {
        let command = dll.clone();
        let mut a = Autorun { kind: "shell extension", name: format!("{} ({})", names.join(", "), kinds.join(" and ")), location, scope, target: resolve(&command), command, enabled: true, ..Default::default() };
        inspect(&mut a, cache);
        f.autoruns.push(a);
    }
}

/// Add-ins the Office programs load, and files in the folders Word and Excel open at every
/// start. Office installed by Click-to-Run (the usual kind) keeps its own add-ins and their
/// classes in its own copy of the registry: both places are read.
fn office(f: &mut Facts, cache: &mut Cache) {
    let c2r = r"SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software";
    // Where add-ins are registered: (hive, path of the Office key, registry view, whose, shown as)
    let mut homes: Vec<(Root, String, View, String, String)> = vec![
        (Root::Machine, r"SOFTWARE\Microsoft\Office".into(), View::Native64, "machine".into(), r"HKLM\SOFTWARE\Microsoft\Office".into()),
        (Root::Machine, r"SOFTWARE\Microsoft\Office".into(), View::Wow32, "machine".into(), r"HKLM\SOFTWARE\Microsoft\Office (32-bit)".into()),
        (Root::Machine, format!(r"{c2r}\Microsoft\Office"), View::Native64, "machine".into(), format!(r"HKLM\{c2r}\Microsoft\Office")),
        (Root::Machine, format!(r"{c2r}\Wow6432Node\Microsoft\Office"), View::Native64, "machine".into(), format!(r"HKLM\{c2r}\Wow6432Node\Microsoft\Office")),
    ];
    // Where an add-in's class is looked up, in the order tried.
    let mut classes: Vec<(Root, String, View)> = vec![(Root::Machine, r"SOFTWARE\Classes".into(), View::Native64), (Root::Machine, r"SOFTWARE\Classes".into(), View::Wow32), (Root::Machine, format!(r"{c2r}\Classes"), View::Native64), (Root::Machine, format!(r"{c2r}\Classes\Wow6432Node"), View::Native64)];
    if let Ok(Some(users)) = Key::open(Root::Users, "", View::Native64) {
        for sid in users.subkeys().unwrap_or_default() {
            if sid.ends_with("_Classes") {
                classes.insert(0, (Root::Users, sid.clone(), View::Native64));
            } else {
                homes.push((Root::Users, format!(r"{sid}\Software\Microsoft\Office"), View::Native64, format!("user {sid}"), format!(r"HKU\{sid}\Software\Microsoft\Office")));
            }
        }
    }
    let library = |progid: &str| -> Option<String> {
        classes.iter().find_map(|(root, base, view)| {
            let clsid = Key::open(*root, &format!(r"{base}\{progid}\CLSID"), *view).ok().flatten()?.string("")?;
            let server = Key::open(*root, &format!(r"{base}\CLSID\{clsid}\InprocServer32"), *view).ok().flatten()?;
            let dll = server.string("").unwrap_or_default();
            // An add-in written for .NET names the runtime as its library and itself as CodeBase.
            if dll.to_lowercase().ends_with("mscoree.dll") { server.string("CodeBase").map(|c| crate::persist::file_url(&c)).or(Some(dll)) } else { Some(dll).filter(|d| !d.trim().is_empty()) }
        })
    };
    for (root, base, view, scope, shown) in &homes {
        let Ok(Some(office)) = Key::open(*root, base, *view) else { continue };
        for app in office.subkeys().unwrap_or_default() {
            let Ok(Some(addins)) = Key::open(*root, &format!(r"{base}\{app}\Addins"), *view) else { continue };
            for progid in addins.subkeys().unwrap_or_default() {
                let Ok(Some(k)) = Key::open(*root, &format!(r"{base}\{app}\Addins\{progid}"), *view) else { continue };
                let load = k.dword("LoadBehavior");
                // An add-in made with Visual Studio's Office tools names a manifest file; a COM add-in a class.
                let command = k.string("Manifest").map(|m| crate::persist::file_url(m.split('|').next().unwrap_or(&m))).or_else(|| library(&progid)).unwrap_or_default();
                let mut a = Autorun {
                    kind: "office add-in",
                    name: format!("{app}: {}", k.string("FriendlyName").filter(|n| !n.trim().is_empty() && !n.starts_with('@')).map_or(progid.clone(), |n| format!("{n} ({progid})"))),
                    location: format!(r"{shown}\{app}\Addins\{progid}"),
                    scope: scope.clone(),
                    target: resolve(&command),
                    command,
                    enabled: crate::persist::addin_loads_at_start(load),
                    state: crate::persist::addin_load_words(load),
                    ..Default::default()
                };
                // Registered for the program but its class is not: Office has nothing to load.
                if a.command.is_empty() {
                    (a.enabled, a.state) = (false, "a leftover: its class is not registered, so nothing is loaded");
                }
                // A manifest names the add-in; its library lies beside it under the same name.
                if a.target.to_lowercase().ends_with(".vsto") {
                    let beside = Path::new(&a.target).with_extension("dll");
                    if beside.is_file() {
                        a.target = beside.display().to_string();
                    }
                }
                inspect(&mut a, cache);
                f.autoruns.push(a);
            }
        }
    }
    // Word opens every template and add-in in its STARTUP folder, Excel every file in XLSTART.
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    if let Ok(users) = std::fs::read_dir(format!(r"{drive}\Users")) {
        for user in users.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) {
            for (folder, app) in [(r"AppData\Roaming\Microsoft\Word\STARTUP", "Word"), (r"AppData\Roaming\Microsoft\Excel\XLSTART", "Excel")] {
                let dir = user.path().join(folder);
                let Ok(rd) = std::fs::read_dir(&dir) else { continue };
                let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_file() && !p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("~$") || n.eq_ignore_ascii_case("desktop.ini"))).collect();
                files.sort();
                for file in files {
                    let path = file.display().to_string();
                    f.autoruns.push(Autorun { kind: "office startup file", name: format!("{app}: {}", file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()), location: dir.display().to_string(), scope: format!("user folder {}", user.file_name().to_string_lossy()), command: path.clone(), target: path, exists: Some(true), signature: "not checked", enabled: true, ..Default::default() });
                }
            }
        }
    }
}

pub fn collect(budget: &Budget, errors: &mut Vec<String>) -> Facts {
    let mut f = Facts::default();
    let mut cache = Cache::default();
    hooks(&mut f);
    places(&mut f, &mut cache);
    let off = switched_off_entries();
    run_keys(&mut f, &mut cache, &off);
    startup_folders(&mut f, &mut cache, &off);
    more_places(&mut f, &mut cache);
    office(&mut f, &mut cache);
    winsock(&mut f, &mut cache);
    shell_extensions(&mut f, &mut cache);
    com_overrides(&mut f, budget);
    wmi_subscriptions(&mut f, errors);
    services(&mut f, &mut cache, budget, errors);
    if !f.out_of_time {
        tasks(&mut f, &mut cache, budget, errors);
    }
    ps_profiles(&mut f);
    // A stored command line can carry a key, token or password (seen on a real PC: an agent's
    // service started with its key). What it starts has been worked out from the full line
    // above; from here on, and in everything written, the value is not there.
    for a in f.autoruns.iter_mut() {
        a.command = crate::model::command_without_secrets(&a.command);
    }
    for h in f.hooks.iter_mut() {
        h.value = crate::model::command_without_secrets(&h.value);
    }
    f
}

fn ps_profiles(f: &mut Facts) {
    use crate::persist::PsProfile;
    let sysroot = sysroot();
    let mut check = |path: String, scope: &'static str| {
        if let Ok(m) = std::fs::metadata(&path) {
            if m.is_file() && m.len() > 0 {
                f.ps_profiles.push(PsProfile { path, scope, size: m.len() });
            }
        }
    };
    for name in ["Profile.ps1", "Microsoft.PowerShell_profile.ps1"] {
        check(format!(r"{sysroot}\System32\WindowsPowerShell\v1.0\{name}"), "all users, Windows PowerShell");
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        for name in ["Profile.ps1", "Microsoft.PowerShell_profile.ps1"] {
            check(format!(r"{pf}\PowerShell\7\{name}"), "all users, PowerShell 7");
        }
    }
    for sid_key in Key::open(Root::Users, "", View::Native64).and_then(|k| k.ok_or_else(|| "no HKU".to_string())?.subkeys()).unwrap_or_default() {
        if !sid_key.starts_with("S-1-5-21-") || sid_key.ends_with("_Classes") { continue; }
        if let Some(docs) = Key::open(Root::Users, &format!(r"{sid_key}\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"), View::Native64)
            .ok().flatten().and_then(|k| k.string("Personal"))
        {
            let docs = crate::harden::expand(&docs, &|n| std::env::var(n).ok());
            for name in ["Profile.ps1", "Microsoft.PowerShell_profile.ps1"] {
                check(format!(r"{docs}\WindowsPowerShell\{name}"), "per user, Windows PowerShell");
                check(format!(r"{docs}\PowerShell\{name}"), "per user, PowerShell 7");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine() {
        let mut errors = Vec::new();
        let f = collect(&Budget::new(120), &mut errors);
        // Windows' own services are there, found as files and signed as Windows'.
        let log = f.autoruns.iter().find(|a| a.kind == "service" && a.name.eq_ignore_ascii_case("EventLog")).expect("the event log service");
        assert!(log.exists == Some(true) && log.target.to_lowercase().ends_with("wevtsvc.dll") && windows_signed(log.signature, log.signer.as_deref()) && log.state == "running", "{log:?}");
        // A stock Windows has its hooks as shipped.
        for what in ["Winlogon Shell", "Winlogon Userinit", "Boot execute", "LSA authentication packages"] {
            let h = f.hooks.iter().find(|h| h.what == what).unwrap_or_else(|| panic!("{what}"));
            assert!(!h.odd, "{h:?}");
        }
        assert!(f.hooks.iter().any(|h| h.what == "Sign-in screen program" && !h.odd));
        // A stock Windows lets nobody below administrator add to the machine's Run key or change the event log service.
        assert!(f.places.iter().any(|p| p.what == "Run key" && p.writers.is_empty()), "{:?}", f.places);
        assert!(log.entry_writers.is_empty() && log.folder_writers.is_empty(), "{log:?}");
        assert_eq!(resolve("explorer.exe").to_lowercase(), format!(r"{}\explorer.exe", sysroot()).to_lowercase());
        // The libraries Windows itself registers for the spooler, the time service and netsh are
        // found as files and are signed as Windows'.
        for (kind, name, file) in [("print monitor", "Local Port", "localspl.dll"), ("print processor", "winprint", "winprint.dll"), ("time provider", "NtpClient", "w32time.dll"), ("netsh helper", "2", "ifmon.dll")] {
            let a = f.autoruns.iter().find(|a| a.kind == kind && a.name == name).unwrap_or_else(|| panic!("{kind} {name}"));
            assert!(a.exists == Some(true) && a.target.to_lowercase().ends_with(file) && windows_signed(a.signature, a.signer.as_deref()), "{a:?}");
        }
        // Active Setup's markers that start nothing are not entries; every entry names a program.
        assert!(f.autoruns.iter().filter(|a| a.kind == "active setup").all(|a| crate::persist::names_a_program(&a.command)));
        assert!(f.autoruns.iter().any(|a| a.kind == "active setup"));
        assert_eq!(resolve(r"\SystemRoot\System32\x.exe").to_lowercase(), format!(r"{}\system32\x.exe", sysroot()).to_lowercase());
    }
}
