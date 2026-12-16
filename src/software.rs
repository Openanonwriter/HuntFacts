//! Phase 3, first half: what is installed, as Windows has it on record. Programs from the
//! uninstall lists (64-bit, 32-bit, each signed-in user's) and Store-style packages. The facts
//! come from `win::software`; the judgement is here and is tested on any machine.

use crate::escalate::Step;
use crate::model::{Finding, Severity};

#[derive(Clone, Debug, Default)]
pub struct Program {
    pub name: String,
    pub version: String,
    pub publisher: String,
    /// "machine", "machine (32-bit)" or "user S-1-5-21-..."
    pub scope: String,
    /// The name of its key in the uninstall list.
    pub key: String,
    /// Where it says it is installed; empty when it does not say.
    pub location: String,
    pub location_exists: Option<bool>,
    /// Who below administrator level can write to that folder (names).
    pub location_writers: Vec<String>,
    /// YYYYMMDD as the installer wrote it; empty when it did not.
    pub installed: String,
    /// Hidden from "Apps" in Settings.
    pub system_component: bool,
}

/// A Store-style (packaged) app registered for the whole machine.
#[derive(Clone, Debug, Default)]
pub struct Package {
    pub full_name: String,
    pub path: String,
    /// Not under Windows' own folders for packaged apps: sideloaded, or registered from a
    /// developer's folder.
    pub outside_store: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub programs: Vec<Program>,
    /// Entries in the uninstall lists that have no display name (parts of other installs).
    pub unnamed: u32,
    pub packages: Vec<Package>,
    /// Extensions of code editors (VS Code and the editors built on it), per user.
    pub editor_extensions: Vec<EditorExtension>,
}

/// An extension installed in a code editor. It runs with the user's rights whenever the editor
/// is open and can read everything the user opens in it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EditorExtension {
    /// The profile folder's name.
    pub user: String,
    /// "VS Code", "VS Code Insiders", "Cursor", "VSCodium", "Windsurf"
    pub editor: &'static str,
    /// publisher.name
    pub id: String,
    pub version: String,
    pub publisher: String,
    /// "gallery" for the editor's marketplace, "vsix" for a file somebody installed by hand;
    /// empty when the editor's list does not say.
    pub source: String,
}

/// The extensions an editor lists in its own `extensions.json` (the file VS Code keeps in the
/// user's extensions folder). Entries the editor ships itself are left out.
pub fn parse_editor_extensions(text: &str, user: &str, editor: &'static str) -> Vec<EditorExtension> {
    let Ok(doc) = crate::json::Json::parse(text) else { return Vec::new() };
    let s = |v: Option<&crate::json::Json>| v.and_then(crate::json::Json::as_str).unwrap_or("").to_string();
    let mut out: Vec<EditorExtension> = doc
        .as_arr()
        .iter()
        .filter(|e| !matches!(e.get("metadata").and_then(|m| m.get("isBuiltin")), Some(crate::json::Json::Bool(true))))
        .map(|e| EditorExtension { user: user.to_string(), editor, id: s(e.get("identifier").and_then(|i| i.get("id"))), version: s(e.get("version")), publisher: s(e.get("metadata").and_then(|m| m.get("publisherDisplayName"))), source: s(e.get("metadata").and_then(|m| m.get("source"))) })
        .filter(|e| !e.id.is_empty())
        .collect();
    out.sort_by(|a, b| a.id.to_lowercase().cmp(&b.id.to_lowercase()));
    out
}

/// Remote access and remote management software, by a word in the program's name.
const REMOTE: &[&str] = &[
    "anydesk", "teamviewer", "screenconnect", "connectwise control", "splashtop", "rustdesk", "logmein", "gotoassist", "goto resolve", "atera", "ninjarmm", "ninjaone", "tightvnc", "ultravnc",
    "realvnc", "tigervnc", "vnc server", "chrome remote desktop", "ngrok", "tailscale", "zerotier", "radmin", "ammyy", "supremo", "dwservice", "dwagent", "remote utilities", "meshagent", "meshcentral",
    "netsupport", "action1", "simplehelp", "syncro", "kaseya", "n-able", "take control", "pulseway", "dameware", "bomgar", "beyondtrust", "parsec", "zoho assist", "aeroadmin", "hoptodesk", "getscreen",
    "remotepc", "fleetdeck", "tactical rmm", "tacticalrmm", "datto rmm", "centrastage", "openssh", "rcalink",
];

/// Tools an intruder brings or looks for: network scanners, bulk copy to cloud storage, process
/// tampering. All have honest uses; on a box where nobody remembers installing them they matter.
const INTRUDER: &[&str] = &["nmap", "advanced ip scanner", "angry ip scanner", "softperfect network scanner", "rclone", "megasync", "process hacker", "system informer", "mimikatz", "psexec", "bloodhound", "impacket"];

fn matches(name: &str, words: &[&str]) -> bool {
    let n = name.to_lowercase();
    words.iter().any(|w| n.contains(w))
}

pub fn is_remote_tool(name: &str) -> bool {
    matches(name, REMOTE)
}

/// Remote management products whose own name is an everyday word, told by who made them.
const REMOTE_MAKERS: &[&str] = &["level software"];

/// Remote access or management software, by the program's name or, where the name is an
/// everyday word, by its maker.
pub fn is_remote_program(name: &str, publisher: &str) -> bool {
    is_remote_tool(name) || REMOTE_MAKERS.iter().any(|m| publisher.to_lowercase().contains(m))
}

pub fn is_intruder_tool(name: &str) -> bool {
    matches(name, INTRUDER)
}

/// A folder that is one program's own: at least two levels below the drive, so that a careless
/// entry pointing at `C:\` or `C:\Program Files` is not judged as if it were the program's folder.
fn own_folder(location: &str) -> bool {
    let l = location.trim().trim_end_matches('\\').to_lowercase();
    let parts: Vec<&str> = l.split('\\').filter(|p| !p.is_empty()).collect();
    parts.len() >= 3 || (parts.len() == 2 && !matches!(parts[1], "program files" | "program files (x86)" | "windows" | "programdata" | "users"))
}

/// The folder Windows keeps packaged apps in, or part of Windows itself.
pub fn in_store_folders(path: &str) -> bool {
    let p = path.to_lowercase();
    p.len() > 2 && (p[2..].starts_with("\\program files\\windowsapps\\") || p[2..].starts_with("\\windows\\") || p[2..].starts_with("\\program files\\modifiablewindowsapps\\"))
}

/// Programs installed for everybody in a folder users can change: whoever starts the program
/// next runs what is there. One step per folder of such programs, so a game library is one line.
pub fn escalations(f: &Facts) -> Vec<Step> {
    let mut groups: Vec<(String, Vec<String>, Vec<&str>)> = Vec::new();
    for p in f.programs.iter().filter(|p| p.scope.starts_with("machine") && !p.location_writers.is_empty() && own_folder(&p.location) && !p.location.to_lowercase().contains("\\users\\")) {
        let loc = p.location.trim_end_matches('\\');
        let parent = loc.rsplit_once('\\').map_or(loc, |x| x.0).to_string();
        match groups.iter_mut().find(|g| g.0.eq_ignore_ascii_case(&parent) && g.1 == p.location_writers) {
            Some(g) => g.2.push(&p.name),
            None => groups.push((parent, p.location_writers.clone(), vec![&p.name])),
        }
    }
    groups
        .into_iter()
        .map(|(parent, who, names)| Step {
            who,
            becomes: "whoever runs the program (administrators included)".into(),
            via: "an installed program's folder is writable",
            object: if names.len() == 1 { format!("{} under {parent}", names[0]) } else { format!("{} programs under {parent}: {}{}", names.len(), names.iter().take(8).map(|n| n.to_string()).collect::<Vec<_>>().join(", "), if names.len() > 8 { ", ..." } else { "" }) },
            when: "when the program is next started",
        })
        .collect()
}

fn finding(id: &'static str, severity: Severity, title: impl Into<String>, evidence: String, why: &'static str, fix: &'static str, attack: &'static str) -> Finding {
    Finding { id, severity, title: title.into(), evidence, why, fix, attack, section: "software", shared: "" }
}

fn listed(mut items: Vec<String>, max: usize) -> String {
    items.sort();
    items.dedup();
    let more = items.len().saturating_sub(max);
    let mut s = items.into_iter().take(max).collect::<Vec<_>>().join("; ");
    if more > 0 {
        s.push_str(&format!("; and {more} more (see the PROGRAM lines)"));
    }
    s
}

pub fn judge(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    // Many installers put the version in the name already.
    let label = |p: &Program| if p.version.is_empty() || p.name.contains(&p.version) { p.name.clone() } else { format!("{} {}", p.name, p.version) };

    // Programs side by side in one folder with the same permissions (a game library, say) are one line.
    let mut groups: Vec<(String, String, Vec<&Program>)> = Vec::new();
    for p in f.programs.iter().filter(|p| p.scope.starts_with("machine") && !p.location_writers.is_empty() && own_folder(&p.location) && !p.location.to_lowercase().contains("\\users\\")) {
        let loc = p.location.trim_end_matches('\\');
        let parent = loc.rsplit_once('\\').map_or(loc, |x| x.0).to_string();
        // Names without the SID in brackets: the PROGRAM lines carry both.
        let who = p.location_writers.iter().map(|w| w.split(" (S-1-").next().unwrap_or(w)).collect::<Vec<_>>().join(", ");
        match groups.iter_mut().find(|g| g.0.eq_ignore_ascii_case(&parent) && g.1 == who) {
            Some(g) => g.2.push(p),
            None => groups.push((parent, who, vec![p])),
        }
    }
    let writable: Vec<String> = groups
        .iter()
        .map(|(parent, who, ps)| {
            if ps.len() == 1 {
                format!("{} in {} (writable by {who})", ps[0].name, ps[0].location.trim_end_matches('\\'))
            } else {
                let mut names: Vec<&str> = ps.iter().map(|p| p.name.as_str()).collect();
                names.sort_unstable();
                names.dedup();
                let more = names.len().saturating_sub(5);
                format!("{} programs, each in its own folder under {parent}, each folder writable by {who}: {}{}", ps.len(), names.iter().take(5).copied().collect::<Vec<_>>().join(", "), if more > 0 { format!(", and {more} more") } else { String::new() })
            }
        })
        .collect();
    if !writable.is_empty() {
        out.push(finding(
            "HF-SW-INSTALL-DIR-WRITABLE",
            Severity::Medium,
            "Program(s) installed for everyone in a folder that users without administrator rights can change",
            listed(writable, 15),
            "Whoever can write there can replace the program's files. The next person to start it, or the service that runs it, then runs their code: the usual way from a normal account to an administrator's or SYSTEM.",
            "Correct the folder's permissions (only administrators and SYSTEM may change it), or reinstall the program to Program Files.",
            "T1574",
        ));
    }
    let remote: Vec<String> = f.programs.iter().filter(|p| is_remote_program(&p.name, &p.publisher)).map(|p| format!("{} [{}]", label(p), p.scope)).collect();
    if !remote.is_empty() {
        out.push(finding(
            "HF-SW-REMOTE-ACCESS",
            Severity::Low,
            "Remote access software is installed",
            listed(remote, 20),
            "Each is a way onto this machine that does not pass Remote Desktop's or the firewall's rules, and that works with the tool's own account or code. Intruders install the same tools because they look ordinary.",
            "Keep the ones somebody here uses and knows the account of; remove the rest.",
            "T1219",
        ));
    }
    let tools: Vec<String> = f.programs.iter().filter(|p| is_intruder_tool(&p.name)).map(|p| format!("{} [{}]", label(p), p.scope)).collect();
    if !tools.is_empty() {
        out.push(finding(
            "HF-SW-INTRUDER-TOOLS",
            Severity::Info,
            "Tools that intruders also use are installed",
            listed(tools, 20),
            "Network scanners, bulk copy to cloud storage and process tools are what an intruder brings along. Fine where an administrator installed them; worth a question where nobody did.",
            "Ask who installed each and when (the PROGRAM lines give the install day where the installer wrote one).",
            "",
        ));
    }
    // Editor extensions: every one runs as the user; one installed from a file came from nowhere the editor checks.
    let by_hand: Vec<String> = f.editor_extensions.iter().filter(|e| e.source.eq_ignore_ascii_case("vsix")).map(|e| format!("{} {} in {} [{}]", e.id, e.version, e.editor, e.user)).collect();
    if !by_hand.is_empty() {
        out.push(finding(
            "HF-SW-EDITOR-EXTENSION-FROM-FILE",
            Severity::Low,
            "Editor extension(s) installed from a file, not from the editor's marketplace",
            listed(by_hand, 20),
            "An extension runs inside the editor with the user's rights: it sees every file opened, the terminal, and any sign-in the editor holds for source hosting or the cloud. One installed from a file was never looked at by the marketplace and is not updated by it. Developers install their own builds this way; so does somebody who wants code to run in a developer's editor.",
            "Ask the user where each came from. Remove what nobody can account for (the editor's Extensions view, or the folder under .vscode\\extensions).",
            "T1176.002",
        ));
    }
    if !f.editor_extensions.is_empty() {
        let all: Vec<String> = f.editor_extensions.iter().map(|e| format!("{} {}{} in {} [{}]", e.id, e.version, if e.publisher.is_empty() { String::new() } else { format!(" by {}", e.publisher) }, e.editor, e.user)).collect();
        out.push(finding(
            "HF-SW-EDITOR-EXTENSIONS",
            Severity::Info,
            "Code editor extensions installed",
            listed(all, 40),
            "Each of these runs with the user's rights whenever the editor is open. On a developer's or administrator's machine that is code with access to source, keys and cloud sign-ins, installed with one click and updated by its publisher.",
            "Nothing to fix by itself. Keep the list short and to publishers you know.",
            "T1176.002",
        ));
    }
    let sideloaded: Vec<String> = f.packages.iter().filter(|p| p.outside_store).map(|p| format!("{} in {}", p.full_name, p.path)).collect();
    if !sideloaded.is_empty() {
        out.push(finding(
            "HF-SW-PACKAGE-OUTSIDE-STORE",
            Severity::Low,
            "Packaged app(s) registered from outside Windows' own app folders",
            listed(sideloaded, 15),
            "A packaged app normally lives where only Windows can change it. One registered from another folder was sideloaded or registered by a developer tool, and its files can be changed by whoever can write there.",
            "Check each is wanted; a developer's own test apps are the harmless case.",
            "T1204",
        ));
    }
    let gone: Vec<String> = f.programs.iter().filter(|p| p.location_exists == Some(false)).map(|p| format!("{} -> {}", p.name, p.location)).collect();
    if !gone.is_empty() {
        out.push(finding(
            "HF-SW-FOLDER-GONE",
            Severity::Info,
            "Program(s) still on the installed list whose folder is gone",
            listed(gone, 15),
            "Leftovers of removals. Harmless in themselves; they make the installed list say more than is there.",
            "Nothing needed; remove the entries to keep the list true.",
            "",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prog(name: &str, scope: &str, location: &str) -> Program {
        Program { name: name.into(), scope: scope.into(), location: location.into(), location_exists: Some(true), ..Default::default() }
    }

    #[test]
    fn an_ordinary_list_has_no_findings() {
        let f = Facts {
            programs: vec![prog("7-Zip 24.08 (x64)", "machine", r"C:\Program Files\7-Zip\"), prog("Notepad++", "machine (32-bit)", ""), prog("Some Game", "user S-1-5-21-1-2-3-1001", r"C:\Users\ann\AppData\Local\Game")],
            packages: vec![Package { full_name: "Microsoft.WindowsCalculator_11.2405.2.0_x64__8wekyb3d8bbwe".into(), path: r"C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_11.2405.2.0_x64__8wekyb3d8bbwe".into(), outside_store: false }],
            editor_extensions: vec![],
            unnamed: 40,
        };
        assert_eq!(judge(&f).len(), 0);
    }

    #[test]
    fn what_is_pointed_out() {
        let mut open = prog("Vendor Agent", "machine", r"C:\Vendor\Agent");
        open.location_writers = vec!["BUILTIN\\Users (S-1-5-32-545)".into()];
        // Not judged: a careless entry that names a shared folder, and a per-user install in the user's own profile.
        let mut root = prog("Careless", "machine", r"C:\Program Files\");
        root.location_writers = vec!["x".into()];
        let mut mine = prog("Mine", "user S-1-5-21-1-2-3-1001", r"C:\Users\ann\AppData\Local\Mine");
        mine.location_writers = vec!["PC\\ann".into()];
        let mut any = prog("AnyDesk", "machine (32-bit)", r"C:\Program Files (x86)\AnyDesk");
        any.version = "8.0.9".into();
        // The version is in the name already: not said twice.
        let mut nmap = prog("Nmap 7.95", "machine (32-bit)", "");
        nmap.version = "7.95".into();
        let mut gone = prog("Old Thing", "machine", r"C:\Program Files\Old Thing");
        gone.location_exists = Some(false);
        let f = Facts {
            programs: vec![open, root, mine, any, nmap, prog("TightVNC", "machine", ""), gone],
            packages: vec![Package { full_name: "Dev.App_1.0.0.0_x64__abc".into(), path: r"C:\Users\ann\source\App\bin".into(), outside_store: true }],
            editor_extensions: vec![],
            unnamed: 0,
        };
        let got: Vec<_> = judge(&f).into_iter().map(|x| (x.id, x.severity, x.evidence)).collect();
        assert_eq!(got, [
            ("HF-SW-INSTALL-DIR-WRITABLE", Severity::Medium, r"Vendor Agent in C:\Vendor\Agent (writable by BUILTIN\Users)".to_string()),
            ("HF-SW-REMOTE-ACCESS", Severity::Low, "AnyDesk 8.0.9 [machine (32-bit)]; TightVNC [machine]".to_string()),
            ("HF-SW-INTRUDER-TOOLS", Severity::Info, "Nmap 7.95 [machine (32-bit)]".to_string()),
            ("HF-SW-PACKAGE-OUTSIDE-STORE", Severity::Low, r"Dev.App_1.0.0.0_x64__abc in C:\Users\ann\source\App\bin".to_string()),
            ("HF-SW-FOLDER-GONE", Severity::Info, r"Old Thing -> C:\Program Files\Old Thing".to_string()),
        ]);
        // A game library: seven programs side by side with the same permissions are one line.
        let lib: Vec<Program> = (1..=7)
            .map(|i| {
                let mut g = prog(&format!("Game {i}"), "machine", &format!(r"D:\Lib\common\Game{i}"));
                g.location_writers = vec!["BUILTIN\\Users (S-1-5-32-545)".into(), "PC\\ann (S-1-5-21-1-2-3-1001)".into()];
                g
            })
            .collect();
        let lib_facts = Facts { programs: lib.clone(), ..Default::default() };
        assert_eq!(escalations(&lib_facts).iter().map(|s| s.object.as_str()).collect::<Vec<_>>(), [r"7 programs under D:\Lib\common: Game 1, Game 2, Game 3, Game 4, Game 5, Game 6, Game 7"]);
        let got = judge(&Facts { programs: lib, ..Default::default() });
        assert_eq!(got[0].evidence, r"7 programs, each in its own folder under D:\Lib\common, each folder writable by BUILTIN\Users, PC\ann: Game 1, Game 2, Game 3, Game 4, Game 5, and 2 more");
        assert!(in_store_folders(r"C:\Windows\SystemApps\X") && in_store_folders(r"D:\Program Files\WindowsApps\Y") && !in_store_folders(r"C:\Program Files\Other\Z") && !in_store_folders(""));
        assert!(own_folder(r"C:\Vendor") && own_folder(r"C:\Program Files\X") && !own_folder(r"C:\") && !own_folder(r"C:\Program Files (x86)\") && !own_folder(r"C:\Users"));
        assert_eq!(listed((0..20).map(|i| format!("p{i:02}")).collect(), 2), "p00; p01; and 18 more (see the PROGRAM lines)");
    }

    #[test]
    fn remote_management_by_name_or_maker() {
        // A product whose name is an everyday word is told by its maker.
        assert!(is_remote_program("Level", "Level Software, Inc.") && is_remote_program("AnyDesk", "") && is_remote_program("TightVNC 2.8", "GlavSoft"));
        assert!(!is_remote_program("Level Editor", "Some Games Ltd") && !is_remote_program("Spirit Level", "") && !is_remote_program("7-Zip", "Igor Pavlov"));
    }

    #[test]
    fn editor_extensions() {
        // The editor's own list, as VS Code writes it (seen on a real PC), cut to what is read.
        let text = r#"[{"identifier":{"id":"rust-lang.rust-analyzer","uuid":"x"},"version":"0.3.3113","location":{"$mid":1,"path":"/c:/Users/ann/.vscode/extensions/rust-lang.rust-analyzer-0.3.3113-win32-x64","scheme":"file"},"relativeLocation":"rust-lang.rust-analyzer-0.3.3113-win32-x64","metadata":{"isApplicationScoped":false,"isMachineScoped":false,"isBuiltin":false,"installedTimestamp":1794502698238,"pinned":false,"source":"gallery","id":"x","publisherId":"y","publisherDisplayName":"The Rust Programming Language ","targetPlatform":"win32-x64","updated":true}},
{"identifier":{"id":"someone.helper"},"version":"1.0.0","metadata":{"isBuiltin":false,"source":"vsix","publisherDisplayName":""}},
{"identifier":{"id":"vscode.git"},"version":"1.0.0","metadata":{"isBuiltin":true,"source":"gallery"}},
{"version":"9.9.9"}]"#;
        let got = parse_editor_extensions(text, "ann", "VS Code");
        assert_eq!(got.iter().map(|e| (e.id.as_str(), e.version.as_str(), e.source.as_str(), e.publisher.trim())).collect::<Vec<_>>(), [("rust-lang.rust-analyzer", "0.3.3113", "gallery", "The Rust Programming Language"), ("someone.helper", "1.0.0", "vsix", "")]);
        assert_eq!((parse_editor_extensions("not json", "ann", "VS Code"), parse_editor_extensions("{}", "ann", "VS Code"), parse_editor_extensions("[]", "ann", "VS Code")), (vec![], vec![], vec![]));
        let found = judge(&Facts { editor_extensions: got.clone(), ..Default::default() });
        assert_eq!(found.iter().map(|x| (x.id, x.severity, x.attack, x.evidence.as_str())).collect::<Vec<_>>(), [
            ("HF-SW-EDITOR-EXTENSION-FROM-FILE", Severity::Low, "T1176.002", "someone.helper 1.0.0 in VS Code [ann]"),
            ("HF-SW-EDITOR-EXTENSIONS", Severity::Info, "T1176.002", "rust-lang.rust-analyzer 0.3.3113 by The Rust Programming Language  in VS Code [ann]; someone.helper 1.0.0 in VS Code [ann]"),
        ]);
        // All from the marketplace: listed, nothing pointed out.
        assert_eq!(judge(&Facts { editor_extensions: got[..1].to_vec(), ..Default::default() }).iter().map(|x| x.id).collect::<Vec<_>>(), ["HF-SW-EDITOR-EXTENSIONS"]);
    }
}
