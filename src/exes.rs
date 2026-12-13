//! Phase 3, second half: program files in the places a user without administrator rights can
//! write to (each profile's AppData, ProgramData, the Public folders, odd folders at the root of
//! the system drive), and what is in Program Files without being on the installed list. The
//! facts come from `win::exes`; the judgement is here and is tested on any machine.

use crate::model::{Finding, Severity};

/// One program file that is worth a line: not signed, signed but not trusted, or oddly named or placed.
#[derive(Clone, Debug, Default)]
pub struct Exe {
    pub path: String,
    pub size: u64,
    pub modified: Option<u64>,
    /// "unsigned", "untrusted", "embedded", "catalog", or "not checked" (cloud-only, unreadable).
    pub signature: &'static str,
    pub signer: Option<String>,
    /// Windows' status code for the signature check.
    pub status: i32,
    pub sha256: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// The folders that were walked.
    pub roots: Vec<String>,
    pub seen: u64,
    /// Program files with a trusted signature, counted per signer, most first.
    pub signers: Vec<(String, u64)>,
    /// Everything that is not trusted, and trusted files that are oddly named or placed.
    pub listed: Vec<Exe>,
    pub not_checked: u64,
    /// Folders in Program Files that nothing on the installed list accounts for.
    pub unregistered: Vec<String>,
    pub out_of_time: bool,
}

/// The signature does not match the file: it was changed after it was signed.
pub const BAD_DIGEST: i32 = 0x8009_6010_u32 as i32;

/// Names of Windows' own processes. A program file of this name outside Windows' folders is
/// either a copy made to run a Windows tool from elsewhere, or something dressed up as one.
const SYSTEM_NAMES: &[&str] = &[
    "svchost.exe", "lsass.exe", "csrss.exe", "smss.exe", "winlogon.exe", "services.exe", "wininit.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "rundll32.exe", "regsvr32.exe",
    "dwm.exe", "ctfmon.exe", "sihost.exe", "runtimebroker.exe", "searchindexer.exe", "wuauclt.exe", "mshta.exe", "cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "explorer.exe", "lsm.exe",
    "userinit.exe", "fontdrvhost.exe", "wmiprvse.exe", "msiexec.exe",
];

/// For a file inside an installed app package (`...\Program Files\WindowsApps\<package>\...`):
/// the package's folder name. Such files are signed as a package, not one by one, so a
/// file-by-file check calls them unsigned; seen on a real PC with Microsoft's own apps.
pub fn app_package(path: &str) -> Option<&str> {
    let lower = path.to_lowercase();
    let at = lower.find("\\program files\\windowsapps\\")? + "\\program files\\windowsapps\\".len();
    let rest = path.get(at..)?;
    let name = rest.split('\\').next()?;
    // A package folder is Name_Version_Architecture_ResourceId_PublisherId.
    (rest.len() > name.len() && name.matches('_').count() >= 4).then_some(name)
}

/// Who published an app package, from the publisher id its folder name ends with, for the two
/// ids that are Microsoft's.
pub fn package_publisher(package: &str) -> &'static str {
    match package.rsplit('_').next().unwrap_or("") {
        "8wekyb3d8bbwe" => "Microsoft Corporation (by the package's publisher id)",
        "cw5n1h2txyewy" => "Microsoft Windows (by the package's publisher id)",
        _ => "",
    }
}

pub fn file_name(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

pub fn is_system_name(path: &str) -> bool {
    SYSTEM_NAMES.contains(&file_name(path).to_lowercase().as_str())
}

/// "invoice.pdf.exe": a document's extension in front of the real one.
pub fn double_extension(path: &str) -> bool {
    let name = file_name(path).to_lowercase();
    let parts: Vec<&str> = name.rsplitn(3, '.').collect();
    parts.len() == 3 && matches!(parts[1].trim(), "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "rtf" | "jpg" | "jpeg" | "png" | "gif" | "zip" | "mp3" | "mp4" | "htm" | "html" | "csv")
}

/// A place where installers do not put programs: directly in a folder everybody shares, or
/// loose in the top of a profile's data folders.
pub fn odd_place(path: &str) -> Option<&'static str> {
    let p = path.to_lowercase();
    let parts: Vec<&str> = p.split('\\').collect();
    let n = parts.len();
    if n < 3 {
        return None;
    }
    if parts[1] == "programdata" && n == 3 {
        return Some("directly in ProgramData");
    }
    if parts[1] == "users" && parts[2] == "public" {
        return Some("in the Public folder");
    }
    if parts[1] == "users" && n == 4 {
        return Some("loose in a user's profile folder");
    }
    if parts[1] == "users" && n == 6 && parts[3] == "appdata" && matches!(parts[4], "roaming" | "local" | "locallow") {
        return Some("loose in a user's AppData");
    }
    None
}

fn trusted(e: &Exe) -> bool {
    matches!(e.signature, "embedded" | "catalog")
}

fn microsoft(e: &Exe) -> bool {
    trusted(e) && e.signer.as_deref().is_some_and(|s| s.starts_with("Microsoft "))
}

fn finding(id: &'static str, severity: Severity, title: &str, evidence: String, why: &'static str, fix: &'static str, attack: &'static str) -> Finding {
    Finding { id, severity, title: title.into(), evidence, why, fix, attack, section: "programs", shared: "" }
}

fn listed(mut items: Vec<String>, max: usize) -> String {
    items.sort();
    items.dedup();
    let more = items.len().saturating_sub(max);
    let mut s = items.into_iter().take(max).collect::<Vec<_>>().join("; ");
    if more > 0 {
        s.push_str(&format!("; and {more} more (see the EXE lines)"));
    }
    s
}

/// The folder two levels below a walked root, to group a long list by.
fn group<'a>(path: &'a str, roots: &[String]) -> &'a str {
    let root = roots.iter().filter(|r| path.len() > r.len() && path[..r.len()].eq_ignore_ascii_case(r)).max_by_key(|r| r.len());
    let start = root.map_or(0, |r| r.len() + 1);
    match path[start.min(path.len())..].find('\\') {
        Some(i) => &path[..start + i],
        None => path,
    }
}

pub fn judge(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    let who = |e: &Exe| e.signer.clone().unwrap_or_else(|| e.signature.to_string());

    let tampered: Vec<String> = f.listed.iter().filter(|e| e.status == BAD_DIGEST).map(|e| format!("{} (signed by {})", e.path, e.signer.as_deref().unwrap_or("an unreadable name"))).collect();
    if !tampered.is_empty() {
        out.push(finding(
            "HF-PROG-CHANGED-AFTER-SIGNING",
            Severity::High,
            "Program file(s) changed after they were signed",
            listed(tampered, 15),
            "The file carries a publisher's signature that no longer matches its content: it was patched, infected or damaged after the publisher signed it.",
            "Treat the file as untrusted. Compare its hash with the publisher's, and reinstall the program from the publisher.",
            "T1036.001",
        ));
    }
    let dressed: Vec<&Exe> = f.listed.iter().filter(|e| is_system_name(&e.path)).collect();
    if !dressed.is_empty() {
        out.push(finding(
            "HF-PROG-WINDOWS-NAME",
            if dressed.iter().any(|e| !microsoft(e)) { Severity::High } else { Severity::Medium },
            "Program file(s) with the name of a Windows system program, outside Windows' folders",
            listed(dressed.iter().map(|e| format!("{} ({})", e.path, who(e))).collect(), 15),
            "In a process list it reads as part of Windows. One signed by Microsoft is a copy of the real tool, made so it can be run from a place nobody watches; one that is not is something else under that name.",
            "Find out what put it there. Nothing legitimate needs a system program's name in a user-writable folder.",
            "T1036.005",
        ));
    }
    let double: Vec<String> = f.listed.iter().filter(|e| double_extension(&e.path)).map(|e| format!("{} ({})", e.path, who(e))).collect();
    if !double.is_empty() {
        out.push(finding(
            "HF-PROG-DOUBLE-EXTENSION",
            Severity::High,
            "Program file(s) named to look like documents",
            listed(double, 15),
            "With file extensions hidden, as Windows hides them by default, the file shows as a document. Opening it runs it.",
            "Do not open it. Find where it came from (mail, download) and who has run it.",
            "T1036.007",
        ));
    }
    let loose: Vec<String> = f.listed.iter().filter(|e| !trusted(e)).filter_map(|e| odd_place(&e.path).map(|why| format!("{} ({why}, {})", e.path, e.signature))).collect();
    if !loose.is_empty() {
        out.push(finding(
            "HF-PROG-LOOSE-UNSIGNED",
            Severity::Medium,
            "Unsigned program file(s) where installers do not put programs",
            listed(loose, 15),
            "Installed software sits in its own folder. A program file lying loose in a shared folder or in the top of a profile was dropped there by a script, a download or by hand, and nothing vouches for it.",
            "Identify each (the EXE lines give size, date and SHA-256 to look up) and delete what nobody can account for.",
            "T1204.002",
        ));
    }
    let unsigned: Vec<&Exe> = f.listed.iter().filter(|e| !trusted(e) && e.signature != "not checked").collect();
    if !unsigned.is_empty() {
        let mut groups: Vec<(String, usize)> = Vec::new();
        for e in &unsigned {
            let g = group(&e.path, &f.roots).to_string();
            match groups.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(&g)) {
                Some(x) => x.1 += 1,
                None => groups.push((g, 1)),
            }
        }
        groups.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.to_lowercase().cmp(&b.0.to_lowercase())));
        let more = groups.len().saturating_sub(12);
        let mut evidence = format!("{} of {} program files; most in: {}", unsigned.len(), f.seen, groups.iter().take(12).map(|(g, n)| format!("{g} ({n})")).collect::<Vec<_>>().join("; "));
        if more > 0 {
            evidence.push_str(&format!("; and {more} more folders"));
        }
        out.push(finding(
            "HF-PROG-UNSIGNED",
            Severity::Info,
            "Program files without a trusted signature, in places users can write to",
            evidence,
            "Much of this is ordinary (developer tools, games, small utilities). It is the list to read when looking for something that does not belong: each has an EXE line with its size, date and SHA-256.",
            "Nothing by itself. Look into the folders nobody recognises.",
            "",
        ));
    }
    if !f.unregistered.is_empty() {
        out.push(finding(
            "HF-PROG-NOT-ON-INSTALLED-LIST",
            Severity::Info,
            "Folder(s) in Program Files that nothing on the installed list accounts for",
            listed(f.unregistered.clone(), 20),
            "Copied in by hand, left by a removal, or installed by something that did not register it. Matched by install folder and by name, so a program registered under a different name shows here too.",
            "Nothing by itself; check the ones nobody recognises.",
            "",
        ));
    }
    out
}

/// Whether a folder in Program Files is accounted for: something on the installed list says it
/// is installed there or below, or carries the folder's name in its own name or its publisher's.
pub fn accounted_for(folder: &str, programs: &[crate::software::Program]) -> bool {
    let f = folder.trim_end_matches('\\').to_lowercase();
    let name = file_name(&f).to_string();
    let squash = |s: &str| s.to_lowercase().chars().filter(|c| c.is_alphanumeric()).collect::<String>();
    let key = squash(&name);
    // A short folder name ("HP") counts only as a whole word of a program's name or publisher.
    let word = |text: &str| text.to_lowercase().split(|c: char| !c.is_alphanumeric()).any(|w| w == name);
    programs.iter().any(|p| {
        let loc = p.location.trim().trim_matches('"').trim_end_matches('\\').to_lowercase();
        (!loc.is_empty() && (loc == f || loc.starts_with(&format!("{f}\\"))))
            || (key.len() < 3 && !key.is_empty() && (word(&p.name) || word(&p.publisher)))
            || (key.len() >= 3 && (squash(&p.name).contains(&key) || squash(&p.publisher).contains(&key) || (squash(&p.name).len() >= 4 && key.contains(&squash(&p.name)))))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::software::Program;

    fn exe(path: &str, signature: &'static str, signer: Option<&str>) -> Exe {
        Exe { path: path.into(), signature, signer: signer.map(String::from), ..Default::default() }
    }

    #[test]
    fn files_of_app_packages() {
        let widget = r"C:\Program Files\WindowsApps\Microsoft.WidgetsPlatformRuntime_1.6.23.0_x64__8wekyb3d8bbwe\WidgetService\WidgetService.exe";
        assert_eq!(app_package(widget), Some("Microsoft.WidgetsPlatformRuntime_1.6.23.0_x64__8wekyb3d8bbwe"));
        assert_eq!(package_publisher(app_package(widget).unwrap()), "Microsoft Corporation (by the package's publisher id)");
        assert_eq!(package_publisher("B9ECED6F.ArmouryCrate_6.7.6.0_x64__qmba6cd70vzyy"), "");
        // Not a package: a loose file in that folder, a look-alike folder elsewhere, an ordinary program.
        assert_eq!((app_package(r"C:\Program Files\WindowsApps\loose.exe"), app_package(r"C:\Users\ann\WindowsApps\A_1_x64__p\a.exe"), app_package(r"C:\Program Files\Vendor\a.exe")), (None, None, None));
    }

    #[test]
    fn names_and_places() {
        assert!(is_system_name(r"C:\Users\ann\AppData\Roaming\x\SvcHost.exe") && !is_system_name(r"C:\x\svchost-helper.exe"));
        assert!(double_extension(r"C:\Users\ann\Downloads\Invoice.PDF.exe") && double_extension("scan.jpg.scr") && !double_extension("setup.exe") && !double_extension("app.v2.exe") && !double_extension("noext"));
        assert_eq!(odd_place(r"C:\ProgramData\x.exe"), Some("directly in ProgramData"));
        assert_eq!(odd_place(r"C:\ProgramData\Vendor\x.exe"), None);
        assert_eq!(odd_place(r"C:\Users\Public\Libraries\x.exe"), Some("in the Public folder"));
        assert_eq!(odd_place(r"C:\Users\ann\x.exe"), Some("loose in a user's profile folder"));
        assert_eq!(odd_place(r"C:\Users\ann\AppData\Roaming\x.exe"), Some("loose in a user's AppData"));
        assert_eq!(odd_place(r"C:\Users\ann\AppData\Roaming\Vendor\x.exe"), None);
        assert_eq!(odd_place(r"C:\Tools\x.exe"), None);
        let roots = vec![r"C:\Users\ann\AppData\Local".to_string(), r"C:\ProgramData".to_string()];
        assert_eq!(group(r"C:\Users\ann\AppData\Local\Programs\Python\python.exe", &roots), r"C:\Users\ann\AppData\Local\Programs");
        assert_eq!(group(r"C:\ProgramData\x.exe", &roots), r"C:\ProgramData\x.exe");
        assert_eq!(group(r"D:\elsewhere\a\b.exe", &roots), r"D:");
    }

    #[test]
    fn a_tidy_machine_has_no_findings() {
        let f = Facts { seen: 300, signers: vec![("Microsoft Corporation".into(), 200), ("Vendor Inc".into(), 100)], ..Default::default() };
        assert_eq!(judge(&f).len(), 0);
    }

    #[test]
    fn what_is_pointed_out() {
        let mut changed = exe(r"C:\ProgramData\Vendor\agent.exe", "untrusted", Some("Vendor Inc"));
        changed.status = BAD_DIGEST;
        let f = Facts {
            roots: vec![r"C:\Users\ann\AppData\Roaming".into(), r"C:\Users\ann\AppData\Local".into(), r"C:\ProgramData".into(), r"C:\Users\Public".into()],
            seen: 500,
            listed: vec![
                changed,
                exe(r"C:\Users\ann\AppData\Roaming\upd\svchost.exe", "unsigned", None),
                exe(r"C:\Users\ann\AppData\Local\Temp\cmd.exe", "catalog", Some("Microsoft Windows")),
                exe(r"C:\Users\Public\report.pdf.exe", "unsigned", None),
                exe(r"C:\Users\ann\AppData\Local\Programs\Tool\a.exe", "unsigned", None),
                exe(r"C:\Users\ann\AppData\Local\Programs\Tool\b.exe", "unsigned", None),
                exe(r"C:\Users\ann\AppData\Local\OneDrive\x.exe", "not checked", None),
            ],
            unregistered: vec![r"C:\Program Files\Odd".into()],
            ..Default::default()
        };
        let got: Vec<_> = judge(&f).into_iter().map(|x| (x.id, x.severity, x.evidence)).collect();
        assert_eq!(got[0], ("HF-PROG-CHANGED-AFTER-SIGNING", Severity::High, r"C:\ProgramData\Vendor\agent.exe (signed by Vendor Inc)".to_string()));
        assert_eq!(got[1], ("HF-PROG-WINDOWS-NAME", Severity::High, r"C:\Users\ann\AppData\Local\Temp\cmd.exe (Microsoft Windows); C:\Users\ann\AppData\Roaming\upd\svchost.exe (unsigned)".to_string()));
        assert_eq!(got[2], ("HF-PROG-DOUBLE-EXTENSION", Severity::High, r"C:\Users\Public\report.pdf.exe (unsigned)".to_string()));
        assert_eq!(got[3], ("HF-PROG-LOOSE-UNSIGNED", Severity::Medium, r"C:\Users\Public\report.pdf.exe (in the Public folder, unsigned)".to_string()));
        assert_eq!(got[4].0, "HF-PROG-UNSIGNED");
        assert_eq!(got[4].2, r"5 of 500 program files; most in: C:\Users\ann\AppData\Local\Programs (2); C:\ProgramData\Vendor (1); C:\Users\ann\AppData\Roaming\upd (1); C:\Users\Public\report.pdf.exe (1)");
        assert_eq!(got[5], ("HF-PROG-NOT-ON-INSTALLED-LIST", Severity::Info, r"C:\Program Files\Odd".to_string()));
        // Only a Microsoft-signed copy under a system name: Medium, not High.
        let only_copy = Facts { listed: vec![exe(r"C:\Users\ann\AppData\Local\Temp\cmd.exe", "catalog", Some("Microsoft Windows"))], ..Default::default() };
        assert_eq!(judge(&only_copy).iter().map(|x| (x.id, x.severity)).collect::<Vec<_>>(), [("HF-PROG-WINDOWS-NAME", Severity::Medium)]);
    }

    #[test]
    fn program_files_folders_are_matched_to_the_installed_list() {
        let p = |name: &str, publisher: &str, location: &str| Program { name: name.into(), publisher: publisher.into(), location: location.into(), ..Default::default() };
        let list = [p("7-Zip 24.08 (x64)", "Igor Pavlov", ""), p("Vendor Suite", "Vendor Inc", r"C:\Program Files\VendorCo\Suite\"), p("Git", "The Git Development Community", ""), p("NVIDIA Graphics Driver", "NVIDIA Corporation", "")];
        assert!(accounted_for(r"C:\Program Files\7-Zip", &list)); // by name
        assert!(accounted_for(r"C:\Program Files\VendorCo", &list)); // installed below it
        assert!(accounted_for(r"C:\Program Files\Git", &list));
        assert!(accounted_for(r"C:\Program Files\NVIDIA Corporation", &list)); // by publisher
        assert!(!accounted_for(r"C:\Program Files\Odd Tool", &list));
        assert!(!accounted_for(r"C:\Program Files\ab", &list)); // short, and no program has that word
        let hp = [p("HP Example Printer 1000 series Basic Device Software", "", ""), p("Chipset", "", "")];
        assert!(accounted_for(r"C:\Program Files\HP", &hp) && !accounted_for(r"C:\Program Files\ip", &hp)); // a whole word, not a part of one
    }
}
