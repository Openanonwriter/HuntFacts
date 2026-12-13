//! Running programs: where each one's file is, who signed it, and whether it is what its name
//! says. The judgement is here and is tested on any machine. Command lines are not read.

use crate::model::{Finding, Severity};

#[derive(Clone, Debug, Default)]
pub struct Process {
    pub pid: u32,
    pub parent: u32,
    pub name: String,
    /// The program's file; empty when Windows would not say (protected processes, or without administrator).
    pub path: String,
    pub exists: Option<bool>,
    /// "embedded", "catalog", "package" (part of an installed app package; the package's
    /// signature is not verified here), "untrusted", "unsigned", "not checked".
    pub signature: &'static str,
    pub signer: Option<String>,
    /// The terminal session it runs in: 0 is services.
    pub session: u32,
}

#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub processes: Vec<Process>,
    /// This run's own process, so the report can say which line is HuntFacts itself.
    pub own_pid: u32,
}

/// Strip the `\\?\` long-path prefix if present.
fn strip_prefix(path: &str) -> &str {
    path.strip_prefix("\\\\?\\").unwrap_or(path)
}

/// Under a place any user's programs can write to, by its path.
pub fn user_place(path: &str) -> bool {
    let p = strip_prefix(path).to_lowercase();
    let rest = p.get(2..).unwrap_or("");
    rest.starts_with("\\users\\") || rest.starts_with("\\programdata\\") || rest.starts_with("\\windows\\temp\\") || rest.starts_with("\\temp\\") || rest.starts_with("\\perflogs\\") || rest.contains("\\$recycle.bin\\")
}

/// Windows' own folders, where its own programs run from.
fn windows_place(path: &str) -> bool {
    let p = strip_prefix(path).to_lowercase();
    let rest = p.get(2..).unwrap_or("");
    rest.starts_with("\\windows\\") && !rest.starts_with("\\windows\\temp\\")
}

fn trusted(p: &Process) -> bool {
    matches!(p.signature, "embedded" | "catalog" | "package")
}

fn finding(id: &'static str, severity: Severity, title: &str, evidence: String, why: &'static str, fix: &'static str, attack: &'static str) -> Finding {
    Finding { id, severity, title: title.into(), evidence, why, fix, attack, section: "processes", shared: "" }
}

fn lines(mut v: Vec<String>, max: usize) -> String {
    v.sort();
    v.dedup();
    let more = v.len().saturating_sub(max);
    v.truncate(max);
    if more > 0 {
        v.push(format!("and {more} more (PROCESS lines in the report)"));
    }
    v.join(" | ")
}

fn shown(p: &Process) -> String {
    // "Signed by X" alone would read as a good signature: where Windows does not trust it, say so.
    let signed = match (p.signer.as_deref(), trusted(p)) {
        (Some(s), true) => format!("signed by {s}"),
        (Some(s), false) => format!("signed by {s}, but Windows does not trust the signature"),
        (None, _) => p.signature.to_string(),
    };
    format!("{} (process {}; {signed})", p.path, p.pid)
}

/// As `shown`, saying so when the line is this run itself.
fn shown_in(f: &Facts, p: &Process) -> String {
    if p.pid == f.own_pid && f.own_pid != 0 { format!("{} [this is HuntFacts itself]", shown(p)) } else { shown(p) }
}

pub fn judge(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    let with_path: Vec<&Process> = f.processes.iter().filter(|p| !p.path.is_empty()).collect();
    let posing: Vec<String> = with_path.iter().filter(|p| crate::exes::is_system_name(&p.path) && !windows_place(&p.path)).map(|p| shown(p)).collect();
    if !posing.is_empty() {
        out.push(finding(
            "HF-PROC-WINDOWS-NAME",
            Severity::High,
            "A running program has the name of a Windows system program and is not in Windows' folders",
            lines(posing, 10),
            "Windows' own programs (svchost.exe, lsass.exe, explorer.exe and the like) run from the Windows folder. One of that name running from anywhere else is either a copy made to run a Windows tool from another place, or something dressed up to be overlooked in a process list.",
            "Look at the file now: its signer and SHA-256 (HuntFacts.exe probe sig / hash), what started it (the parent process in the PROCESS line) and when it arrived.",
            "T1036.005",
        ));
    }
    let gone: Vec<String> = with_path.iter().filter(|p| p.exists == Some(false)).map(|p| format!("{} (process {})", p.path, p.pid)).collect();
    if !gone.is_empty() {
        out.push(finding(
            "HF-PROC-FILE-GONE",
            Severity::Medium,
            "A running program's file is no longer on the disk",
            lines(gone, 10),
            "A program that deletes its own file after starting leaves nothing to scan or to examine later. Updaters that replace themselves do it for a moment; anything that stays this way wants looking at.",
            "Note the process id and what started it. If nobody can explain it, the machine's memory is the only place the program now is: capture it before restarting.",
            "T1070.004",
        ));
    }
    let loose: Vec<String> = with_path.iter().filter(|p| !trusted(p) && p.signature != "not checked" && user_place(&p.path) && p.exists != Some(false)).map(|p| shown_in(f, p)).collect();
    if !loose.is_empty() {
        out.push(finding(
            "HF-PROC-UNSIGNED-USER-PLACE",
            Severity::Medium,
            "Program(s) without a trusted signature are running from folders any user's programs can write to",
            lines(loose, 15),
            "Nothing vouches for who made these (no signature, or one Windows does not trust: expired without a timestamp, altered since signing, or from an issuer this machine does not know), and they run from where a download, a script or another program can put a file without administrator rights. Small tools and a developer's own builds look like this; so does most malware while it runs.",
            "For each: does somebody know what it is and why it is running. Its parent process and the downloads and persistence sections say how it got started.",
            "T1204.002",
        ));
    }
    let other: Vec<String> = with_path.iter().filter(|p| !trusted(p) && p.signature != "not checked" && !user_place(&p.path) && p.exists != Some(false)).map(|p| shown_in(f, p)).collect();
    if !other.is_empty() {
        out.push(finding("HF-PROC-UNSIGNED", Severity::Info, "Program(s) without a trusted signature running from other places", lines(other, 15), "Running programs with no signature or one Windows does not trust, outside user profiles, ProgramData and the temporary folders. Installed software that its maker did not sign looks like this, and so does a developer's own build. Whether each folder needs administrator rights to write to was not checked here.", "Nothing to fix by itself: check that each belongs to something installed on purpose.", "T1036"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: u32, path: &str, signature: &'static str, signer: Option<&str>) -> Process {
        Process { pid, parent: 4, name: crate::exes::file_name(path).to_string(), path: path.into(), exists: Some(true), signature, signer: signer.map(str::to_string), session: 1 }
    }

    #[test]
    fn what_is_pointed_out() {
        let ms = Some("Microsoft Windows");
        let ordinary = Facts { own_pid: 0, processes: vec![p(1, r"C:\Windows\System32\svchost.exe", "catalog", ms), p(2, r"C:\Windows\explorer.exe", "embedded", ms), p(3, r"C:\Program Files\Vendor\app.exe", "embedded", Some("Vendor Inc")), Process { pid: 4, name: "System".into(), ..Default::default() }] };
        assert!(judge(&ordinary).is_empty(), "{:?}", judge(&ordinary).iter().map(|x| x.id).collect::<Vec<_>>());
        // A packaged app's file has no signature of its own and is not "unsigned" for that.
        let packaged = Facts { own_pid: 0, processes: vec![p(11, r"C:\Program Files\WindowsApps\Microsoft.WidgetsPlatformRuntime_1.6.23.0_x64__8wekyb3d8bbwe\WidgetService\WidgetService.exe", "package", Some("Microsoft Corporation (by the package's publisher id)"))] };
        assert!(judge(&packaged).is_empty());
        let mut deleted = p(9, r"C:\Users\ann\AppData\Local\Temp\x.exe", "not checked", None);
        deleted.exists = Some(false);
        let odd = Facts {
            own_pid: 6,
            processes: vec![
                p(5, r"C:\Users\ann\AppData\Roaming\svchost.exe", "unsigned", None),
                p(6, r"C:\Users\ann\Downloads\tool.exe", "unsigned", None),
                p(7, r"C:\Program Files\Old\old.exe", "unsigned", None),
                p(10, r"C:\Program Files\Git\usr\bin\bash.exe", "untrusted", Some("Some Signer")),
                p(12, r"C:\dev\tool\huntfacts.exe", "unsigned", None),
                p(8, r"C:\Windows\Temp\cmd.exe", "catalog", ms),
                deleted,
            ],
        };
        let got: Vec<_> = judge(&odd).into_iter().map(|x| (x.id, x.severity, x.evidence)).collect();
        assert_eq!(got, [
            ("HF-PROC-WINDOWS-NAME", Severity::High, r"C:\Users\ann\AppData\Roaming\svchost.exe (process 5; unsigned) | C:\Windows\Temp\cmd.exe (process 8; signed by Microsoft Windows)".to_string()),
            ("HF-PROC-FILE-GONE", Severity::Medium, r"C:\Users\ann\AppData\Local\Temp\x.exe (process 9)".to_string()),
            ("HF-PROC-UNSIGNED-USER-PLACE", Severity::Medium, r"C:\Users\ann\AppData\Roaming\svchost.exe (process 5; unsigned) | C:\Users\ann\Downloads\tool.exe (process 6; unsigned) [this is HuntFacts itself]".to_string()),
            ("HF-PROC-UNSIGNED", Severity::Info, r"C:\Program Files\Git\usr\bin\bash.exe (process 10; signed by Some Signer, but Windows does not trust the signature) | C:\Program Files\Old\old.exe (process 7; unsigned) | C:\dev\tool\huntfacts.exe (process 12; unsigned)".to_string()),
        ]);
        assert!(user_place(r"D:\Temp\a.exe") && user_place(r"C:\ProgramData\x\a.exe") && !user_place(r"C:\Program Files\a.exe") && !user_place(r"C:\Windows\System32\a.exe"));
        // The \\?\ long-path prefix must not confuse place detection.
        assert!(windows_place(r"\\?\C:\WINDOWS\system32\conhost.exe"));
        assert!(!windows_place(r"\\?\C:\WINDOWS\Temp\bad.exe"));
        assert!(user_place(r"\\?\C:\Users\ann\Downloads\x.exe"));
        assert!(!user_place(r"\\?\C:\Program Files\a.exe"));
    }
}
