//! Proof against Windows itself. Tests only.
//!
//! A test that reads this machine with this tool's own code and checks the answer against the
//! same code proves little. Each test here asks Windows the same question a second way (Windows
//! PowerShell, auditpol, secedit) and compares the two answers. What changes by the second
//! (processes, pipes, listening ports, event counts) is asked before and after this tool reads
//! it, and what Windows gave both times must be in what this tool read.
//!
//! Three kinds of test, by name, so that none passes without having proved anything:
//!
//! - no suffix: runs and proves as a normal user and as administrator.
//! - `_as_admin`: needs administrator. Marked `#[ignore]` so a plain `cargo test` lists it as
//!   ignored (not as passed), and it fails if started without administrator.
//! - `_as_user`: proves what the tool does WITHOUT administrator. It fails if started elevated;
//!   the elevated pass leaves these out by name.
//!
//! `scripts\prove.ps1` runs both passes and fails unless every test passed in one of them.
//! `rules_for_tests` below fails the build's tests when a test breaks these rules.

use std::collections::BTreeSet;
use std::process::Command;

/// Runs a script in Windows PowerShell and gives what it printed, trimmed. A script that fails
/// fails the test: an answer Windows did not give is not an answer.
pub fn ps(script: &str) -> String {
    let exe = format!(r"{}\System32\WindowsPowerShell\v1.0\powershell.exe", std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
    let out = Command::new(exe).args(["-NoProfile", "-NonInteractive", "-Command", &format!("$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; {script}")]).output().expect("Windows PowerShell starts");
    assert!(out.status.success(), "PowerShell failed for: {script}\n{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// The lines PowerShell printed, trimmed, without empty ones.
pub fn ps_lines(script: &str) -> Vec<String> {
    ps(script).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect()
}

/// For a test that proves something only as administrator.
pub fn admin() {
    assert_eq!(super::sys::elevated(), Ok(true), "this test proves nothing without administrator: run scripts\\prove.ps1, which starts it elevated");
}

/// For a test that proves what happens without administrator.
pub fn user() {
    assert_eq!(super::sys::elevated(), Ok(false), "this test proves what the tool does WITHOUT administrator: run it from a normal prompt (scripts\\prove.ps1 does both)");
}

fn set(lines: impl IntoIterator<Item = String>) -> BTreeSet<String> {
    lines.into_iter().collect()
}

fn system32(name: &str) -> String {
    format!(r"{}\System32\{name}", std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
}

/// A count Windows gives for a 30-day event query, asked with its own cmdlet.
fn event_count(log: &str, xpath_more: &str, ids: &[u32]) -> i64 {
    let ids = ids.iter().map(|i| format!("EventID={i}")).collect::<Vec<_>>().join(" or ");
    let q = format!("*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= 2592000000]]{xpath_more}]");
    ps(&format!("@(Get-WinEvent -LogName '{log}' -FilterXPath \"{q}\" -ErrorAction SilentlyContinue).Count")).parse().expect("a count")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win::{acl, harden, hash, ident, lateral, procs, sid, sign};

    // ---- as any user -------------------------------------------------------------------

    #[test]
    fn firewall_profiles_agree_with_windows() {
        let windows = set(ps_lines("$fw = New-Object -ComObject HNetCfg.FwPolicy2; foreach ($p in @(@(1, 'Domain'), @(2, 'Private'), @(4, 'Public'))) { '{0}|{1}|{2}' -f $p[1], [bool]$fw.FirewallEnabled($p[0]), ($fw.DefaultInboundAction($p[0]) -eq 1) }"));
        let ours = set(harden::profiles().iter().map(|p| format!("{}|{}|{}", p.name, if p.enabled != Some(0) { "True" } else { "False" }, if p.default_inbound == Some(0) { "True" } else { "False" })));
        assert_eq!(ours, windows);
        assert_eq!(ours.len(), 3);
    }

    #[test]
    fn local_accounts_agree_with_windows() {
        let windows = set(ps_lines("Get-LocalUser | ForEach-Object { '{0}|{1}|{2}' -f $_.SID.Value, $_.Name, [bool]$_.Enabled }"));
        let f = ident::collect(&mut Vec::new());
        let ours = set(f.accounts.iter().map(|a| format!("{}|{}|{}", a.sid.clone().unwrap_or_default(), a.name, if a.enabled { "True" } else { "False" })));
        assert_eq!(ours, windows);
        assert!(ours.len() >= 2, "{ours:?}");
    }

    #[test]
    fn administrators_agree_with_windows() {
        // Through ADSI, which also lists members whose account no longer exists.
        let windows = set(ps_lines(
            "$name = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\\')[1]; ([ADSI]\"WinNT://./$name,group\").Invoke('Members') | ForEach-Object { (New-Object Security.Principal.SecurityIdentifier($_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null), 0)).Value }",
        ));
        let f = ident::collect(&mut Vec::new());
        let admins = f.groups.iter().find(|g| g.sid.as_deref() == Some("S-1-5-32-544")).expect("Administrators");
        assert_eq!(set(admins.members.iter().map(|m| m.sid.clone())), windows);
        assert!(!windows.is_empty());
    }

    #[test]
    fn defender_state_agrees_with_windows() {
        let windows = ps("$s = Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpComputerStatus; '{0}|{1}' -f [bool]$s.RealTimeProtectionEnabled, $s.AntivirusSignatureVersion");
        let f = crate::win::defend::collect(&mut Vec::new());
        let d = f.defender.as_ref().expect("Defender's settings");
        let ours = format!("{}|{}", if d.realtime_off.value == Some(1) { "False" } else { "True" }, d.signature_version.clone().unwrap_or_default());
        assert_eq!(ours, windows);
    }

    #[test]
    fn signatures_agree_with_windows() {
        // Embedded signatures, catalog signatures, an unsigned program, and a file that is no program.
        let me = std::env::current_exe().unwrap().display().to_string();
        let files = [system32("kernel32.dll"), system32("cmd.exe"), system32("notepad.exe"), system32(r"drivers\etc\hosts"), system32(r"drivers\acpi.sys"), me];
        for file in files {
            let windows = ps(&format!("(Get-AuthenticodeSignature -LiteralPath '{file}').Status"));
            let ours = sign::check(std::path::Path::new(&file)).unwrap();
            assert_eq!(ours.trusted(), windows == "Valid", "{file}: Windows says {windows}, this tool {ours:?}");
        }
    }

    #[test]
    fn hashes_agree_with_windows() {
        for file in [system32("kernel32.dll"), std::env::current_exe().unwrap().display().to_string()] {
            let windows = ps_lines(&format!("certutil -hashfile '{file}' SHA256")).iter().map(|l| l.replace(' ', "").to_lowercase()).find(|l| l.len() == 64 && l.chars().all(|c| c.is_ascii_hexdigit())).expect("certutil prints the hash");
            assert_eq!(hash::sha256_file(std::path::Path::new(&file)).unwrap(), windows, "{file}");
        }
    }

    #[test]
    fn listening_ports_agree_with_windows() {
        let ask = || set(ps_lines("[System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | ForEach-Object { $_.Port } | Sort-Object -Unique"));
        let before = ask();
        let ours: BTreeSet<String> = lateral::collect().listeners.iter().filter(|l| l.proto == "tcp").map(|l| l.port.to_string()).collect();
        let after = ask();
        // What Windows listed both times was listening throughout, so it must be in ours; and
        // nothing of ours may be unknown to Windows at both times.
        let steady: BTreeSet<String> = before.intersection(&after).cloned().collect();
        assert!(steady.is_subset(&ours), "Windows lists {:?} that this tool did not", steady.difference(&ours).collect::<Vec<_>>());
        let known: BTreeSet<String> = before.union(&after).cloned().collect();
        assert!(ours.is_subset(&known), "this tool lists {:?} that Windows does not", ours.difference(&known).collect::<Vec<_>>());
        assert!(steady.contains("135"), "{steady:?}");
    }

    #[test]
    fn processes_agree_with_windows() {
        let ask = || set(ps_lines("Get-Process | ForEach-Object { $_.Id }"));
        let before = ask();
        let f = procs::collect(&crate::clock::Budget::new(120), &mut Vec::new());
        let after = ask();
        let ours: BTreeSet<String> = f.processes.iter().map(|p| p.pid.to_string()).collect();
        let steady: BTreeSet<String> = before.intersection(&after).cloned().collect();
        assert!(steady.is_subset(&ours), "Windows lists processes {:?} that this tool did not", steady.difference(&ours).collect::<Vec<_>>());
        assert!(steady.len() > 20);
        // And the file of one of them, by Windows' answer.
        let me = std::process::id();
        let windows = ps(&format!("(Get-Process -Id {me}).Path"));
        assert_eq!(f.processes.iter().find(|p| p.pid == me).map(|p| p.path.to_lowercase()), Some(windows.to_lowercase()));
    }

    #[test]
    fn named_pipes_agree_with_windows() {
        // Listing the pipe directory connects to nothing, here as in the tool.
        let ask = || set(ps_lines("[System.IO.Directory]::GetFiles('\\\\.\\pipe\\') | ForEach-Object { $_.Substring(9).ToLower() }"));
        let before = ask();
        let ours: BTreeSet<String> = lateral::pipe_list().expect("the pipe directory").iter().map(|p| p.name.to_lowercase()).collect();
        let after = ask();
        let steady: BTreeSet<String> = before.intersection(&after).cloned().collect();
        assert!(steady.is_subset(&ours), "Windows lists pipes {:?} that this tool did not", steady.difference(&ours).collect::<Vec<_>>());
        assert!(steady.len() > 20 && steady.contains("lsass"), "{}", steady.len());
    }

    #[test]
    fn event_counts_agree_with_windows() {
        use crate::events::{LOG_BITS, LOG_CODE_INTEGRITY, LOG_DEFENDER, LOG_FIREWALL};
        // (log, ids, a further condition, the most the tool reads)
        let asks: [(&str, &[u32], &str, i64); 6] = [
            ("System", &[7045], " and System[Provider[@Name='Service Control Manager']]", 300),
            (LOG_DEFENDER, &[1116, 1117, 5001, 5010, 5012, 5013], "", 300),
            ("Application", &[1033, 1034], " and System[Provider[@Name='MsiInstaller']]", 1000),
            (LOG_FIREWALL, &[2004, 2097], " and EventData[Data[@Name='Direction']='1' and Data[@Name='Action']='3']", 3000),
            (LOG_BITS, &[59], "", 2000),
            (LOG_CODE_INTEGRITY, &[3033], "", 3000),
        ];
        let count = || asks.iter().map(|(log, ids, more, _)| event_count(log, more, ids)).collect::<Vec<_>>();
        let before = count();
        let f = crate::win::events::collect(30, &mut Vec::new());
        let after = count();
        for (i, (log, ids, _, most)) in asks.iter().enumerate() {
            let ours: i64 = f.events.iter().filter(|e| e.log == *log && ids.contains(&e.id)).map(|e| e.get("Times").parse::<i64>().unwrap_or(1)).sum();
            let (low, high) = (before[i].min(*most), after[i].min(*most));
            assert!(low <= ours && ours <= high.max(low), "{log} {ids:?}: Windows counts {} then {}, this tool {ours}", before[i], after[i]);
        }
        // At least one of these kinds exists on any machine that has been used: the comparison was of something.
        assert!(before.iter().sum::<i64>() > 0, "{before:?}");
    }

    #[test]
    fn folder_permissions_agree_with_windows() {
        // Whose rules are on a folder itself (not only on what is made inside it), allow and deny
        // apart, by this tool's reading of the permission list and by Windows' own.
        for folder in [system32(""), std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()), std::env::temp_dir().display().to_string()] {
            let folder = folder.trim_end_matches('\\').to_string();
            let windows = set(ps_lines(&format!(
                "(Get-Acl -LiteralPath '{folder}').GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {{ ($_.PropagationFlags -band 2) -eq 0 }} | ForEach-Object {{ '{{0}}|{{1}}' -f $_.IdentityReference.Value, ($_.AccessControlType -eq 'Allow') }} | Sort-Object -Unique"
            )));
            let sec = acl::read(std::path::Path::new(&folder)).unwrap();
            let ours: BTreeSet<String> = sec.aces.iter().filter(|a| !a.inherit_only).map(|a| format!("{}|{}", a.sid, if a.allow { "True" } else { "False" })).collect();
            assert_eq!(ours, windows, "{folder}");
            assert!(!ours.is_empty(), "{folder}");
        }
    }

    #[test]
    fn account_names_agree_with_windows() {
        for s in ["S-1-5-18", "S-1-5-32-544", "S-1-5-32-545", "S-1-1-0"] {
            let windows = ps(&format!("(New-Object Security.Principal.SecurityIdentifier '{s}').Translate([Security.Principal.NTAccount]).Value"));
            let ours = sid::lookup_str(s).unwrap().full();
            // Windows gives "Everyone" without a domain; this tool the same.
            assert!(ours.eq_ignore_ascii_case(&windows), "{s}: Windows says {windows}, this tool {ours}");
        }
    }

    #[test]
    fn browser_extensions_agree_with_windows() {
        // The extension folders on disk for the user running the test, by PowerShell's listing.
        let windows = set(ps_lines(
            "$roots = @(@('Chrome', \"$env:LOCALAPPDATA\\Google\\Chrome\\User Data\"), @('Edge', \"$env:LOCALAPPDATA\\Microsoft\\Edge\\User Data\")); foreach ($r in $roots) { if (Test-Path -LiteralPath $r[1]) { Get-ChildItem -LiteralPath $r[1] -Directory -ErrorAction SilentlyContinue | ForEach-Object { $p = $_.Name; $e = Join-Path $_.FullName 'Extensions'; if (Test-Path -LiteralPath $e) { Get-ChildItem -LiteralPath $e -Directory | Where-Object { $_.Name -match '^[a-p]{32}$' -and (Get-ChildItem -LiteralPath $_.FullName -Directory | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'manifest.json') }) } | ForEach-Object { '{0}|{1}|{2}' -f $r[0], $p, $_.Name } } } } }",
        ));
        let me = std::env::var("USERPROFILE").unwrap();
        let me = me.rsplit('\\').next().unwrap().to_lowercase();
        let f = crate::win::browser::collect(&mut Vec::new());
        let ours: BTreeSet<String> = f.extensions.iter().filter(|e| e.user.to_lowercase() == me && matches!(e.browser, "Chrome" | "Edge")).map(|e| format!("{}|{}|{}", e.browser, e.profile, e.id)).collect();
        // None at all is an answer too, when Windows also finds none.
        assert_eq!(ours, windows);
    }

    #[test]
    fn saved_credentials_agree_with_windows() {
        // Credential Manager's files for the user running the test: how many, by PowerShell's count.
        let mut windows = BTreeSet::new();
        for root in ["LOCALAPPDATA", "APPDATA"] {
            let folder = format!(r"{}\Microsoft\Credentials", std::env::var(root).unwrap());
            let n: usize = ps(&format!("if (Test-Path -LiteralPath '{folder}') {{ @(Get-ChildItem -LiteralPath '{folder}' -File -Force).Count }} else {{ 0 }}")).parse().unwrap();
            if n > 0 {
                windows.insert(format!("{}|{n} file(s)", folder.to_lowercase()));
            }
        }
        let f = crate::win::creds::collect(&crate::clock::Budget::new(120), &mut Vec::new());
        let ours: BTreeSet<String> = f.stores.iter().filter(|s| s.kind.starts_with("Windows Credential Manager") && s.path.to_lowercase().starts_with(&std::env::var("USERPROFILE").unwrap().to_lowercase())).map(|s| format!("{}|{}", s.path.to_lowercase(), s.detail)).collect();
        assert_eq!(ours, windows);
        // Whatever was found, no stored value is in what is reported about it.
        assert!(f.stores.iter().all(|s| !s.owner.is_empty() && !s.path.is_empty() && s.detail.len() < 300), "{:?}", f.stores);
    }

    #[test]
    fn real_hive_and_dump_files_are_read_and_a_renamed_copy_is_found() {
        use std::io::{Read, Seek, SeekFrom};
        use std::os::windows::io::AsRawHandle;
        let reader = |path: &std::path::Path| {
            let mut file = std::fs::File::open(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            move |at: u64, len: usize| -> Option<Vec<u8>> {
                let mut buf = vec![0u8; len];
                file.seek(SeekFrom::Start(at)).ok()?;
                file.read_exact(&mut buf).ok()?;
                Some(buf)
            }
        };
        // A hive Windows itself wrote and every user may read: the template for new profiles.
        let template = std::path::PathBuf::from(std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()) + r"\Users\Default\NTUSER.DAT");
        let keys = crate::creds::hive_top_keys(&mut reader(&template)).expect("the default profile's hive is a hive");
        for known in ["Software", "Environment", "Control Panel"] {
            assert!(keys.iter().any(|k| k.eq_ignore_ascii_case(known)), "{known} is not among {keys:?}");
        }
        assert_eq!(crate::creds::hive_kind_by_keys(&keys), None, "{keys:?}");

        let dir = std::env::temp_dir().join(format!("huntfacts-secrets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A memory dump Windows writes of this very test program, saved under the name a dump of
        // the sign-in process would have: the name must not decide.
        #[link(name = "dbghelp")]
        extern "system" {
            fn MiniDumpWriteDump(process: *mut std::ffi::c_void, pid: u32, file: *mut std::ffi::c_void, kind: u32, exception: *const std::ffi::c_void, user: *const std::ffi::c_void, callback: *const std::ffi::c_void) -> i32;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> *mut std::ffi::c_void;
        }
        let dump = dir.join("lsass.dmp");
        {
            let out = std::fs::File::create(&dump).unwrap();
            // SAFETY: this process's own handle and id, an open file, no optional parts.
            let ok = unsafe { MiniDumpWriteDump(GetCurrentProcess(), std::process::id(), out.as_raw_handle() as *mut _, 0, std::ptr::null(), std::ptr::null(), std::ptr::null()) };
            assert!(ok != 0, "Windows could not write a dump of this test program: {}", std::io::Error::last_os_error());
        }
        let program = crate::creds::dump_of(&mut reader(&dump)).expect("the dump names its program");
        let me = std::env::current_exe().unwrap();
        assert!(program.to_lowercase().ends_with(&me.file_name().unwrap().to_string_lossy().to_lowercase()), "the dump says {program}, this program is {}", me.display());
        assert!(!crate::creds::is_lsass(&program));
        // A planted copy with the SAM hive's own key in it, under a name that says nothing; and the real hive beside it.
        std::fs::write(dir.join("data.bin"), crate::creds::hive_file(&["SAM"], b"lh")).unwrap();
        std::fs::copy(&template, dir.join("sam.save")).unwrap();
        std::fs::write(dir.join("notes.txt"), vec![b'x'; 8192]).unwrap();
        let mut f = crate::creds::Facts::default();
        crate::win::creds::secret_copies(&[(dir.clone(), 0)], &mut f, &crate::clock::Budget::new(60));
        let found: Vec<(&str, String)> = f.secret_copies.iter().map(|c| (c.kind, std::path::Path::new(&c.path).file_name().unwrap().to_string_lossy().into_owned())).collect();
        std::fs::remove_dir_all(&dir).unwrap();
        // Found: the renamed copy. Not found: a user's hive that is merely called sam.save, and
        // a dump of another program that is merely called lsass.dmp.
        assert_eq!(found, [("SAM", "data.bin".to_string())]);
        assert_eq!(f.secret_files_checked, 4);
    }

    #[test]
    fn remote_desktop_files_agree_with_windows() {
        // The signed-in user's saved connection files, found a second way: PowerShell lists the
        // .rdp files that name a machine, and whether each has a password line.
        let home = std::env::var("USERPROFILE").unwrap();
        let windows = set(ps_lines("[Console]::OutputEncoding = [Text.Encoding]::UTF8; foreach ($d in 'Desktop', 'Documents', 'Downloads') { $r = Join-Path $env:USERPROFILE $d; if (Test-Path -LiteralPath $r) { Get-ChildItem -LiteralPath $r -Filter *.rdp -File -Recurse -Depth 2 -ErrorAction SilentlyContinue | Where-Object { $_.Length -gt 0 -and $_.Length -lt 262144 -and -not ($_.Attributes -band 0x441000) } | ForEach-Object { $t = Get-Content -LiteralPath $_.FullName; if ($t -match '^\\s*full address:s:\\S') { '{0}|{1}' -f $_.FullName, [bool]($t -match '^\\s*password 51:b:\\S{8,}') } } } }"));
        let f = crate::win::creds::collect(&crate::clock::Budget::new(120), &mut Vec::new());
        let ours: BTreeSet<String> = f
            .stores
            .iter()
            .filter(|s| s.kind == "Remote Desktop connection file" && s.path.to_lowercase().starts_with(&home.to_lowercase()) && !s.path.to_lowercase().contains(r"\onedrive\"))
            .map(|s| format!("{}|{}", s.path, if s.detail.contains("with a saved password") { "True" } else { "False" }))
            .collect();
        assert_eq!(ours, windows);
        // Whatever the files, the reader itself is proved on the form the Remote Desktop client writes.
        assert_eq!(crate::creds::look("rdp", "full address:s:host.example\r\nusername:s:ann\r\n").map(|x| x.0), Some("to host.example as ann".to_string()));
    }

    #[test]
    fn office_addins_agree_with_windows() {
        // Every add-in key of the machine and of the signed-in user, with its load setting, read
        // by PowerShell from the same five places, against what this tool lists.
        let script = "$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; $c = 'SOFTWARE\\Microsoft\\Office\\ClickToRun\\REGISTRY\\MACHINE\\Software'; \
            $homes = @( @('HKLM:\\SOFTWARE\\Microsoft\\Office', 'HKLM\\SOFTWARE\\Microsoft\\Office'), @('HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Office', 'HKLM\\SOFTWARE\\Microsoft\\Office (32-bit)'), @(\"HKLM:\\$c\\Microsoft\\Office\", \"HKLM\\$c\\Microsoft\\Office\"), @(\"HKLM:\\$c\\Wow6432Node\\Microsoft\\Office\", \"HKLM\\$c\\Wow6432Node\\Microsoft\\Office\"), @('HKCU:\\Software\\Microsoft\\Office', \"HKU\\$me\\Software\\Microsoft\\Office\") ); \
            foreach ($h in $homes) { Get-ChildItem -LiteralPath $h[0] -ErrorAction SilentlyContinue | ForEach-Object { $app = $_.PSChildName; $a = Join-Path $_.PSPath 'Addins'; if (Test-Path -LiteralPath $a) { Get-ChildItem -LiteralPath $a | ForEach-Object { $l = $_.GetValue('LoadBehavior'); '{0}\\{1}\\Addins\\{2}|{3}' -f $h[1], $app, $_.PSChildName, $(if ($null -eq $l) { '-' } else { [uint32]$l }) } } } }; \"SID|$me\"";
        let lines = ps_lines(&format!("[Console]::OutputEncoding = [Text.Encoding]::UTF8; {script}"));
        let me = lines.iter().find_map(|l| l.strip_prefix("SID|")).expect("the SID").to_string();
        let words = |n: &str| crate::persist::addin_load_words(n.parse().ok());
        let windows: BTreeSet<(String, &str)> = lines.iter().filter(|l| !l.starts_with("SID|")).filter_map(|l| l.rsplit_once('|')).map(|(key, load)| (key.to_lowercase(), words(load))).collect();
        let mut errors = Vec::new();
        let f = crate::win::persist::collect(&crate::clock::Budget::new(120), &mut errors);
        let mine = format!(r"hku\{}\", me.to_lowercase());
        let listed: Vec<&crate::persist::Autorun> = f.autoruns.iter().filter(|a| a.kind == "office add-in" && (a.location.starts_with("HKLM") || a.location.to_lowercase().starts_with(&mine))).collect();
        // The places and names agree exactly.
        assert_eq!(listed.iter().map(|a| a.location.to_lowercase()).collect::<BTreeSet<_>>(), windows.iter().map(|w| w.0.clone()).collect::<BTreeSet<_>>());
        // So does each load setting, except where this tool says more: an entry whose class is not registered.
        for a in &listed {
            let theirs = windows.iter().find(|w| w.0 == a.location.to_lowercase()).map(|w| w.1).unwrap();
            assert!(a.state == theirs || a.state.starts_with("a leftover"), "{}: this tool says '{}', the registry value means '{theirs}'", a.location, a.state);
            assert_eq!(a.enabled, a.state == "loads when the Office program starts", "{}", a.location);
        }
    }

    #[test]
    #[ignore = "needs administrator: scripts\\prove.ps1 runs it elevated"]
    fn task_triggers_and_stored_passwords_agree_with_windows_as_admin() {
        admin();
        // Task Scheduler's own interface, walked folder by folder: which tasks sign in with a
        // stored password (logon type 1) and which start with the machine (trigger type 8) or at
        // sign-in (type 9). This tool reads the task files.
        let script = "$s = New-Object -ComObject Schedule.Service; $s.Connect(); function Walk($f) { foreach ($t in $f.GetTasks(1)) { $d = $t.Definition; $k = @($d.Triggers | ForEach-Object { $_.Type }); '{0}|{1}|{2}|{3}' -f $t.Path, ($d.Principal.LogonType -eq 1), ($k -contains 8), ($k -contains 9) }; foreach ($c in $f.GetFolders(0)) { Walk $c } }; Walk $s.GetFolder('\\')";
        let windows = set(ps_lines(&format!("[Console]::OutputEncoding = [Text.Encoding]::UTF8; {script}")));
        let mut errors = Vec::new();
        let f = crate::win::persist::collect(&crate::clock::Budget::new(300), &mut errors);
        let ours: BTreeSet<String> = f.autoruns.iter().filter(|a| a.kind == "scheduled task").map(|a| format!("{}|{}|{}|{}", a.name, if a.stored_password { "True" } else { "False" }, if a.starts.contains("at startup") { "True" } else { "False" }, if a.starts.contains("at sign-in") { "True" } else { "False" })).collect();
        // Windows lists tasks that start a program and tasks that call a component; this tool
        // lists the first kind. Every one it lists must be there, with the same three answers.
        let missing: Vec<&String> = ours.difference(&windows).collect();
        assert!(missing.is_empty(), "this tool has these, Task Scheduler does not (or answers differently): {missing:?}");
        assert!(ours.len() > 20, "{}", ours.len());
    }

    #[test]
    fn editor_extensions_agree_with_windows() {
        // The signed-in user's VS Code extension list, read a second way: PowerShell's own JSON reader.
        let home = std::env::var("USERPROFILE").unwrap();
        let user = std::path::Path::new(&home).file_name().unwrap().to_string_lossy().to_string();
        let ours: BTreeSet<String> = crate::win::software::editor_extensions().into_iter().filter(|e| e.user.eq_ignore_ascii_case(&user) && e.editor == "VS Code").map(|e| format!("{}|{}|{}", e.id, e.version, e.source)).collect();
        let windows = set(ps_lines("[Console]::OutputEncoding = [Text.Encoding]::UTF8; $f = Join-Path $env:USERPROFILE '.vscode\\extensions\\extensions.json'; if (Test-Path -LiteralPath $f) { (Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json) | Where-Object { $_.identifier.id -and -not $_.metadata.isBuiltin } | ForEach-Object { '{0}|{1}|{2}' -f $_.identifier.id, $_.version, $_.metadata.source } }"));
        assert_eq!(ours, windows);
        // Whether or not this user has the editor, the reader is proved on the editor's own format.
        let one = crate::software::parse_editor_extensions(r#"[{"identifier":{"id":"a.b"},"version":"1.2.3","metadata":{"source":"gallery"}}]"#, "x", "VS Code");
        assert_eq!((one.len(), one[0].id.as_str(), one[0].version.as_str()), (1, "a.b", "1.2.3"));
    }

    #[test]
    fn winsock_providers_agree_with_windows() {
        // netsh's own listing of the Winsock catalogs. For the protocol providers it names the
        // library: compared with the libraries this tool read from the catalogs' registry
        // entries (by file name and by whether the path is Windows' own, since this tool also
        // turns System32 into SysWOW64 for the 32-bit catalog). For the name-lookup providers it
        // names no library, only how many there are, their descriptions and which are active.
        let out = Command::new(system32("netsh.exe")).args(["winsock", "show", "catalog"]).output().expect("netsh");
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let root = std::env::var("SystemRoot").unwrap().to_lowercase();
        let shape = |path: &str| {
            let p = crate::harden::expand(path.trim(), &|n| std::env::var(n).ok()).to_lowercase();
            format!("{}|{}", p.rsplit('\\').next().unwrap_or(""), if p.starts_with(&root) { "windows" } else { p.as_str() })
        };
        let value = |l: &str| l.split_once(':').map(|x| x.1.trim().to_string());
        let paths: BTreeSet<String> = text.lines().filter(|l| l.trim_start().starts_with("Provider Path")).filter_map(|l| value(l).map(|v| shape(&v))).collect();
        let mut errors = Vec::new();
        let f = crate::win::persist::collect(&crate::clock::Budget::new(120), &mut errors);
        let ours: Vec<&crate::persist::Autorun> = f.autoruns.iter().filter(|a| a.kind == "winsock provider").collect();
        let protocols: BTreeSet<String> = ours.iter().filter(|a| a.name.starts_with("network protocols:")).map(|a| shape(&a.target)).collect();
        assert_eq!(protocols, paths);
        assert!(protocols.iter().any(|p| p.starts_with("mswsock.dll|")), "{protocols:?}");
        // How many protocols each library provides adds up to netsh's entries.
        let counted: usize = ours.iter().filter_map(|a| a.name.strip_prefix("network protocols: ")).filter_map(|n| n.split(' ').next()?.parse::<usize>().ok()).sum();
        assert_eq!(counted, text.lines().filter(|l| l.trim_start().starts_with("Provider Path")).count());
        let lookups: Vec<&&crate::persist::Autorun> = ours.iter().filter(|a| a.name.starts_with("name lookups:")).collect();
        assert_eq!(lookups.len(), text.lines().filter(|l| l.trim().starts_with("Name Space Provider Entry")).count());
        assert_eq!(lookups.iter().filter(|a| a.enabled).count(), text.lines().filter(|l| l.trim_start().starts_with("Active:") && value(l).as_deref() == Some("1")).count());
        // A provider that carries its own name (not a pointer into a library) is described the same by netsh.
        let descriptions: BTreeSet<String> = text.lines().filter(|l| l.trim_start().starts_with("Description:")).filter_map(value).collect();
        for a in lookups.iter().filter(|a| !a.name.to_lowercase().contains(".dll")) {
            let name = a.name.trim_start_matches("name lookups: ").trim_end_matches(" (for 32-bit programs)");
            assert!(descriptions.contains(name), "netsh has no name-lookup provider described as '{name}': {descriptions:?}");
        }
        // Windows' own providers are found as files and are signed as Windows'.
        let base = ours.iter().find(|a| a.target.to_lowercase().ends_with(r"\system32\mswsock.dll")).expect("the base provider");
        assert!(base.exists == Some(true) && crate::persist::windows_signed(base.signature, base.signer.as_deref()), "{base:?}");
    }

    #[test]
    fn shell_extensions_agree_with_windows() {
        // The machine's icon-overlay and right-click-menu handlers whose class names a library,
        // listed by PowerShell from the same keys, against the libraries this tool lists.
        let script = "function Lib($id) { foreach ($k in \"HKLM:\\SOFTWARE\\Classes\\CLSID\\$id\\InprocServer32\", \"HKLM:\\SOFTWARE\\WOW6432Node\\Classes\\CLSID\\$id\\InprocServer32\") { $v = (Get-Item -LiteralPath $k -ErrorAction SilentlyContinue); if ($v) { $d = $v.GetValue('', $null, 'DoNotExpandEnvironmentNames'); if ($d -and $d.Trim()) { return $d } } }; return $null }; \
            $o = 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers'; \
            foreach ($k in \"HKLM:\\$o\", \"HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers\") { Get-ChildItem -LiteralPath $k -ErrorAction SilentlyContinue | ForEach-Object { $id = $_.GetValue(''); if ($id) { $l = Lib $id.Trim(); if ($l) { $l } } } }; \
            foreach ($c in '*', 'AllFilesystemObjects', 'Directory', 'Directory\\Background', 'Folder', 'Drive') { $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(\"SOFTWARE\\Classes\\$c\\shellex\\ContextMenuHandlers\"); if ($k) { foreach ($n in $k.GetSubKeyNames()) { $v = $k.OpenSubKey($n).GetValue(''); $id = if ($v -and \"$v\".Trim().StartsWith('{')) { \"$v\".Trim() } elseif ($n.StartsWith('{')) { $n } else { $null }; if ($id) { $l = Lib $id; if ($l) { $l } } } } }";
        let expand = |s: &str| crate::harden::expand(s.trim().trim_matches('"'), &|n| std::env::var(n).ok()).to_lowercase();
        let windows: BTreeSet<String> = ps_lines(&format!("[Console]::OutputEncoding = [Text.Encoding]::UTF8; {script}")).iter().map(|l| expand(l)).collect();
        let mut errors = Vec::new();
        let f = crate::win::persist::collect(&crate::clock::Budget::new(120), &mut errors);
        let ours: BTreeSet<String> = f.autoruns.iter().filter(|a| a.kind == "shell extension" && a.scope == "machine").map(|a| expand(&a.command)).collect();
        assert_eq!(ours, windows);
        assert!(!ours.is_empty(), "every Windows has shell extensions of its own");
    }

    #[test]
    fn open_connections_agree_with_windows() {
        // netstat before and after this tool reads the table: every connection netstat shows as
        // established both times, to another machine, must be in what this tool read. The key
        // is local port, remote port and process, which no two connections share.
        let ask = || -> BTreeSet<(u16, u16, u32)> {
            let mut rows = BTreeSet::new();
            for family in ["TCP", "TCPv6"] {
                let out = Command::new(system32("NETSTAT.EXE")).args(["-ano", "-p", family]).output().expect("netstat");
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let w: Vec<&str> = line.split_whitespace().collect();
                    if w.len() != 5 || w[0] != "TCP" || w[3] != "ESTABLISHED" {
                        continue;
                    }
                    let port = |s: &str| s.rsplit(':').next().and_then(|p| p.parse::<u16>().ok());
                    let remote = w[2].rsplit_once(':').map(|x| x.0.trim_matches(['[', ']']).split('%').next().unwrap_or("")).unwrap_or("");
                    if remote.starts_with("127.") || remote == "::1" {
                        continue;
                    }
                    if let (Some(l), Some(r), Ok(pid)) = (port(w[1]), port(w[2]), w[4].parse()) {
                        rows.insert((l, r, pid));
                    }
                }
            }
            rows
        };
        let before = ask();
        let ours: BTreeSet<(u16, u16, u32)> = lateral::connections().iter().map(|c| (c.local_port, c.remote_port, c.pid)).collect();
        let after = ask();
        let steady: BTreeSet<_> = before.intersection(&after).cloned().collect();
        assert!(!steady.is_empty(), "netstat showed no established connection to another machine both times (an offline machine cannot prove this): {before:?} / {after:?}");
        let missed: Vec<_> = steady.difference(&ours).collect();
        assert!(missed.is_empty(), "netstat has these both before and after, this tool does not: {missed:?}");
        // And each one this tool read names a process Windows knows, unless the process ended meanwhile.
        assert!(lateral::connections().iter().filter(|c| steady.contains(&(c.local_port, c.remote_port, c.pid))).all(|c| !c.process.is_empty() || c.pid == 0));
    }

    #[test]
    fn ssh_targets_agree_with_windows() {
        // The signed-in user's known_hosts, read a second way: PowerShell splits the same file,
        // and where OpenSSH's own ssh-keygen is installed it must find each name this tool lists.
        let home = std::env::var("USERPROFILE").unwrap();
        let file = std::path::Path::new(&home).join(".ssh").join("known_hosts");
        let user = std::path::Path::new(&home).file_name().unwrap().to_string_lossy().to_string();
        let ours = lateral::ssh_clients().into_iter().find(|c| c.user.eq_ignore_ascii_case(&user));
        if !file.is_file() {
            assert!(ours.is_none_or(|c| c.hosts.is_empty() && c.hashed == 0), "there is no known_hosts file, yet this tool lists SSH targets");
            // Still proved here: the reader on a file as OpenSSH writes it.
            assert_eq!(crate::lateral::parse_known_hosts("a.example,192.0.2.1 ssh-ed25519 AAAA\n|1|x|y ssh-rsa AAAA\n"), (vec!["192.0.2.1".to_string(), "a.example".into()], 1));
            return;
        }
        let ours = ours.expect("known_hosts exists, so the user's SSH client must be listed");
        let windows = set(ps_lines(&format!("[Console]::OutputEncoding = [Text.Encoding]::UTF8; Get-Content -LiteralPath '{}' | ForEach-Object {{ $_.Trim() }} | Where-Object {{ $_ -and -not $_.StartsWith('#') }} | ForEach-Object {{ $w = $_ -split '\\s+'; if ($w[0].StartsWith('@')) {{ $w[1] }} else {{ $w[0] }} }} | Where-Object {{ -not $_.StartsWith('|1|') }} | ForEach-Object {{ $_ -split ',' }} | Where-Object {{ $_ }} | Sort-Object -Unique", file.display())));
        assert_eq!(ours.hosts.iter().cloned().collect::<BTreeSet<_>>(), windows);
        assert!(!ours.hosts.is_empty() || ours.hashed > 0, "known_hosts exists and nothing was read from it");
        let keygen = std::path::PathBuf::from(system32(r"OpenSSH\ssh-keygen.exe"));
        if keygen.is_file() {
            for host in ours.hosts.iter().filter(|h| !h.contains('*')) {
                let found = Command::new(&keygen).args(["-F", host, "-f"]).arg(&file).output().expect("ssh-keygen");
                assert!(found.status.success() && !found.stdout.is_empty(), "ssh-keygen does not find {host} in known_hosts");
            }
            let absent = Command::new(&keygen).args(["-F", "no-such-host.invalid", "-f"]).arg(&file).output().expect("ssh-keygen");
            assert!(!absent.status.success() || absent.stdout.is_empty(), "ssh-keygen finds a host that is not there");
        }
    }

    #[test]
    fn sign_in_protocol_settings_and_drives_agree_with_windows() {
        // The registry values behind the LDAP, Kerberos and NTLM checks, read by PowerShell; an
        // absent value is "-" on both sides.
        let f = lateral::collect();
        let show = |v: Option<u32>| v.map_or("-".to_string(), |n| n.to_string());
        let ours = format!("{}|{}|{}|{}|{}", show(f.ldap_client_signing), show(f.kerberos_types), show(f.ntlm_min_client), show(f.ntlm_min_server), show(f.ntlm_restrict_sending));
        let windows = ps("function V($k, $n) { $p = Get-ItemProperty -LiteralPath $k -Name $n -ErrorAction SilentlyContinue; if ($null -eq $p) { '-' } else { [uint32]$p.$n } }; \
            $ldap = V 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\CurrentVersion\\LDAP' 'LDAPClientIntegrity'; if ($ldap -eq '-') { $ldap = V 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LDAP' 'LDAPClientIntegrity' }; \
            $m = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0'; \
            '{0}|{1}|{2}|{3}|{4}' -f $ldap, (V 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Kerberos\\Parameters' 'SupportedEncryptionTypes'), (V $m 'NtlmMinClientSec'), (V $m 'NtlmMinServerSec'), (V $m 'RestrictSendingNTLMTraffic')");
        assert_eq!(ours, windows);
        // The fixed drives and their file systems, as .NET lists them.
        let drives = set(ps_lines("[IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' } | ForEach-Object { '{0}|{1}' -f $_.Name, $(if ($_.IsReady) { $_.DriveFormat } else { '' }) }"));
        let ours: BTreeSet<String> = crate::win::fixed_drives().into_iter().map(|(root, fs)| format!("{}|{fs}", root.display())).collect();
        assert_eq!(ours, drives);
        assert!(ours.iter().any(|d| d.ends_with("|NTFS")), "{ours:?}");
        // With --ads full the stream search names exactly the NTFS (or ReFS) ones among them.
        let mut errors = Vec::new();
        let searched = crate::win::downloads::streams(&crate::clock::Budget::new(0), &mut errors, true);
        let want: Vec<String> = ours.iter().filter(|d| d.ends_with("|NTFS") || d.ends_with("|ReFS")).map(|d| d.split('|').next().unwrap().to_string()).collect();
        assert_eq!(searched.whole_drives, want);
    }

    #[test]
    fn a_listed_account_that_is_signed_in_is_found() {
        // The account running this test is signed in and has a profile: Windows says so (whoami).
        // Named in a privileged list it must be found, by name and by SID; a made-up name is not.
        let who = ps("$i = [Security.Principal.WindowsIdentity]::GetCurrent(); '{0}|{1}' -f $i.Name, $i.User.Value");
        let (name, sid) = who.split_once('|').expect("name and SID");
        let mut errors = Vec::new();
        let facts = ident::collect(&mut errors);
        for entry in [name, sid, name.rsplit('\\').next().unwrap()] {
            let found = crate::identity::judge(&crate::identity::Facts { privileged: vec![entry.to_string()], ..facts.clone() }, crate::clock::unix_now());
            let session = found.iter().find(|x| x.id == "HF-ID-PRIVILEGED-SESSION").unwrap_or_else(|| panic!("no session finding for {entry}"));
            assert!(session.evidence.to_lowercase().contains(&name.to_lowercase()) && session.severity == crate::model::Severity::High, "{}", session.evidence);
            let profile = found.iter().find(|x| x.id == "HF-ID-PRIVILEGED-PROFILE").unwrap_or_else(|| panic!("no profile finding for {entry}"));
            assert!(profile.evidence.to_lowercase().contains(&std::env::var("USERPROFILE").unwrap().to_lowercase()), "{}", profile.evidence);
        }
        let other = crate::identity::judge(&crate::identity::Facts { privileged: vec!["no-such-account-here".into()], ..facts }, crate::clock::unix_now());
        assert!(!other.iter().any(|x| matches!(x.id, "HF-ID-PRIVILEGED-SESSION" | "HF-ID-PRIVILEGED-PROFILE")));
    }

    #[test]
    #[ignore = "needs administrator: scripts\\prove.ps1 runs it elevated"]
    fn shadow_copies_agree_with_windows_as_admin() {
        admin();
        // vssadmin lists the shadow copies through the backup service itself; this tool asks WMI.
        // Each copy has one "Shadow Copy ID: {...}" line (in English, as this is written for).
        let out = Command::new(system32("vssadmin.exe")).args(["list", "shadows"]).output().expect("vssadmin");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("vssadmin"), "vssadmin said nothing: {text}");
        let windows = text.lines().filter(|l| l.contains("Shadow Copy ID: {")).count();
        let mut errors = Vec::new();
        let ours = harden::collect(&mut errors).shadow_copies.expect("shadow copies can be asked as administrator");
        assert_eq!(ours.len(), windows, "{errors:?}");
        // A time was read for each: none in the future, none before this Windows could exist.
        let now = crate::clock::unix_now();
        assert!(ours.iter().all(|t| *t > 1_400_000_000 && *t <= now + 86_400), "{ours:?}");
    }

    #[test]
    fn wifi_networks_agree_with_windows() {
        // netsh's list of saved networks for the adapters present, with how each is joined and
        // whether it is open, against this tool's reading of the profile files. netsh's labels
        // are English on an English Windows, which is what this is written for.
        let exe = system32("netsh.exe");
        let run = |args: &[&str]| -> (bool, String) {
            let out = Command::new(&exe).args(args).output().expect("netsh");
            (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned())
        };
        let value = |line: &str| line.split_once(" : ").map(|(_, v)| v.trim().to_string());
        let (ours, _, _) = lateral::wifi();
        let live: Vec<&crate::lateral::Wifi> = ours.iter().filter(|w| !w.adapter.is_empty()).collect();
        let (ok, listing) = run(&["wlan", "show", "profiles"]);
        if !ok {
            // No wireless service or no adapter: Windows has no list, and this tool must have none either.
            assert!(live.is_empty(), "netsh has no Wi-Fi to show, this tool lists {live:?}");
            assert!(lateral::present_adapters().iter().all(|a| a.starts_with('{') && a.ends_with('}')));
            return;
        }
        let windows: BTreeSet<String> = listing.lines().filter(|l| l.contains("All User Profile") || l.contains("Current User Profile")).filter_map(value).collect();
        assert_eq!(live.iter().map(|w| w.name.clone()).collect::<BTreeSet<_>>(), windows);
        assert!(!windows.is_empty(), "netsh answered and listed no network:\n{listing}");
        let mut compared = 0;
        for w in live.iter().filter(|w| w.name.is_ascii() && !w.name.contains('"')) {
            let (ok, detail) = run(&["wlan", "show", "profile", &format!("name={}", w.name)]);
            assert!(ok, "netsh could not show {}", w.name);
            let field = |label: &str| detail.lines().find(|l| l.trim_start().starts_with(label)).and_then(value).unwrap_or_else(|| panic!("no {label} for {}:\n{detail}", w.name));
            assert_eq!(w.auto, field("Connection mode").starts_with("Connect automatically"), "how {} is joined", w.name);
            assert_eq!(w.open(), field("Authentication") == "Open" && field("Cipher") == "None", "whether {} is open", w.name);
            assert_eq!(w.hidden, field("Network broadcast").contains("even if this network is not broadcasting"), "whether {} is hidden", w.name);
            compared += 1;
        }
        assert!(compared > 0);
    }

    #[test]
    fn shortcuts_agree_with_windows() {
        // Every shortcut under the Start Menu's Programs folders, which hold the startup folders:
        // what Windows' own shortcut object says each starts, against this tool's reading of
        // the file's bytes.
        let windows = ps_lines("[Console]::OutputEncoding = [Text.Encoding]::UTF8; $sh = New-Object -ComObject WScript.Shell; $roots = @(\"$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\", \"$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\"); Get-ChildItem -LiteralPath $roots -Recurse -Filter *.lnk -File -ErrorAction SilentlyContinue | ForEach-Object { $s = $sh.CreateShortcut($_.FullName); '{0}|{1}|{2}' -f $_.FullName, $s.TargetPath, $s.Arguments }");
        let expand = |s: &str| crate::harden::expand(s, &|n| std::env::var(n).ok()).to_lowercase();
        let (mut compared, mut by_installer, mut shell_items, mut not_asked) = (0, 0, 0, 0);
        for line in &windows {
            let cells: Vec<&str> = line.splitn(3, '|').collect();
            assert_eq!(cells.len(), 3, "{line}");
            // Windows' scripting object cannot open a shortcut whose name has characters outside
            // its code page (seen on a real PC: a maker's folder named with U+A789) and answers
            // with nothing; those are counted, not compared.
            if !cells[0].is_ascii() {
                not_asked += 1;
                continue;
            }
            let ours = crate::persist::parse_shortcut(&std::fs::read(cells[0]).unwrap_or_else(|e| panic!("{}: {e}", cells[0]))).unwrap_or_else(|| panic!("not read as a shortcut: {}", cells[0]));
            assert_eq!(ours.arguments, cells[2].trim(), "arguments of {}", cells[0]);
            if ours.installer {
                by_installer += 1; // Windows names a cached icon file for these, not what runs
            } else if ours.target.is_empty() {
                // Named only as a shell item (a Store app, a Control Panel page): Windows has no file either.
                assert!(cells[1].is_empty(), "{}: Windows says {}, this tool read no target", cells[0], cells[1]);
                shell_items += 1;
            } else {
                assert_eq!(expand(&ours.target), expand(cells[1]), "target of {}", cells[0]);
                compared += 1;
            }
        }
        println!("{compared} compared, {by_installer} by installer, {shell_items} shell items, {not_asked} not asked");
        assert!(compared >= 10 && compared > not_asked, "only {compared} shortcut(s) compared ({by_installer} by installer, {shell_items} shell items, {not_asked} not asked)");
    }

    #[test]
    fn startup_switches_agree_with_windows() {
        // The entries switched off in the startup list (Task Manager, Settings), read a second
        // way: for the machine and the signed-in user, every switched-off name whose Run value
        // or startup file is still there.
        let script = "$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; \"SID|$me\"; \
            $places = @{ 'HKLM|Run' = 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'; 'HKLM|Run32' = 'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run'; 'HKCU|Run' = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'; \
            'HKLM|StartupFolder' = \"$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\"; 'HKCU|StartupFolder' = \"$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\" }; \
            foreach ($p in $places.Keys) { $root, $list = $p.Split('|'); $k = Get-Item -LiteralPath \"${root}:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\$list\" -ErrorAction SilentlyContinue; if (-not $k) { continue }; \
            foreach ($n in $k.GetValueNames()) { $v = $k.GetValue($n); if ($v -is [byte[]] -and $v.Length -gt 0 -and ($v[0] % 2) -eq 1) { \
            if ($list -eq 'StartupFolder') { $there = Test-Path -LiteralPath (Join-Path $places[$p] $n) } else { $there = (Get-Item -LiteralPath $places[$p]).GetValueNames() -contains $n }; \
            if ($there) { \"$p|$($n.ToLower())\" } } } }";
        let lines = ps_lines(&format!("[Console]::OutputEncoding = [Text.Encoding]::UTF8; {script}"));
        let me = lines.iter().find_map(|l| l.strip_prefix("SID|")).expect("the signed-in user's SID").to_string();
        let windows = set(lines.iter().filter(|l| !l.starts_with("SID|")).cloned());
        let mut errors = Vec::new();
        let f = crate::win::persist::collect(&crate::clock::Budget::new(120), &mut errors);
        let profile = std::env::var("USERPROFILE").unwrap().to_lowercase();
        let ours: BTreeSet<String> = f
            .autoruns
            .iter()
            .filter(|a| !a.enabled && matches!(a.kind, "run key" | "startup folder"))
            .filter_map(|a| {
                let name = a.name.to_lowercase();
                match a.kind {
                    "run key" if a.scope == "machine" => Some(format!("HKLM|{}|{name}", if a.location.ends_with("(32-bit)") { "Run32" } else { "Run" })),
                    "run key" if a.scope == format!("user {me}") => Some(format!("HKCU|Run|{name}")),
                    "startup folder" if a.scope == "machine" => Some(format!("HKLM|StartupFolder|{name}")),
                    "startup folder" if a.location.to_lowercase().starts_with(&profile) => Some(format!("HKCU|StartupFolder|{name}")),
                    _ => None, // another signed-in user's list: not asked of Windows here
                }
            })
            .collect();
        assert_eq!(ours, windows);
        // And nothing this tool calls switched off is counted as starting.
        assert!(f.autoruns.iter().filter(|a| matches!(a.kind, "run key" | "startup folder")).all(|a| a.enabled == (a.state != "switched off in the startup list")));
    }

    #[test]
    fn firewall_rules_agree_with_windows() {
        // Inbound allow rules that are switched on, counted by protocol: by Windows' firewall
        // interface (HNetCfg.FwPolicy2, where 256 is "any protocol") and by this tool's reading
        // of the rule store in the registry.
        let windows = set(ps_lines("(New-Object -ComObject HNetCfg.FwPolicy2).Rules | Where-Object { $_.Direction -eq 1 -and $_.Action -eq 1 -and $_.Enabled } | Group-Object Protocol | ForEach-Object { '{0}|{1}' -f $_.Name, $_.Count }"));
        let mut counts: std::collections::BTreeMap<u32, usize> = std::collections::BTreeMap::new();
        for path in [r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules", r"SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules"] {
            if let Some(key) = crate::win::reg::Key::open(crate::win::reg::Root::Machine, path, crate::win::reg::View::Native64).unwrap() {
                for (_, v) in key.values().unwrap() {
                    if let crate::win::reg::Value::Str(t) | crate::win::reg::Value::Expand(t) = v {
                        if let Some(rule) = crate::lateral::fw_rule(&t) {
                            *counts.entry(rule.protocol.unwrap_or(256)).or_default() += 1;
                        }
                    }
                }
            }
        }
        let ours: BTreeSet<String> = counts.iter().map(|(p, n)| format!("{p}|{n}")).collect();
        assert_eq!(ours, windows);
        assert!(counts.values().sum::<usize>() > 20, "{counts:?}");
    }

    // ---- only without administrator ----------------------------------------------------

    #[test]
    fn what_needs_administrator_says_so_as_user() {
        user();
        let mut errors = Vec::new();
        let f = ident::collect(&mut errors);
        assert!(f.rights.is_none() && errors.iter().any(|e| e.contains("needs administrator")), "{errors:?}");
        let mut errors = Vec::new();
        let e = crate::win::events::collect(30, &mut errors);
        assert!(e.unread.iter().any(|u| u == "Security") && errors.iter().any(|x| x.contains("the Security log needs administrator")), "{errors:?}");
        // Without the Security log, Remote Desktop's own log stands in, and no Security event is made up.
        assert!(e.events.iter().all(|x| x.log != "Security"));
        let mut errors = Vec::new();
        let h = harden::collect(&mut errors);
        assert!(h.security_log_max_bytes.is_none() && errors.iter().any(|x| x.starts_with("Security log size:")), "{errors:?}");
    }

    // ---- only as administrator ---------------------------------------------------------

    #[test]
    #[ignore = "needs administrator: scripts\\prove.ps1 runs it elevated"]
    fn audit_policy_agrees_with_auditpol_as_admin() {
        admin();
        // auditpol's backup file gives each setting as a number whatever the system's language:
        // Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
        // (1 success, 2 failure, 3 both). The file is written to the temporary folder and removed.
        let file = std::env::temp_dir().join(format!("huntfacts-auditpol-{}.csv", std::process::id()));
        let windows: BTreeSet<String> = ps_lines(&format!("auditpol /backup /file:'{0}' | Out-Null; Get-Content -LiteralPath '{0}'; Remove-Item -LiteralPath '{0}'", file.display()))
            .iter()
            .filter_map(|l| {
                let cells: Vec<&str> = l.split(',').collect();
                // The machine's own policy, not a per-user one.
                if cells.get(1).map(|c| c.trim()) != Some("System") {
                    return None;
                }
                let guid = cells.iter().find(|c| c.starts_with('{') && c.ends_with('}'))?;
                let value: u32 = cells.last()?.trim().parse().ok()?;
                Some(format!("{}|{}|{}", guid.trim_matches(['{', '}']).to_lowercase(), value & 1 != 0, value & 2 != 0))
            })
            .collect();
        let ours: BTreeSet<String> = crate::win::audit::policy().unwrap().iter().map(|a| format!("{}|{}|{}", a.guid.trim_matches(['{', '}']).to_lowercase(), a.success, a.failure)).collect();
        assert_eq!(ours, windows);
        assert!(ours.len() > 40, "{}", ours.len());
    }

    #[test]
    #[ignore = "needs administrator: scripts\\prove.ps1 runs it elevated"]
    fn user_rights_agree_with_secedit_as_admin() {
        admin();
        let file = std::env::temp_dir().join(format!("huntfacts-rights-{}.inf", std::process::id()));
        let text = ps(&format!("secedit /export /areas USER_RIGHTS /cfg '{0}' | Out-Null; Get-Content -LiteralPath '{0}'; Remove-Item -LiteralPath '{0}'", file.display()));
        let f = ident::collect(&mut Vec::new());
        let rights = f.rights.as_ref().expect("rights when elevated");
        let mut compared = 0;
        for line in text.lines().filter(|l| l.starts_with("Se") && l.contains(" = ")) {
            let (name, holders) = line.split_once(" = ").unwrap();
            let Some(ours) = rights.iter().find(|r| r.name == name.trim()) else { continue };
            // secedit writes "*S-1-..." for a SID and a bare name for an account it could name.
            let windows: BTreeSet<String> = holders.split(',').map(|h| h.trim()).filter(|h| !h.is_empty()).map(|h| match h.strip_prefix('*') { Some(s) => s.to_string(), None => sid::lookup_name(h).map(|x| x.0).unwrap_or_else(|_| h.to_string()) }).collect();
            assert_eq!(set(ours.holders.iter().map(|h| h.sid.clone())), windows, "{name}");
            compared += 1;
        }
        assert!(compared >= 5, "only {compared} rights were in both lists");
        let debug = rights.iter().find(|x| x.name == "SeDebugPrivilege").expect("SeDebugPrivilege");
        assert!(debug.holders.iter().any(|h| h.sid == "S-1-5-32-544"), "{debug:?}");
    }

    #[test]
    #[ignore = "needs administrator: scripts\\prove.ps1 runs it elevated"]
    fn security_log_agrees_with_windows_as_admin() {
        admin();
        let mut errors = Vec::new();
        let h = harden::collect(&mut errors);
        let size: u64 = ps("(Get-WinEvent -ListLog Security).MaximumSizeInBytes").parse().unwrap();
        assert_eq!(h.security_log_max_bytes, Some(size), "{errors:?}");
        // Remote Desktop sign-ins and failed sign-ins, counted by Windows before and after.
        let count = || (event_count("Security", " and EventData[Data[@Name='LogonType']='10']", &[4624]), event_count("Security", "", &[4625]), event_count("Security", "", &[4720, 4726, 4740]));
        let before = count();
        let mut errors = Vec::new();
        let f = crate::win::events::collect(30, &mut errors);
        let after = count();
        assert!(f.unread.is_empty(), "{errors:?}");
        let ours = |ids: &[u32], rdp: bool| f.events.iter().filter(|e| e.log == "Security" && ids.contains(&e.id) && (!rdp || e.get("LogonType") == "10")).count() as i64;
        // Sign-ins are read up to the newest 3000 of all kinds, so Remote Desktop ones can only be compared below that.
        if !f.capped.iter().any(|c| c.contains("4624")) {
            assert!(before.0 <= ours(&[4624], true) && ours(&[4624], true) <= after.0, "4624 type 10: Windows {} then {}, this tool {}", before.0, after.0, ours(&[4624], true));
        } else {
            assert!(ours(&[4624], true) <= after.0);
        }
        assert!(before.1.min(2000) <= ours(&[4625], false) && ours(&[4625], false) <= after.1.min(2000).max(before.1.min(2000)), "4625: Windows {} then {}, this tool {}", before.1, after.1, ours(&[4625], false));
        assert!(before.2.min(300) <= ours(&[4720, 4726, 4740], false) && ours(&[4720, 4726, 4740], false) <= after.2.max(before.2).min(300), "accounts: Windows {} then {}, this tool {}", before.2, after.2, ours(&[4720, 4726, 4740], false));
        // The oldest event the log holds, by Windows' own answer.
        let oldest = ps("(Get-WinEvent -LogName Security -Oldest -MaxEvents 1).TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss')");
        assert_eq!(f.oldest.iter().find(|o| o.0 == "Security").map(|o| o.1.get(..19).unwrap_or("").to_string()), Some(oldest));
    }

    #[test]
    #[ignore = "needs administrator: scripts\\prove.ps1 runs it elevated"]
    fn defender_exclusions_agree_with_windows_as_admin() {
        admin();
        let windows = set(ps_lines("$p = Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpPreference; @($p.ExclusionPath) + @($p.ExclusionProcess) + @($p.ExclusionExtension) | Where-Object { $_ } | ForEach-Object { $_.ToLower() }"));
        let mut errors = Vec::new();
        let f = crate::win::defend::collect(&mut errors);
        let ours: BTreeSet<String> = f.exclusions.as_ref().unwrap_or_else(|| panic!("exclusions when elevated: {errors:?}")).iter().filter(|x| matches!(x.kind, "path" | "process" | "extension")).map(|x| x.value.to_lowercase()).collect();
        assert_eq!(ours, windows);
    }

    #[test]
    #[ignore = "needs administrator: scripts\\prove.ps1 runs it elevated"]
    fn boot_and_disk_protection_agree_with_windows_as_admin() {
        admin();
        let mut errors = Vec::new();
        let h = harden::collect(&mut errors);
        // Secure Boot: Windows' cmdlet says True or False, or refuses on a machine without UEFI.
        let secure_boot = ps("try { [string](Confirm-SecureBootUEFI) } catch { 'not supported' }");
        assert_eq!(match h.secure_boot { Some(1) => "True", Some(0) => "False", _ => "not supported" }, secure_boot, "{errors:?}");
        let tpm = ps("[string](Get-Tpm).TpmPresent");
        assert_eq!(h.tpm.clone().expect("the TPM question when elevated").is_some().to_string().to_lowercase(), tpm.to_lowercase(), "{errors:?}");
        // BitLocker on the system drive: 1 is protection on.
        let drive = h.system_drive.trim_end_matches('\\').to_string();
        let bitlocker = ps(&format!("[int](Get-CimInstance -Namespace root\\CIMV2\\Security\\MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter \"DriveLetter='{drive}'\").ProtectionStatus"));
        let ours = h.volumes.as_ref().expect("volumes when elevated").iter().find(|v| v.drive.eq_ignore_ascii_case(&drive)).and_then(|v| v.protection);
        assert_eq!(ours.map(|p| p.to_string()), Some(bitlocker), "{:?} {errors:?}", h.volumes);
        assert!(h.audit.is_some(), "{errors:?}");
    }

    // ---- the rules themselves ----------------------------------------------------------

    /// Every test in this project has to be able to fail. This reads the sources and refuses
    /// the ways a test passes without proving anything.
    #[test]
    fn rules_for_tests() {
        fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("the sources are needed to check the tests ({}: {e})", dir.display())).flatten() {
                let p = e.path();
                if p.is_dir() {
                    files(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let mut sources = Vec::new();
        files(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut sources);
        assert!(sources.len() > 40, "{}", sources.len());
        let (mut tests, mut broken) = (0, Vec::new());
        for path in &sources {
            let text = std::fs::read_to_string(path).unwrap();
            let name = path.strip_prefix(env!("CARGO_MANIFEST_DIR")).unwrap().display().to_string();
            // Each test: from its test attribute to the next one (or the end of the file).
            let marker = ["#[", "test]"].concat();
            for (i, body) in text.split(marker.as_str()).enumerate().skip(1) {
                tests += 1;
                let test = body.split("fn ").nth(1).and_then(|r| r.split('(').next()).unwrap_or("?").to_string();
                let mut say = |what: &str| broken.push(format!("{name} test {i} `{test}`: {what}"));
                if !body.contains("assert") {
                    say("checks nothing (no assert)");
                }
                // This test holds the very words it looks for, as text: it is checked for the first rule only.
                if test == "rules_for_tests" {
                    continue;
                }
                let ignored = body.trim_start().starts_with("#[ignore");
                let leaves_early = ["else { return }", "else { return; }", "else {\n            return"].iter().any(|w| body.contains(w));
                if leaves_early {
                    say("can leave early without checking anything (`else { return }`)");
                }
                if ignored != (test.ends_with("_as_admin") || test.starts_with("planted_")) {
                    say("only tests named ..._as_admin or planted_... may be ignored, and each of those is (plain `cargo test` must show them as not run)");
                }
                if ignored && !body.contains("needs administrator") && !body.contains("needs the planted fixtures") {
                    say("an ignored test says why: needs administrator, or needs the planted fixtures");
                }
                if test.ends_with("_as_admin") != body.contains("admin();") {
                    say("a test that needs administrator is named ..._as_admin and starts with admin()");
                }
                if test.ends_with("_as_user") != body.contains("user();") {
                    say("a test of what happens without administrator is named ..._as_user and starts with user()");
                }
                // Asking "am I elevated?" and checking less when not is how a test passes on nothing.
                if body.contains("elevated()") && !name.ends_with("proof.rs") && !name.ends_with("sys.rs") {
                    say("branches on elevation: split it into an ..._as_admin and an ..._as_user test in win/proof.rs");
                }
            }
        }
        assert!(tests > 100, "{tests}");
        assert!(broken.is_empty(), "{} test(s) can pass without proving anything:\n{}", broken.len(), broken.join("\n"));
    }
}
