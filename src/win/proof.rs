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
        let f = crate::win::creds::collect(&mut Vec::new());
        let ours: BTreeSet<String> = f.stores.iter().filter(|s| s.kind.starts_with("Windows Credential Manager") && s.path.to_lowercase().starts_with(&std::env::var("USERPROFILE").unwrap().to_lowercase())).map(|s| format!("{}|{}", s.path.to_lowercase(), s.detail)).collect();
        assert_eq!(ours, windows);
        // Whatever was found, no stored value is in what is reported about it.
        assert!(f.stores.iter().all(|s| !s.owner.is_empty() && !s.path.is_empty() && s.detail.len() < 300), "{:?}", f.stores);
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
