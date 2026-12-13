//! Phase 2, second part: how the box is hardened. Settings read from the registry and the service
//! manager by `win::harden`; the judgement is here and is tested on any machine.
//!
//! Nine checks are shared with rcalink's `security_posture` and keep its rating and title
//! (docs/SECURITY_POSTURE.md): UAC, firewall profiles, the two firewall-rule checks, Secure Boot,
//! memory integrity, Remote Registry, Security log size, PowerShell script block logging.
//!
//! These are configured values. Where Windows can run differently from what is configured
//! (memory integrity above all), the evidence says that the configured value was read.

use crate::escalate::Step;
use crate::model::{Finding, Severity};

#[derive(Clone, Debug, Default)]
pub struct Profile {
    /// "Domain", "Private", "Public": the names Windows' own tools use.
    pub name: &'static str,
    /// 1 = on. None when neither the policy nor the local setting has a value.
    pub enabled: Option<u32>,
    /// The stored DefaultInboundAction: 0 = everything inbound is allowed unless a rule blocks it,
    /// 1 = blocked unless a rule allows it. None: not set, and Windows then blocks.
    pub default_inbound: Option<u32>,
    /// "policy" or "local": where `enabled` comes from.
    pub source: &'static str,
}

/// An active inbound allow rule for a named program.
#[derive(Clone, Debug, Default)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub profiles: Vec<String>,
    /// The program, with variables filled in.
    pub app: String,
    /// None when it could not be found out (a folder this run may not look into).
    pub app_exists: Option<bool>,
}

#[derive(Clone, Debug, Default)]
pub struct Service {
    pub name: &'static str,
    pub state: &'static str,
    pub start: &'static str,
}

/// A volume as BitLocker sees it.
#[derive(Clone, Debug, Default)]
pub struct Volume {
    pub drive: String,
    /// 0 the Windows volume, 1 a fixed data volume, 2 a removable one.
    pub kind: Option<u32>,
    /// 0 off (or suspended), 1 on, 2 unknown (locked).
    pub protection: Option<u32>,
    /// 0 fully decrypted, 1 fully encrypted, 2 encrypting, 3 decrypting, 4 and 5 paused.
    pub conversion: Option<u32>,
}

pub fn conversion_name(c: Option<u32>) -> &'static str {
    match c {
        Some(0) => "fully decrypted",
        Some(1) => "fully encrypted",
        Some(2) => "encrypting",
        Some(3) => "decrypting",
        Some(4) => "encryption paused",
        Some(5) => "decryption paused",
        _ => "unknown",
    }
}

pub fn protection_name(p: Option<u32>) -> &'static str {
    match p {
        Some(0) => "off",
        Some(1) => "on",
        _ => "unknown",
    }
}

#[derive(Clone, Debug, Default)]
pub struct Tpm {
    pub enabled: Option<bool>,
    pub activated: Option<bool>,
    /// "2.0, 0, 1.59" and the like, as the TPM gives it.
    pub spec: String,
}

/// One audit subcategory as it is set now.
#[derive(Clone, Debug, Default)]
pub struct Audit {
    pub guid: String,
    /// In the system's language.
    pub name: String,
    pub success: bool,
    pub failure: bool,
}

/// A certificate the machine trusts as a root, from the machine's own stores (not the list
/// Windows downloads from Microsoft).
#[derive(Clone, Debug, Default)]
pub struct Root {
    /// "machine", "group policy" or "enterprise"
    pub store: &'static str,
    pub subject: String,
    pub issuer: String,
    pub sha1: String,
    pub not_after: Option<u64>,
    /// Windows has a private key on this machine recorded for the certificate.
    pub key_on_machine: bool,
}

/// An Office program's macro setting for one signed-in user.
#[derive(Clone, Debug, Default)]
pub struct Macro {
    pub user_sid: String,
    pub app: String,
    pub version: String,
    /// 1 run all macros, 2 ask, 3 signed only, 4 none.
    pub value: u32,
    pub source: &'static str,
}

/// A time as WMI writes it, `20261210123456.000000-480` (local time, then minutes from UTC),
/// as seconds since 1970.
pub fn cim_time(s: &str) -> Option<u64> {
    let d = s.get(..14).filter(|d| d.bytes().all(|b| b.is_ascii_digit()))?;
    let local = crate::clock::parse_iso(&format!("{}-{}-{}T{}:{}:{}Z", &d[..4], &d[4..6], &d[6..8], &d[8..10], &d[10..12], &d[12..14]))? as i64;
    // The offset is what local time is ahead of UTC by; "***" means the time is already UTC.
    let offset: i64 = s.get(21..).and_then(|o| o.parse().ok()).unwrap_or(0);
    u64::try_from(local - offset * 60).ok()
}

/// "12/3/2026", "20261203" or a 16-digit hexadecimal file time, as Windows reports the day an
/// update was installed: seconds since 1970 at the start of that day (UTC).
pub fn parse_installed_on(s: &str) -> Option<u64> {
    let s = s.trim();
    let days = |y: i64, m: i64, d: i64| -> Option<u64> {
        if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
            return None;
        }
        // Days since 1970-01-01 for a date in the Gregorian calendar.
        let (y2, m2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
        let era = y2.div_euclid(400);
        let yoe = y2 - era * 400;
        let doy = (153 * m2 + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        u64::try_from(era * 146_097 + doe - 719_468).ok()
    };
    let parts: Vec<&str> = s.split('/').collect();
    if parts.len() == 3 {
        let n: Vec<i64> = parts.iter().filter_map(|p| p.trim().parse().ok()).collect();
        return if n.len() == 3 { days(n[2], n[0], n[1]).map(|d| d * 86_400) } else { None };
    }
    if s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit()) {
        return days(s[..4].parse().ok()?, s[4..6].parse().ok()?, s[6..].parse().ok()?).map(|d| d * 86_400);
    }
    if s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let ft = u64::from_str_radix(s, 16).ok()?;
        return (ft / 10_000_000).checked_sub(11_644_473_600).filter(|t| *t > 0);
    }
    None
}

#[derive(Clone, Debug, Default)]
pub struct Facts {
    // User Account Control
    pub enable_lua: Option<u32>,
    pub consent_admin: Option<u32>,
    pub local_account_token_filter: Option<u32>,
    // Boot and isolation
    /// None when the machine does not start through UEFI, or the value cannot be read.
    pub secure_boot: Option<u32>,
    pub memory_integrity_enabled: Option<u32>,
    pub credential_guard: Option<u32>,
    // Firewall
    pub profiles: Vec<Profile>,
    /// None when the rules could not be read.
    pub rules: Option<Vec<Rule>>,
    // Services that widen the attack surface; only the ones installed.
    pub services: Vec<Service>,
    // Logging
    pub security_log_max_bytes: Option<u64>,
    pub script_block_logging: Option<u32>,
    pub module_logging: Option<u32>,
    pub transcription: Option<u32>,
    pub command_line_in_events: Option<u32>,
    // Updates
    pub wsus_server: Option<String>,
    pub use_wsus: Option<u32>,
    // Printing
    pub point_and_print_admins_only: Option<u32>,
    pub point_and_print_no_warning: Option<u32>,
    // Scripts and downloads
    pub smartscreen_policy: Option<u32>,
    pub smartscreen_explorer: Option<String>,
    pub execution_policy: Option<String>,
    pub execution_policy_source: &'static str,
    pub script_host_enabled: Option<u32>,
    // Application control
    pub applocker_rules: u32,
    /// Policy files in Windows' active folder. Windows ships some of its own, so a number above
    /// zero does not mean the machine's owner set one.
    pub wdac_policies: u32,
    pub software_restriction_rules: u32,
    // From WMI. None = could not be asked (most need administrator).
    /// "C:" on nearly every machine.
    pub system_drive: String,
    pub volumes: Option<Vec<Volume>>,
    /// When each shadow copy (an earlier state of a drive that Windows keeps) was made, as
    /// seconds since 1970. None: could not be asked (it needs administrator).
    pub shadow_copies: Option<Vec<u64>>,
    /// Outer None: could not be asked. Inner None: asked, and there is no TPM.
    pub tpm: Option<Option<Tpm>>,
    /// The security services virtualization-based security is running now: 1 Credential Guard,
    /// 2 memory integrity.
    pub vbs_running: Option<Vec<i64>>,
    /// The newest installed update: its id and the day (seconds since 1970).
    pub last_update: Option<(String, u64)>,
    pub updates_listed: Option<u32>,
    pub audit: Option<Vec<Audit>>,
    pub roots: Vec<Root>,
    pub macros: Vec<Macro>,
    /// "Always install with elevated privileges" for the machine, and the users it is also set for.
    pub install_elevated_machine: Option<u32>,
    pub install_elevated_users: Vec<String>,
    /// Who below administrator level can read the files that hold the machine's password
    /// hashes and secrets (the SAM, SYSTEM and SECURITY registry files), by file.
    pub hive_readers: Vec<(String, Vec<String>)>,
    /// The account whose password is stored in plain text for automatic sign-in (Winlogon's
    /// DefaultPassword value is there and not empty). The password itself is never read out.
    pub autologon_user: Option<String>,
    /// Setup answer files left on the disk that hold a password, with who below administrator
    /// level can read each. The password is never read out.
    pub answer_files: Vec<(String, Vec<String>)>,
}

/// Whether a setup answer file (unattend.xml, sysprep.inf) still holds a password. Setup blanks
/// them with a marker when it is done; a file that was copied by hand keeps them.
pub fn answer_file_has_password(text: &str) -> bool {
    let t = text.to_lowercase();
    // unattend.xml: <Password> or <AdministratorPassword> with a <Value>.
    let mut rest = t.as_str();
    while let Some(i) = rest.find("<value>") {
        // The element the value sits in: the last tag opened before it.
        let parent = rest[..i].rfind('<').map_or("", |j| &rest[j..i]);
        let after = &rest[i + 7..];
        let value = after.split("</value>").next().unwrap_or("").trim();
        if parent.contains("password") && !value.is_empty() && !value.contains("*sensitive*data*deleted*") {
            return true;
        }
        rest = after;
    }
    // sysprep.inf: AdminPassword=...
    t.lines().any(|l| {
        let l = l.trim();
        l.strip_prefix("adminpassword").map(|v| v.trim_start().trim_start_matches('=').trim().trim_matches('"')).is_some_and(|v| !v.is_empty() && v != "*")
    })
}

/// Audit subcategory "Filtering Platform Connection": the id is the one `security_posture` asks auditpol for.
pub const AUDIT_FILTERING_CONNECTION: &str = "0cce9226-69ae-11d9-bed3-505054503030";
/// Audit subcategory "Logon".
pub const AUDIT_LOGON: &str = "0cce9215-69ae-11d9-bed3-505054503030";

/// Parses one stored firewall rule: "v2.31|Action=Allow|Active=TRUE|Dir=In|Profile=Public|App=...|Name=...|".
/// Returns it only if it is an active inbound allow rule for a program file. `expand` fills in
/// %VARIABLES% in the program path; `exists` says whether a path is there (None: cannot tell).
pub fn parse_rule(id: &str, text: &str, expand: &dyn Fn(&str) -> String, exists: &dyn Fn(&str) -> Option<bool>) -> Option<Rule> {
    let (mut action, mut active, mut dir, mut app, mut name, mut profiles) = (None, None, None, None, None, Vec::new());
    for part in text.split('|') {
        let Some((k, v)) = part.split_once('=') else { continue };
        // As in security_posture: the first value of a repeated field counts, except Profile, which may repeat.
        match k {
            "Profile" => profiles.push(v.to_string()),
            "Action" if action.is_none() => action = Some(v),
            "Active" if active.is_none() => active = Some(v),
            "Dir" if dir.is_none() => dir = Some(v),
            "App" if app.is_none() => app = Some(v),
            "Name" if name.is_none() => name = Some(v),
            _ => {}
        }
    }
    if dir != Some("In") || action != Some("Allow") || active != Some("TRUE") {
        return None;
    }
    // "System" stands for Windows itself, not for a file: only a path is a program that can be replaced.
    let app = expand(app.filter(|a| a.contains('\\'))?);
    Some(Rule { id: id.to_string(), name: name.unwrap_or("").to_string(), profiles, app_exists: exists(&app), app })
}

/// Fills in %NAME% from `lookup`; a variable it does not know is left as it is.
pub fn expand(s: &str, lookup: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                match lookup(&after[..end]).filter(|_| end > 0) {
                    Some(v) => out.push_str(&v),
                    None => out.push_str(&rest[start..start + end + 2]),
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// The folders security_posture counts as places user programs can write to.
fn in_user_folder(app: &str) -> bool {
    let a = app.to_lowercase();
    a.contains("\\users\\") || a.contains("\\temp\\") || a.contains("\\programdata\\")
}

fn rule_line(r: &Rule) -> String {
    let name = if !r.name.is_empty() && !r.name.starts_with('@') { &r.name } else { &r.id };
    format!("{name} | {} | {}", if r.profiles.is_empty() { "all profiles".to_string() } else { r.profiles.join(",") }, r.app)
}

fn finding(id: &'static str, severity: Severity, title: impl Into<String>, evidence: impl Into<String>, why: &'static str, fix: &'static str, attack: &'static str, shared: &'static str) -> Finding {
    Finding { id, severity, title: title.into(), evidence: evidence.into(), why, fix, attack, section: "hardening", shared }
}

fn shown(v: Option<u32>) -> String {
    v.map_or("not set".into(), |n| n.to_string())
}

/// The ways up that settings give.
pub fn escalations(f: &Facts) -> Vec<Step> {
    let mut out = Vec::new();
    let everyone = || vec!["BUILTIN\\Users (S-1-5-32-545)".to_string()];
    if f.install_elevated_machine == Some(1) && !f.install_elevated_users.is_empty() {
        out.push(Step {
            who: f.install_elevated_users.clone(),
            becomes: "SYSTEM".into(),
            via: "installer packages run with full rights for these users",
            object: "AlwaysInstallElevated (machine and user policy both set)".into(),
            when: "at once",
        });
    }
    if f.point_and_print_admins_only == Some(0) || f.point_and_print_no_warning == Some(1) {
        out.push(Step { who: everyone(), becomes: "SYSTEM".into(), via: "any user may install a printer driver", object: "Point and Print policy".into(), when: "at once" });
    }
    let admins = || vec!["BUILTIN\\Administrators (S-1-5-32-544)".to_string()];
    if f.enable_lua == Some(0) {
        out.push(Step { who: admins(), becomes: "an administrator with full rights, and through that SYSTEM".into(), via: "User Account Control is off", object: "EnableLUA=0".into(), when: "at once" });
    } else if f.consent_admin == Some(0) {
        out.push(Step { who: admins(), becomes: "an administrator with full rights, and through that SYSTEM".into(), via: "administrators are elevated without being asked", object: "ConsentPromptBehaviorAdmin=0".into(), when: "at once" });
    }
    if let Some(user) = &f.autologon_user {
        // Every user can read the Winlogon key.
        out.push(Step { who: everyone(), becomes: user.clone(), via: "a password is stored for automatic sign-in", object: r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon: DefaultPassword".into(), when: "at once" });
    }
    for (file, who) in f.answer_files.iter().filter(|(_, who)| !who.is_empty()) {
        out.push(Step { who: who.clone(), becomes: "the account whose password the file holds (often the local administrator)".into(), via: "a setup answer file holds a password", object: file.clone(), when: "at once" });
    }
    for (file, who) in f.hive_readers.iter().filter(|(_, who)| !who.is_empty()) {
        out.push(Step { who: who.clone(), becomes: "any local account, by its password hash".into(), via: "the password database files can be read", object: file.clone(), when: "at once" });
    }
    out
}

/// `now` is seconds since 1970.
pub fn judge(f: &Facts, now: u64) -> Vec<Finding> {
    let mut out = Vec::new();
    let running = |name: &str| f.services.iter().any(|s| s.name == name && s.state == "running");

    // --- shared with security_posture: same rating, same title ---
    if f.enable_lua == Some(0) {
        out.push(finding(
            "HF-HARD-UAC-OFF",
            Severity::High,
            "User Account Control is off",
            "EnableLUA=0",
            "Every program an administrator starts runs with full administrator rights, without a prompt and without the user knowing.",
            "Set EnableLUA to 1 and restart.",
            "T1548.002",
            "uac",
        ));
    }
    let off: Vec<&str> = f.profiles.iter().filter(|p| p.enabled == Some(0)).map(|p| p.name).collect();
    if !off.is_empty() {
        out.push(finding(
            "HF-HARD-FIREWALL-OFF",
            Severity::High,
            "Windows Firewall is off",
            format!("off for: {}", off.join(", ")),
            "On a network of that kind every listening service on the box can be reached by every other machine.",
            "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True",
            "T1562.004",
            "firewall_profiles",
        ));
    }
    if let Some(rules) = &f.rules {
        let (mut stale, mut live): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
        for r in rules.iter().filter(|r| in_user_folder(&r.app)) {
            match r.app_exists {
                Some(true) => live.push(rule_line(r)),
                Some(false) => stale.push(rule_line(r)),
                None => {} // could not look: neither claimed
            }
        }
        for v in [&mut stale, &mut live] {
            v.sort();
            v.dedup();
        }
        let first = |v: &[String]| v.iter().take(12).cloned().collect::<Vec<_>>().join("; ");
        if !stale.is_empty() {
            out.push(finding(
                "HF-HARD-FIREWALL-STALE-RULES",
                Severity::Medium,
                format!("{} inbound allow rule(s) for a program that no longer exists, in a folder user programs can write to", stale.len()),
                first(&stale),
                "The rule still opens the firewall for whatever file is at that path. Any program the user runs can put one there.",
                "Delete these rules: any program run by the user can put a file at that path and be reachable from the network.",
                "T1562.004",
                "firewall_stale_rules",
            ));
        }
        if !live.is_empty() {
            out.push(finding(
                "HF-HARD-FIREWALL-USER-FOLDER-RULES",
                Severity::Low,
                format!("{} inbound allow rule(s) for programs in user-writable folders", live.len()),
                first(&live),
                "A program the user can replace is allowed to accept connections from the network.",
                "Check that each program is wanted and should accept connections on the listed network profiles.",
                "",
                "firewall_user_folder_rules",
            ));
        }
    }
    if f.secure_boot == Some(0) {
        out.push(finding(
            "HF-HARD-SECURE-BOOT-OFF",
            Severity::Medium,
            "Secure Boot is off",
            "UEFISecureBootEnabled=0",
            "Nothing checks what starts before Windows, so a boot-level implant survives reinstalling Windows and hides from everything that runs inside it.",
            "Enable Secure Boot in UEFI setup. With BitLocker on: save the recovery key and suspend BitLocker for one restart first.",
            "T1542",
            "secure_boot",
        ));
    }
    // What is running, where Windows could be asked; the configured value otherwise.
    let hvci_off = match &f.vbs_running {
        Some(services) => (!services.contains(&2)).then(|| format!("SecurityServicesRunning={}", services.iter().map(|s| s.to_string()).collect::<Vec<_>>().join(","))),
        None => (f.memory_integrity_enabled != Some(1)).then(|| format!("configured value Enabled={} (the setting was read, not the running state)", shown(f.memory_integrity_enabled))),
    };
    if let Some(evidence) = hvci_off {
        out.push(finding(
            "HF-HARD-MEMORY-INTEGRITY-OFF",
            Severity::Low,
            "Memory integrity (HVCI) is not running",
            evidence,
            "Without it a malicious or vulnerable driver can change the Windows kernel's code.",
            "Turn on Memory integrity in Windows Security > Device security > Core isolation.",
            "",
            "memory_integrity",
        ));
    }
    if running("RemoteRegistry") {
        out.push(finding(
            "HF-HARD-REMOTE-REGISTRY",
            Severity::Medium,
            "The Remote Registry service is running",
            "RemoteRegistry=Running",
            "The registry can be read, and with the right account changed, from the network; attack tools use it to list sessions and pull secrets.",
            "Stop and disable it unless a management tool needs it.",
            "T1112",
            "remote_registry",
        ));
    }
    if let Some(bytes) = f.security_log_max_bytes {
        let mb = (bytes as f64 / 1_048_576.0).round() as u64;
        if mb < 64 {
            out.push(finding(
                "HF-HARD-SECURITY-LOG-SMALL",
                Severity::Low,
                "The Security log is small",
                format!("max {mb} MB"),
                "A busy machine overwrites it within hours or days, so sign-ins and changes cannot be traced back after an incident.",
                "wevtutil sl Security /ms:536870912",
                "",
                "security_log_size",
            ));
        }
    }
    if f.script_block_logging != Some(1) {
        out.push(finding(
            "HF-HARD-PS-SCRIPT-LOGGING-OFF",
            Severity::Low,
            "PowerShell script block logging is off",
            "EnableScriptBlockLogging not set",
            "After an incident there is no record of what PowerShell actually ran.",
            "Enable it by policy to see what scripts ran after an incident.",
            "",
            "powershell_script_logging",
        ));
    }

    // Earlier states of the drives (shadow copies): what "previous versions" and System Restore
    // go back to, and what ransomware deletes first.
    if f.shadow_copies.as_ref().is_some_and(|s| s.is_empty()) {
        out.push(finding(
            "HF-HARD-NO-SHADOW-COPIES",
            Severity::Info,
            "No earlier state of any drive is kept (no shadow copies)",
            "Windows lists no shadow copy",
            "Shadow copies are what System Restore and a file's \"previous versions\" go back to. With none, a file that is encrypted, overwritten or deleted can only come back from a backup kept elsewhere. System protection is off on many new installations, so none is common; it is also what a machine looks like after ransomware has run its first step, which is to delete them. The events section says whether a backup was deleted or a log cleared in the look-back window.",
            "If this machine has no other backup, turn system protection on for the system drive (System Properties > System Protection), or better, back it up to somewhere it cannot write to.",
            "T1490",
            "",
        ));
    }
    if let Some(vols) = &f.volumes {
        let os = vols.iter().find(|v| v.kind == Some(0)).or_else(|| vols.iter().find(|v| v.drive.eq_ignore_ascii_case(&f.system_drive)));
        if os.is_none_or(|v| v.protection != Some(1)) {
            out.push(finding(
                "HF-HARD-BITLOCKER-SYSTEM-DRIVE",
                Severity::High,
                "The system drive is not protected by BitLocker",
                match os {
                    Some(v) => format!("{} status={} protection={}", v.drive, conversion_name(v.conversion), protection_name(v.protection)),
                    None => format!("{} is not a volume BitLocker lists", f.system_drive),
                },
                "Whoever has the machine or its disk in their hands can read everything on it, and can change Windows itself (replace a system file, add an account) without signing in.",
                "Turn on BitLocker (or resume it if it is suspended) and save the recovery key.",
                "T1006",
                "bitlocker_system_drive",
            ));
        }
        let open: Vec<&str> = vols.iter().filter(|v| !os.is_some_and(|o| std::ptr::eq(o, *v)) && v.kind != Some(0) && v.conversion == Some(0)).map(|v| v.drive.as_str()).collect();
        if !open.is_empty() {
            out.push(finding(
                "HF-HARD-BITLOCKER-DATA-DRIVES",
                Severity::Low,
                "Data drive(s) not encrypted",
                open.join(", "),
                "What is stored there can be read by whoever takes the disk.",
                "Encrypt them if they hold anything private.",
                "",
                "bitlocker_data_drives",
            ));
        }
    }
    if let Some((id, when)) = &f.last_update {
        let age = now.saturating_sub(*when) / 86_400;
        if age > 45 {
            out.push(finding(
                "HF-HARD-UPDATES-OLD",
                Severity::Medium,
                "No Windows update installed for more than 45 days",
                format!("newest: {id}, {age} days ago"),
                "Holes fixed since then are still open here, and the fixes tell attackers where they are.",
                "Run Windows Update.",
                "T1190",
                "updates",
            ));
        }
    }
    if let Some(audit) = &f.audit {
        if audit.iter().any(|a| a.guid == AUDIT_FILTERING_CONNECTION && a.success) {
            out.push(finding(
                "HF-HARD-AUDIT-CONNECTION-NOISE",
                Severity::Medium,
                "Every allowed network connection is written to the Security log, which pushes real events out",
                "Filtering Platform Connection: Success auditing on",
                "The log fills with connection records within hours, so the sign-ins and changes an investigation needs are gone.",
                "auditpol /set /subcategory:\"Filtering Platform Connection\" /success:disable",
                "",
                "audit_connection_noise",
            ));
        }
    }

    // --- HuntFacts' own ---
    if f.install_elevated_machine == Some(1) && !f.install_elevated_users.is_empty() {
        out.push(finding(
            "HF-HARD-INSTALL-ELEVATED",
            Severity::High,
            "Any installer package is run with full rights",
            format!("AlwaysInstallElevated=1 for the machine and for: {}", f.install_elevated_users.join(", ")),
            "With the policy set in both places, Windows Installer runs every .msi package as SYSTEM, whoever starts it. A user builds a package that does what they like.",
            "Remove both policy values.",
            "T1548.002",
            "",
        ));
    }
    if let Some(user) = &f.autologon_user {
        out.push(finding(
            "HF-HARD-AUTOLOGON-PASSWORD",
            Severity::High,
            "A password is stored in plain text for automatic sign-in",
            format!("Winlogon DefaultPassword is set, for account {user}"),
            "Every user of the machine can read that registry value, and with it sign in as the account. If the same password is used elsewhere, it works there too.",
            "Delete the DefaultPassword value, set AutoAdminLogon to 0 and change the account's password. Where automatic sign-in is needed, set it with Sysinternals Autologon, which stores the password protected.",
            "T1552.002",
            "",
        ));
    }
    if !f.answer_files.is_empty() {
        let open = f.answer_files.iter().any(|(_, who)| !who.is_empty());
        out.push(finding(
            "HF-HARD-ANSWER-FILE-PASSWORD",
            if open { Severity::High } else { Severity::Medium },
            "Setup answer file(s) left on the disk still hold a password",
            f.answer_files.iter().map(|(file, who)| if who.is_empty() { format!("{file} (administrators only)") } else { format!("{file} (readable by {})", who.join(", ")) }).collect::<Vec<_>>().join(" | "),
            "The file was used to install Windows unattended and holds an account's password, in plain text or lightly encoded. It is often the local administrator's, and often the same on every machine installed that way.",
            "Delete the file and change the password it held, on every machine installed from the same file.",
            "T1552.001",
            "",
        ));
    }
    let hives: Vec<String> = f.hive_readers.iter().filter(|(_, who)| !who.is_empty()).map(|(file, who)| format!("{file} (readable by {})", who.join(", "))).collect();
    if !hives.is_empty() {
        out.push(finding(
            "HF-HARD-PASSWORD-FILES-READABLE",
            Severity::High,
            "The files holding the machine's password hashes can be read without administrator rights",
            hives.join("; "),
            "From these files come the password hashes of every local account and the machine's stored secrets. With a hash one can sign in as that account, here and wherever the same password is used.",
            "Restore the files' permissions (icacls %windir%\\system32\\config\\*.* /inheritance:e), delete old restore points and shadow copies made while they were open, and change the local passwords.",
            "T1003.002",
            "",
        ));
    }
    if let Some(audit) = &f.audit {
        if let Some(logon) = audit.iter().find(|a| a.guid == AUDIT_LOGON).filter(|a| !a.success) {
            out.push(finding(
                "HF-HARD-AUDIT-LOGON-OFF",
                Severity::Low,
                "Successful sign-ins are not written to the Security log",
                format!("{}: success auditing off", logon.name),
                "After an incident there is no record of who signed in, from where and when.",
                "auditpol /set /subcategory:\"Logon\" /success:enable /failure:enable",
                "",
                "",
            ));
        }
    }
    let keyed: Vec<String> = f.roots.iter().filter(|r| r.key_on_machine).map(|r| format!("{} ({}, {} store)", r.subject, r.sha1, r.store)).collect();
    if !keyed.is_empty() {
        out.push(finding(
            "HF-HARD-ROOT-KEY-ON-MACHINE",
            Severity::Medium,
            "A trusted root certificate has its private key on this machine",
            keyed.join("; "),
            "This machine trusts anything that certificate signs: any website, any program. Its private key is stored here, so whoever can use the key (an administrator, or malware running as one) can make certificates and signatures this machine accepts as genuine. Software that intercepts encrypted traffic, and some local tools, install roots this way.",
            "Find out what installed it. Remove the root if nothing needs it; a public certificate authority never keeps its key on a user's machine.",
            "T1553.004",
            "",
        ));
    }
    let all_macros: Vec<String> = f.macros.iter().filter(|m| m.value == 1).map(|m| format!("{} {} for {} ({})", m.app, m.version, m.user_sid, m.source)).collect();
    if !all_macros.is_empty() {
        out.push(finding(
            "HF-HARD-OFFICE-MACROS-ALL",
            Severity::Medium,
            "Office runs every macro without asking",
            all_macros.join("; "),
            "Opening a document is enough to run the code in it. Mailed documents with macros are among the most common ways in.",
            "Set macro settings back to \"disable with notification\", or allow signed macros only.",
            "T1204.002",
            "",
        ));
    }
    if f.enable_lua != Some(0) && f.consent_admin == Some(0) {
        out.push(finding(
            "HF-HARD-UAC-NO-PROMPT",
            Severity::Medium,
            "Administrators are raised to full rights without being asked",
            "ConsentPromptBehaviorAdmin=0",
            "User Account Control is on in name only: any program an administrator runs can take full rights silently.",
            "Set the UAC slider back to its default (ConsentPromptBehaviorAdmin=5).",
            "T1548.002",
            "",
        ));
    }
    if f.local_account_token_filter == Some(1) {
        out.push(finding(
            "HF-HARD-REMOTE-UAC-OFF",
            Severity::Medium,
            "Local administrator accounts keep full rights over the network",
            "LocalAccountTokenFilterPolicy=1",
            "Normally only the built-in Administrator does. With this set, the password or password hash of any local administrator account is enough to run commands on this machine remotely, and on every machine where that account has the same password.",
            "Remove the value unless a management tool depends on it, and give local administrator accounts a different password on each machine (Windows LAPS).",
            "T1550.002",
            "",
        ));
    }
    let open: Vec<&str> = f.profiles.iter().filter(|p| p.default_inbound == Some(0) && p.enabled != Some(0)).map(|p| p.name).collect();
    if !open.is_empty() {
        out.push(finding(
            "HF-HARD-FIREWALL-ALLOWS-INBOUND",
            Severity::High,
            "Windows Firewall is on but lets every inbound connection through",
            format!("default inbound action is Allow for: {}", open.join(", ")),
            "The firewall shows as on while it blocks only what a rule names: every listening service is reachable.",
            "Set-NetFirewallProfile -DefaultInboundAction Block",
            "T1562.004",
            "",
        ));
    }
    if f.use_wsus == Some(1) {
        if let Some(server) = f.wsus_server.as_ref().filter(|s| s.trim().to_lowercase().starts_with("http://")) {
            out.push(finding(
                "HF-HARD-WSUS-HTTP",
                Severity::High,
                "Windows updates are fetched from a server over unencrypted HTTP",
                format!("WUServer={server}"),
                "Anyone who can sit between this machine and that server (same network is enough) can answer in its place and have this machine install what they send, as SYSTEM.",
                "Serve WSUS over HTTPS and point the policy at the https:// address.",
                "T1557",
                "",
            ));
        }
    }
    if f.point_and_print_admins_only == Some(0) || f.point_and_print_no_warning == Some(1) {
        let mut how = Vec::new();
        if f.point_and_print_admins_only == Some(0) {
            how.push("RestrictDriverInstallationToAdministrators=0");
        }
        if f.point_and_print_no_warning == Some(1) {
            how.push("NoWarningNoElevationOnInstall=1");
        }
        out.push(finding(
            "HF-HARD-POINT-AND-PRINT",
            Severity::High,
            "Any user can install a printer driver without being asked",
            how.join("; "),
            "A printer driver runs as SYSTEM. With this set, a normal user (or a program running as one) becomes SYSTEM by pointing Windows at a print server they control (PrintNightmare).",
            "Remove the settings, or limit Point and Print to named, trusted print servers.",
            "T1068",
            "",
        ));
    }
    if running("WebClient") {
        out.push(finding(
            "HF-HARD-WEBCLIENT-RUNNING",
            Severity::Low,
            "The WebClient (WebDAV) service is running",
            "WebClient=Running",
            "It lets an attacker on the network make this machine sign in to a server of theirs over HTTP, which is the usual first step of relaying its sign-in to another machine.",
            "Stop and disable it unless WebDAV shares are used.",
            "T1187",
            "",
        ));
    }
    if running("TlntSvr") {
        out.push(finding(
            "HF-HARD-TELNET",
            Severity::Medium,
            "A Telnet server is running",
            "TlntSvr=Running",
            "Sign-ins and everything typed travel unencrypted.",
            "Stop and remove it; use SSH or Remote Desktop.",
            "T1021",
            "",
        ));
    }
    if f.smartscreen_policy == Some(0) || f.smartscreen_explorer.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("off")) {
        out.push(finding(
            "HF-HARD-SMARTSCREEN-OFF",
            Severity::Low,
            "SmartScreen is switched off for downloaded programs",
            if f.smartscreen_policy == Some(0) { "policy EnableSmartScreen=0" } else { "SmartScreenEnabled=Off" },
            "Programs downloaded from the internet start without the reputation check and warning.",
            "Turn it back on (Windows Security > App & browser control), or remove the policy.",
            "T1553.005",
            "",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy() -> Facts {
        Facts {
            enable_lua: Some(1),
            consent_admin: Some(5),
            secure_boot: Some(1),
            memory_integrity_enabled: Some(1),
            profiles: ["Domain", "Private", "Public"].iter().map(|n| Profile { name: n, enabled: Some(1), default_inbound: Some(1), source: "local" }).collect(),
            rules: Some(vec![Rule { id: "{1}".into(), name: "Core".into(), profiles: vec![], app: r"C:\Windows\System32\svchost.exe".into(), app_exists: Some(true) }]),
            services: vec![Service { name: "Spooler", state: "running", start: "automatic" }, Service { name: "RemoteRegistry", state: "stopped", start: "disabled" }],
            security_log_max_bytes: Some(512 * 1_048_576),
            script_block_logging: Some(1),
            ..Default::default()
        }
    }

    const NOW: u64 = 1_796_593_205; // 2026-12-06

    fn ids(f: &Facts) -> Vec<&'static str> {
        judge(f, NOW).into_iter().map(|x| x.id).collect()
    }

    #[test]
    fn a_hardened_pc_has_no_findings() {
        assert_eq!(ids(&healthy()), Vec::<&str>::new());
    }

    #[test]
    fn shared_checks_keep_the_shared_rating() {
        let mut f = healthy();
        f.enable_lua = Some(0);
        f.consent_admin = Some(0); // not reported on top of "UAC is off"
        (f.profiles[1].enabled, f.profiles[2].enabled) = (Some(0), Some(0));
        f.secure_boot = Some(0);
        f.memory_integrity_enabled = None;
        f.services[1].state = "running";
        f.security_log_max_bytes = Some(20_971_520); // Windows' default, 20 MB
        f.script_block_logging = None;
        f.rules = Some(vec![
            Rule { id: "{a}".into(), name: "@fw.dll,-1".into(), profiles: vec!["Public".into(), "Private".into()], app: r"C:\Users\ann\AppData\Local\Gone\x.exe".into(), app_exists: Some(false) },
            Rule { id: "{b}".into(), name: "Chat".into(), profiles: vec![], app: r"C:\ProgramData\Chat\chat.exe".into(), app_exists: Some(true) },
            Rule { id: "{c}".into(), name: "Chat".into(), profiles: vec![], app: r"C:\ProgramData\Chat\chat.exe".into(), app_exists: Some(true) },
            Rule { id: "{d}".into(), name: "Gone too".into(), profiles: vec![], app: r"C:\Program Files\Gone\y.exe".into(), app_exists: Some(false) },
        ]);
        let got = judge(&f, NOW);
        let all: Vec<_> = got.iter().map(|x| (x.id, x.severity, x.title.as_str(), x.evidence.as_str(), x.shared)).collect();
        assert_eq!(all, [
            ("HF-HARD-UAC-OFF", Severity::High, "User Account Control is off", "EnableLUA=0", "uac"),
            ("HF-HARD-FIREWALL-OFF", Severity::High, "Windows Firewall is off", "off for: Private, Public", "firewall_profiles"),
            ("HF-HARD-FIREWALL-STALE-RULES", Severity::Medium, "1 inbound allow rule(s) for a program that no longer exists, in a folder user programs can write to", r"{a} | Public,Private | C:\Users\ann\AppData\Local\Gone\x.exe", "firewall_stale_rules"),
            ("HF-HARD-FIREWALL-USER-FOLDER-RULES", Severity::Low, "1 inbound allow rule(s) for programs in user-writable folders", r"Chat | all profiles | C:\ProgramData\Chat\chat.exe", "firewall_user_folder_rules"),
            ("HF-HARD-SECURE-BOOT-OFF", Severity::Medium, "Secure Boot is off", "UEFISecureBootEnabled=0", "secure_boot"),
            ("HF-HARD-MEMORY-INTEGRITY-OFF", Severity::Low, "Memory integrity (HVCI) is not running", "configured value Enabled=not set (the setting was read, not the running state)", "memory_integrity"),
            ("HF-HARD-REMOTE-REGISTRY", Severity::Medium, "The Remote Registry service is running", "RemoteRegistry=Running", "remote_registry"),
            ("HF-HARD-SECURITY-LOG-SMALL", Severity::Low, "The Security log is small", "max 20 MB", "security_log_size"),
            ("HF-HARD-PS-SCRIPT-LOGGING-OFF", Severity::Low, "PowerShell script block logging is off", "EnableScriptBlockLogging not set", "powershell_script_logging"),
        ]);
        // A machine that does not start through UEFI, a log of exactly 64 MB, rules that could not be read: nothing claimed.
        let mut f = healthy();
        (f.secure_boot, f.security_log_max_bytes, f.rules) = (None, Some(64 * 1_048_576), None);
        assert_eq!(ids(&f), Vec::<&str>::new());
    }

    #[test]
    fn disks_updates_audit_and_macros() {
        let vol = |drive: &str, kind: u32, protection: u32, conversion: u32| Volume { drive: drive.into(), kind: Some(kind), protection: Some(protection), conversion: Some(conversion) };
        let mut f = healthy();
        f.system_drive = "C:".into();
        // Protected system drive, an encrypted data drive, a fresh update, quiet audit policy: nothing.
        f.volumes = Some(vec![vol("C:", 0, 1, 1), vol("D:", 1, 1, 1)]);
        f.vbs_running = Some(vec![1, 2]);
        f.memory_integrity_enabled = None; // what runs counts, not the stored setting
        f.last_update = Some(("KB5070000".into(), NOW - 45 * 86_400));
        f.audit = Some(vec![
            Audit { guid: AUDIT_LOGON.into(), name: "Logon".into(), success: true, failure: true },
            Audit { guid: AUDIT_FILTERING_CONNECTION.into(), name: "Filtering Platform Connection".into(), success: false, failure: true },
        ]);
        f.macros = vec![Macro { user_sid: "S-1-5-21-1-2-3-1001".into(), app: "Word".into(), version: "16.0".into(), value: 2, source: "local" }];
        assert_eq!(ids(&f), Vec::<&str>::new());

        // Suspended on C:, D: never encrypted, memory integrity not among what runs, 46 days, noisy and blind audit, all macros.
        f.volumes = Some(vec![vol("C:", 0, 0, 1), vol("D:", 1, 0, 0), vol("E:", 2, 0, 0)]);
        f.vbs_running = Some(vec![1]);
        f.memory_integrity_enabled = Some(1);
        f.last_update = Some(("KB5070000".into(), NOW - 46 * 86_400));
        (f.audit.as_mut().unwrap()[0].success, f.audit.as_mut().unwrap()[1].success) = (false, true);
        f.macros[0].value = 1;
        // Roots: listed, and only one with its private key on the machine is a finding.
        f.roots = vec![Root { store: "machine", subject: "Some Public CA".into(), sha1: "aa".repeat(20), ..Default::default() }];
        assert!(!ids(&f).contains(&"HF-HARD-ROOT-KEY-ON-MACHINE"));
        f.roots.push(Root { store: "machine", subject: "Local Proxy CA".into(), sha1: "bb".repeat(20), key_on_machine: true, ..Default::default() });
        let keyed = judge(&f, NOW).into_iter().find(|x| x.id == "HF-HARD-ROOT-KEY-ON-MACHINE").unwrap();
        assert_eq!((keyed.severity, keyed.evidence.as_str()), (Severity::Medium, "Local Proxy CA (bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb, machine store)"));
        f.roots.clear();
        let got = judge(&f, NOW);
        let all: Vec<_> = got.iter().map(|x| (x.id, x.severity, x.title.as_str(), x.evidence.as_str(), x.shared)).collect();
        assert_eq!(all, [
            ("HF-HARD-MEMORY-INTEGRITY-OFF", Severity::Low, "Memory integrity (HVCI) is not running", "SecurityServicesRunning=1", "memory_integrity"),
            ("HF-HARD-BITLOCKER-SYSTEM-DRIVE", Severity::High, "The system drive is not protected by BitLocker", "C: status=fully encrypted protection=off", "bitlocker_system_drive"),
            ("HF-HARD-BITLOCKER-DATA-DRIVES", Severity::Low, "Data drive(s) not encrypted", "D:, E:", "bitlocker_data_drives"),
            ("HF-HARD-UPDATES-OLD", Severity::Medium, "No Windows update installed for more than 45 days", "newest: KB5070000, 46 days ago", "updates"),
            ("HF-HARD-AUDIT-CONNECTION-NOISE", Severity::Medium, "Every allowed network connection is written to the Security log, which pushes real events out", "Filtering Platform Connection: Success auditing on", "audit_connection_noise"),
            ("HF-HARD-AUDIT-LOGON-OFF", Severity::Low, "Successful sign-ins are not written to the Security log", "Logon: success auditing off", ""),
            ("HF-HARD-OFFICE-MACROS-ALL", Severity::Medium, "Office runs every macro without asking", "Word 16.0 for S-1-5-21-1-2-3-1001 (local)", ""),
        ]);
        // Settings that are ways up by themselves.
        let mut g = healthy();
        assert!(escalations(&g).is_empty());
        (g.install_elevated_machine, g.install_elevated_users) = (Some(1), vec!["S-1-5-21-1-2-3-1001".into()]);
        g.point_and_print_no_warning = Some(1);
        g.hive_readers = vec![(r"C:\Windows\System32\config\SAM".into(), vec!["BUILTIN\\Users (S-1-5-32-545)".into()]), (r"C:\Windows\System32\config\SYSTEM".into(), vec![])];
        assert_eq!(escalations(&g).iter().map(|s| s.via).collect::<Vec<_>>(), ["installer packages run with full rights for these users", "any user may install a printer driver", "the password database files can be read"]);
        // Stored passwords and the elevation prompt.
        let mut h = healthy();
        h.consent_admin = Some(0);
        h.autologon_user = Some("kiosk".into());
        h.answer_files = vec![(r"C:\Windows\Panther\Unattend.xml".into(), vec!["BUILTIN\\Users (S-1-5-32-545)".into()]), (r"C:\unattend.xml".into(), vec![])];
        assert_eq!(escalations(&h).iter().map(|s| s.via).collect::<Vec<_>>(), ["administrators are elevated without being asked", "a password is stored for automatic sign-in", "a setup answer file holds a password"]);
        let found = ids(&h);
        assert!(found.contains(&"HF-HARD-AUTOLOGON-PASSWORD") && found.contains(&"HF-HARD-ANSWER-FILE-PASSWORD"), "{found:?}");
        assert!(answer_file_has_password("<UserAccounts><AdministratorPassword>\n  <Value>UABhAHMAcwB3AG8AcgBkAA==</Value><PlainText>false</PlainText></AdministratorPassword></UserAccounts>"));
        assert!(!answer_file_has_password("<AdministratorPassword><Value>*SENSITIVE*DATA*DELETED*</Value></AdministratorPassword>"));
        assert!(!answer_file_has_password("<Password><Value></Value></Password><Other><Value>x</Value></Other>"));
        assert!(answer_file_has_password("[GuiUnattended]\nAdminPassword=\"secret\"\n") && !answer_file_has_password("AdminPassword=*\n"));
        let found = ids(&g);
        assert!(found.contains(&"HF-HARD-INSTALL-ELEVATED") && found.contains(&"HF-HARD-PASSWORD-FILES-READABLE") && found.contains(&"HF-HARD-POINT-AND-PRINT"), "{found:?}");
        // The machine half alone does nothing: both must be set.
        g.install_elevated_users.clear();
        assert!(!ids(&g).contains(&"HF-HARD-INSTALL-ELEVATED"));
        // BitLocker could be asked and does not list the system drive at all: not protected.
        f.volumes = Some(vec![]);
        assert!(judge(&f, NOW).iter().any(|x| x.id == "HF-HARD-BITLOCKER-SYSTEM-DRIVE" && x.evidence == "C: is not a volume BitLocker lists"));
        // Could not be asked: nothing claimed about disks.
        f.volumes = None;
        assert!(!ids(&f).iter().any(|i| i.contains("BITLOCKER")));
    }

    #[test]
    fn update_dates() {
        assert_eq!(parse_installed_on("1/1/1970"), Some(0));
        assert_eq!(parse_installed_on("12/6/2026"), Some(1_796_515_200));
        assert_eq!(parse_installed_on(" 20261206 "), Some(1_796_515_200));
        assert_eq!(parse_installed_on("2/29/2024"), Some(1_709_164_800));
        assert_eq!(parse_installed_on("01dd6a6f1a2b3c4d").map(|t| t / 86_400 > 20_000), Some(true));
        for bad in ["", "13/1/2026", "yesterday", "1/2", "2026-12-06"] {
            assert_eq!(parse_installed_on(bad), None, "{bad}");
        }
    }

    #[test]
    fn own_checks() {
        let mut f = healthy();
        f.consent_admin = Some(0);
        f.local_account_token_filter = Some(1);
        f.profiles[2].default_inbound = Some(0);
        (f.use_wsus, f.wsus_server) = (Some(1), Some("HTTP://wsus.corp.example:8530".into()));
        f.point_and_print_admins_only = Some(0);
        f.services.push(Service { name: "WebClient", state: "running", start: "manual" });
        f.services.push(Service { name: "TlntSvr", state: "running", start: "automatic" });
        f.smartscreen_explorer = Some("Off".into());
        assert_eq!(ids(&f), [
            "HF-HARD-UAC-NO-PROMPT",
            "HF-HARD-REMOTE-UAC-OFF",
            "HF-HARD-FIREWALL-ALLOWS-INBOUND",
            "HF-HARD-WSUS-HTTP",
            "HF-HARD-POINT-AND-PRINT",
            "HF-HARD-WEBCLIENT-RUNNING",
            "HF-HARD-TELNET",
            "HF-HARD-SMARTSCREEN-OFF",
        ]);
        // WSUS over HTTPS, or an HTTP address that is not in use: fine.
        let mut f = healthy();
        (f.use_wsus, f.wsus_server) = (Some(1), Some("https://wsus.corp.example:8531".into()));
        assert_eq!(ids(&f), Vec::<&str>::new());
        (f.use_wsus, f.wsus_server) = (Some(0), Some("http://old".into()));
        assert_eq!(ids(&f), Vec::<&str>::new());
    }

    #[test]
    fn firewall_rules_are_read_as_stored() {
        let vars = |n: &str| match n.to_lowercase().as_str() {
            "systemroot" => Some(r"C:\Windows".to_string()),
            "localappdata" => Some(r"C:\Users\ann\AppData\Local".to_string()),
            _ => None,
        };
        let ex = |s: &str| expand(s, &vars);
        assert_eq!(ex(r"%SystemRoot%\system32\svchost.exe"), r"C:\Windows\system32\svchost.exe");
        assert_eq!(ex(r"%LOCALAPPDATA%\x\%nope%\y.exe"), r"C:\Users\ann\AppData\Local\x\%nope%\y.exe");
        assert_eq!(ex("100% done"), "100% done");
        assert_eq!(ex("a%%b"), "a%%b");

        let exists = |p: &str| if p.contains("locked") { None } else { Some(p.ends_with("svchost.exe")) };
        let r = parse_rule("{x}", r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Domain|Profile=Private|LPort=3389|App=%SystemRoot%\system32\svchost.exe|Svc=termservice|Name=@FirewallAPI.dll,-28775|", &ex, &exists).unwrap();
        assert_eq!((r.app.as_str(), r.app_exists, r.profiles.join(","), r.name.as_str()), (r"C:\Windows\system32\svchost.exe", Some(true), "Domain,Private".to_string(), "@FirewallAPI.dll,-28775"));
        // Outbound, blocking, switched off, or without a program: not what is looked for.
        for text in [
            r"v2.31|Action=Allow|Active=TRUE|Dir=Out|App=C:\x.exe|",
            r"v2.31|Action=Block|Active=TRUE|Dir=In|App=C:\x.exe|",
            r"v2.31|Action=Allow|Active=FALSE|Dir=In|App=C:\x.exe|",
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|LPort=445|Name=SMB|",
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=445|App=System|Name=@FirewallAPI.dll,-28511|",
        ] {
            assert!(parse_rule("{y}", text, &ex, &exists).is_none(), "{text}");
        }
        let gone = parse_rule("{z}", r"v2.31|Action=Allow|Active=TRUE|Dir=In|App=%LOCALAPPDATA%\Gone\g.exe|Name=G|", &ex, &exists).unwrap();
        assert!(gone.app_exists == Some(false) && in_user_folder(&gone.app) && rule_line(&gone) == r"G | all profiles | C:\Users\ann\AppData\Local\Gone\g.exe");
        // A program in a folder this run may not look into: unknown, and no finding is built on it.
        let locked = parse_rule("{l}", r"v2.31|Action=Allow|Active=TRUE|Dir=In|App=C:\Users\bob\locked\l.exe|Name=L|", &ex, &exists).unwrap();
        assert_eq!(locked.app_exists, None);
        let mut f = healthy();
        f.rules = Some(vec![locked]);
        assert_eq!(ids(&f), Vec::<&str>::new());
    }

    #[test]
    fn shadow_copies_and_wmi_times() {
        // A time as WMI gives it: local time, then how many minutes local time is ahead of UTC.
        assert_eq!(cim_time("20261210123456.000000-480").map(crate::clock::iso), Some("2026-12-10T20:34:56Z".to_string()));
        assert_eq!(cim_time("20260701080000.123456+120").map(crate::clock::iso), Some("2026-07-01T06:00:00Z".to_string()));
        assert_eq!(cim_time("20260701080000.000000+000").map(crate::clock::iso), Some("2026-07-01T08:00:00Z".to_string()));
        assert_eq!((cim_time(""), cim_time("not a time at all, only text"), cim_time("2026")), (None, None, None));
        // None kept, when it could be asked: said. Some kept, or not asked: nothing said.
        let ids = |s: Option<Vec<u64>>| judge(&Facts { shadow_copies: s, ..healthy() }, 1_800_000_000).iter().filter(|x| x.id == "HF-HARD-NO-SHADOW-COPIES").map(|x| (x.severity, x.attack)).collect::<Vec<_>>();
        assert_eq!(ids(Some(vec![])), [(Severity::Info, "T1490")]);
        assert_eq!((ids(Some(vec![1_799_000_000])), ids(None)), (vec![], vec![]));
    }
}
