//! Phase 2 hardening facts from Windows: registry values and service states. Read only.
//! Where Group Policy can set a value, the policy key is read first, as Windows does.

use std::path::Path;

use super::reg::{Key, Root, View};
use super::{audit, certs, defend::number, svc, wmi};
use crate::harden::{expand, parse_installed_on, parse_rule, Facts, Macro, Profile, Rule, Service, Tpm, Volume};

fn key(path: &str) -> Option<Key> {
    Key::open(Root::Machine, path, View::Native64).ok().flatten()
}

fn num(path: &str, name: &str) -> Option<u32> {
    key(path)?.value(name).ok().flatten().as_ref().and_then(number)
}

fn text(path: &str, name: &str) -> Option<String> {
    key(path)?.string(name)
}

/// Services that widen the attack surface or matter for what the report says; only installed ones are listed.
const SERVICES: &[&str] = &["Spooler", "WebClient", "RemoteRegistry", "TlntSvr", "W3SVC", "sshd", "WinRM", "LxssManager", "vmms", "Sysmon", "Sysmon64"];

pub(crate) fn profiles() -> Vec<Profile> {
    let local = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
    let policy = r"SOFTWARE\Policies\Microsoft\WindowsFirewall";
    [("Domain", "DomainProfile"), ("Private", "StandardProfile"), ("Public", "PublicProfile")]
        .iter()
        .map(|&(name, k)| {
            let from = |v: &str| num(&format!("{policy}\\{k}"), v).map(|n| (n, "policy")).or_else(|| num(&format!("{local}\\{k}"), v).map(|n| (n, "local")));
            let enabled = from("EnableFirewall");
            Profile { name, enabled: enabled.map(|e| e.0), default_inbound: from("DefaultInboundAction").map(|e| e.0), source: enabled.map_or("", |e| e.1) }
        })
        .collect()
}

fn rules(errors: &mut Vec<String>) -> Option<Vec<Rule>> {
    let path = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    let values = match Key::open(Root::Machine, path, View::Native64) {
        Ok(Some(k)) => k.values(),
        Ok(None) => return Some(Vec::new()),
        Err(e) => Err(e),
    };
    match values {
        Ok(v) => {
            let fill = |s: &str| expand(s, &|name| std::env::var(name).ok());
            // "Not there" only when Windows says so; a folder this run may not look into is "cannot tell".
            let there = |p: &str| Path::new(p).try_exists().ok();
            Some(v.iter().filter_map(|(id, val)| parse_rule(id, val.as_str()?, &fill, &there)).collect())
        }
        Err(e) => {
            errors.push(format!("firewall rules: {e}"));
            None
        }
    }
}

fn u(v: &wmi::Val) -> Option<u32> {
    v.int().and_then(|n| u32::try_from(n).ok())
}

/// Without administrator rights Windows refuses the BitLocker and TPM questions, and takes five
/// seconds over each refusal (measured on Windows 11, with PowerShell as well): not asked then.
fn may_ask(what: &str, errors: &mut Vec<String>) -> bool {
    let elevated = super::sys::elevated() == Ok(true);
    if !elevated {
        errors.push(format!("{what}: not asked, it needs administrator"));
    }
    elevated
}

/// BitLocker's view of every volume. Needs administrator.
fn volumes(errors: &mut Vec<String>) -> Option<Vec<Volume>> {
    if !may_ask("BitLocker", errors) {
        return None;
    }
    match wmi::query(r"root\CIMV2\Security\MicrosoftVolumeEncryption", "SELECT DriveLetter, VolumeType, ProtectionStatus, ConversionStatus FROM Win32_EncryptableVolume", &["DriveLetter", "VolumeType", "ProtectionStatus", "ConversionStatus"]) {
        Ok(rows) => {
            let mut v: Vec<Volume> = rows.iter().map(|r| Volume { drive: r[0].text().unwrap_or_else(|| "(no drive letter)".into()), kind: u(&r[1]), protection: u(&r[2]), conversion: u(&r[3]) }).collect();
            v.sort_by(|a, b| a.drive.cmp(&b.drive));
            Some(v)
        }
        Err(e) => {
            errors.push(format!("BitLocker: {e}"));
            None
        }
    }
}

/// When each shadow copy was made. Needs administrator.
fn shadow_copies(errors: &mut Vec<String>) -> Option<Vec<u64>> {
    if !may_ask("shadow copies", errors) {
        return None;
    }
    match wmi::query(r"root\CIMV2", "SELECT ID, InstallDate FROM Win32_ShadowCopy", &["ID", "InstallDate"]) {
        Ok(rows) => {
            let mut made: Vec<u64> = rows.iter().map(|r| r[1].text().and_then(|t| crate::harden::cim_time(&t)).unwrap_or(0)).collect();
            made.sort();
            Some(made)
        }
        Err(e) => {
            errors.push(format!("shadow copies: {e}"));
            None
        }
    }
}

fn tpm(errors: &mut Vec<String>) -> Option<Option<Tpm>> {
    if !may_ask("TPM", errors) {
        return None;
    }
    match wmi::query(r"root\CIMV2\Security\MicrosoftTpm", "SELECT IsEnabled_InitialValue, IsActivated_InitialValue, SpecVersion FROM Win32_Tpm", &["IsEnabled_InitialValue", "IsActivated_InitialValue", "SpecVersion"]) {
        Ok(rows) => Some(rows.first().map(|r| Tpm { enabled: r[0].flag(), activated: r[1].flag(), spec: r[2].text().unwrap_or_default() })),
        Err(e) => {
            errors.push(format!("TPM: {e}"));
            None
        }
    }
}

/// What virtualization-based security is running now.
fn vbs_running(errors: &mut Vec<String>) -> Option<Vec<i64>> {
    match wmi::query(r"root\Microsoft\Windows\DeviceGuard", "SELECT SecurityServicesRunning FROM Win32_DeviceGuard", &["SecurityServicesRunning"]) {
        // An empty list comes back as "no value": nothing is running.
        Ok(rows) => rows.first().map(|r| r[0].ints().unwrap_or_default()),
        Err(e) => {
            errors.push(format!("virtualization-based security: {e}"));
            None
        }
    }
}

/// The newest installed update with a date, and how many updates Windows lists.
fn updates(errors: &mut Vec<String>) -> (Option<(String, u64)>, Option<u32>) {
    match wmi::query(r"root\CIMV2", "SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering", &["HotFixID", "InstalledOn"]) {
        Ok(rows) => {
            let newest = rows.iter().filter_map(|r| Some((r[0].text()?, parse_installed_on(&r[1].text()?)?))).max_by_key(|(id, when)| (*when, id.clone()));
            (newest, Some(rows.len() as u32))
        }
        Err(e) => {
            errors.push(format!("installed updates: {e}"));
            (None, None)
        }
    }
}

/// Office macro settings of the users whose registry is loaded (signed in, or running something).
fn macros() -> Vec<Macro> {
    let mut out = Vec::new();
    let Ok(Some(users)) = Key::open(Root::Users, "", View::Native64) else { return out };
    for sid in users.subkeys().unwrap_or_default().into_iter().filter(|s| (s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-")) && !s.ends_with("_Classes")) {
        for (base, source) in [(r"Software\Policies\Microsoft\Office", "policy"), (r"Software\Microsoft\Office", "local")] {
            for version in ["16.0", "15.0", "14.0"] {
                for app in ["Word", "Excel", "PowerPoint", "Access", "Publisher", "Visio"] {
                    let path = format!(r"{sid}\{base}\{version}\{app}\Security");
                    if let Some(value) = Key::open(Root::Users, &path, View::Native64).ok().flatten().and_then(|k| k.value("VBAWarnings").ok().flatten()).as_ref().and_then(number) {
                        out.push(Macro { user_sid: sid.clone(), app: app.to_string(), version: version.to_string(), value, source });
                    }
                }
            }
        }
    }
    out
}

/// The users (of those whose registry is loaded) for whom "always install elevated" is set.
fn install_elevated_users() -> Vec<String> {
    let Ok(Some(users)) = Key::open(Root::Users, "", View::Native64) else { return Vec::new() };
    users
        .subkeys()
        .unwrap_or_default()
        .into_iter()
        .filter(|s| !s.ends_with("_Classes"))
        .filter(|sid| Key::open(Root::Users, &format!(r"{sid}\Software\Policies\Microsoft\Windows\Installer"), View::Native64).ok().flatten().and_then(|k| k.value("AlwaysInstallElevated").ok().flatten()).as_ref().and_then(number) == Some(1))
        .map(|sid| super::acl::display(&sid))
        .collect()
}

/// Who below administrator level can read the registry files that hold the password hashes.
/// A file whose permissions cannot be read (as without administrator rights) is left out.
fn hive_readers() -> Vec<(String, Vec<String>)> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    ["SAM", "SYSTEM", "SECURITY"]
        .iter()
        .filter_map(|name| {
            let path = format!(r"{root}\System32\config\{name}");
            let sec = super::acl::read(Path::new(&path)).ok()?;
            Some((path, crate::perm::readers(&sec).into_iter().map(|w| super::acl::display(&w.sid)).collect()))
        })
        .collect()
}

/// The account a plain-text password is stored for (automatic sign-in). Only whether the
/// password value is there and not empty is looked at; it is not kept.
fn autologon_user() -> Option<String> {
    let key = Key::open(Root::Machine, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", View::Native64).ok().flatten()?;
    key.string("DefaultPassword").filter(|p| !p.is_empty())?;
    Some(key.string("DefaultUserName").filter(|u| !u.is_empty()).unwrap_or_else(|| "(no user name set)".into()))
}

/// Setup answer files in the places setup leaves them, where one still holds a password.
fn answer_files() -> Vec<(String, Vec<String>)> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let mut places = vec![format!(r"{drive}\unattend.xml"), format!(r"{drive}\autounattend.xml"), format!(r"{drive}\sysprep.inf"), format!(r"{drive}\sysprep\sysprep.xml"), format!(r"{drive}\sysprep\sysprep.inf")];
    for name in ["unattend.xml", "autounattend.xml"] {
        places.push(format!(r"{root}\Panther\{name}"));
        places.push(format!(r"{root}\Panther\Unattend\{name}"));
        places.push(format!(r"{root}\System32\Sysprep\{name}"));
        places.push(format!(r"{root}\System32\Sysprep\Panther\{name}"));
    }
    places
        .into_iter()
        .filter_map(|path| {
            let p = Path::new(&path);
            // Answer files are small; anything large is not one.
            std::fs::metadata(p).ok().filter(|m| m.is_file() && m.len() < 4 * 1024 * 1024)?;
            let text = super::persist::read_text(p)?;
            if !crate::harden::answer_file_has_password(&text) {
                return None;
            }
            let readers = super::acl::read(p).map(|sec| crate::perm::readers(&sec).into_iter().map(|w| super::acl::display(&w.sid)).collect()).unwrap_or_default();
            Some((path, readers))
        })
        .collect()
}

/// The Security log's size limit. Policy holds kilobytes, the log's own setting bytes; the log's
/// own key is closed to users below administrator, which is said rather than left blank.
fn security_log_size(errors: &mut Vec<String>) -> Option<u64> {
    if let Some(kb) = num(r"SOFTWARE\Policies\Microsoft\Windows\EventLog\Security", "MaxSize") {
        return Some(u64::from(kb) * 1024);
    }
    match Key::open(Root::Machine, r"SYSTEM\CurrentControlSet\Services\EventLog\Security", View::Native64) {
        Ok(Some(k)) => k.value("MaxSize").ok().flatten().as_ref().and_then(number).map(u64::from),
        Ok(None) => None,
        Err(e) => {
            errors.push(format!("Security log size: {e} (it needs administrator)"));
            None
        }
    }
}

pub fn collect(errors: &mut Vec<String>) -> Facts {
    let system = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    let ps = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell";
    let dg_policy = r"SOFTWARE\Policies\Microsoft\Windows\DeviceGuard";
    let applocker = r"SOFTWARE\Policies\Microsoft\Windows\SrpV2";
    let (execution_policy, execution_policy_source) = match text(ps, "ExecutionPolicy") {
        Some(p) => (Some(p), "policy"),
        None => (text(r"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell", "ExecutionPolicy"), "local"),
    };
    let (last_update, updates_listed) = updates(errors);
    let audit = match audit::policy() {
        Ok(a) => Some(a),
        Err(e) => {
            errors.push(e);
            None
        }
    };
    let wdac_dir = std::env::var("SystemRoot").map(|r| format!(r"{r}\System32\CodeIntegrity\CiPolicies\Active")).unwrap_or_default();
    Facts {
        enable_lua: num(system, "EnableLUA"),
        consent_admin: num(system, "ConsentPromptBehaviorAdmin"),
        local_account_token_filter: num(system, "LocalAccountTokenFilterPolicy"),
        secure_boot: num(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled"),
        // Policy: 1 or 2 turn it on (2 without the UEFI lock), 0 turns it off.
        memory_integrity_enabled: num(dg_policy, "HypervisorEnforcedCodeIntegrity")
            .map(|v| u32::from(v == 1 || v == 2))
            .or_else(|| num(r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled")),
        credential_guard: num(dg_policy, "LsaCfgFlags").or_else(|| num(r"SYSTEM\CurrentControlSet\Control\Lsa", "LsaCfgFlags")),
        profiles: profiles(),
        rules: rules(errors),
        services: SERVICES.iter().filter_map(|&name| svc::start(name).map(|start| Service { name, state: svc::state(name), start })).collect(),
        security_log_max_bytes: security_log_size(errors),
        script_block_logging: num(&format!(r"{ps}\ScriptBlockLogging"), "EnableScriptBlockLogging"),
        module_logging: num(&format!(r"{ps}\ModuleLogging"), "EnableModuleLogging"),
        transcription: num(&format!(r"{ps}\Transcription"), "EnableTranscripting"),
        command_line_in_events: num(&format!(r"{system}\Audit"), "ProcessCreationIncludeCmdLine_Enabled"),
        wsus_server: text(r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "WUServer"),
        use_wsus: num(r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "UseWUServer"),
        point_and_print_admins_only: num(r"SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint", "RestrictDriverInstallationToAdministrators"),
        point_and_print_no_warning: num(r"SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint", "NoWarningNoElevationOnInstall"),
        smartscreen_policy: num(r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen"),
        smartscreen_explorer: text(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled"),
        execution_policy,
        execution_policy_source,
        script_host_enabled: num(r"SOFTWARE\Microsoft\Windows Script Host\Settings", "Enabled"),
        applocker_rules: ["Appx", "Dll", "Exe", "Msi", "Script"].iter().map(|c| key(&format!("{applocker}\\{c}")).and_then(|k| k.subkeys().ok()).map_or(0, |s| s.len() as u32)).sum(),
        wdac_policies: std::fs::read_dir(&wdac_dir).map_or(0, |d| d.flatten().filter(|e| e.path().extension().is_some_and(|x| x.eq_ignore_ascii_case("cip"))).count() as u32),
        // The key itself is on every Windows; rules sit under a level number, by kind.
        software_restriction_rules: key(r"SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers")
            .and_then(|k| k.subkeys().ok())
            .unwrap_or_default()
            .iter()
            .flat_map(|level| ["Paths", "Hashes", "UrlZones"].map(|kind| format!(r"SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers\{level}\{kind}")))
            .map(|p| key(&p).and_then(|k| k.subkeys().ok()).map_or(0, |s| s.len() as u32))
            .sum(),
        system_drive: std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()),
        volumes: volumes(errors),
        shadow_copies: shadow_copies(errors),
        tpm: tpm(errors),
        vbs_running: vbs_running(errors),
        last_update,
        updates_listed,
        audit,
        roots: certs::roots(errors),
        macros: macros(),
        install_elevated_machine: num(r"SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated"),
        install_elevated_users: install_elevated_users(),
        hive_readers: hive_readers(),
        autologon_user: autologon_user(),
        answer_files: answer_files(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine() {
        let mut errors = Vec::new();
        let f = collect(&mut errors);
        // Every Windows has the three profiles with a setting, a Security log with a size, and UAC's switch.
        assert!(f.profiles.len() == 3 && f.profiles.iter().all(|p| p.enabled.is_some()), "{:?}", f.profiles);
        // (The Security log's size needs administrator: win/proof.rs checks it both ways.)
        assert!(f.enable_lua.is_some());
        // A stock Windows has inbound allow rules for its own programs, all of which exist.
        let rules = f.rules.as_ref().unwrap_or_else(|| panic!("{errors:?}"));
        assert!(rules.iter().any(|r| r.app_exists == Some(true) && r.app.to_lowercase().contains(r"\system32\")), "{} rules", rules.len());
        assert!(rules.iter().all(|r| !r.app.contains("%SystemRoot%")));
        assert!(f.services.iter().any(|s| s.name == "RemoteRegistry"));
        // Windows lists its updates and says what virtualization-based security runs, to anyone.
        assert!(f.updates_listed.is_some() && f.vbs_running.is_some(), "{errors:?}");
    }
}
