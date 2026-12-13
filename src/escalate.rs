//! Ways up: every place where an account can become a more powerful one. Each section that
//! finds such a place says so as one `Step` (who can, what they become, by what, where, when),
//! and the run prints the steps as short lines, most reachable first. The aim is that whoever
//! reads the summary (a person, or an assistant paying per word) sees every way up in a few lines.

use crate::json::Json;
use crate::model::Record;

/// One way from an account to a more powerful one.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Step {
    /// Who can take it, as "NAME (SID)" or a bare SID.
    pub who: Vec<String>,
    /// What they become: "SYSTEM", "the kernel", "whoever signs in next", an account name.
    pub becomes: String,
    /// How, in a few words: "service program writable".
    pub via: &'static str,
    /// The file, key, service or setting.
    pub object: String,
    /// What has to happen for it to take effect: "when the service next starts".
    pub when: &'static str,
}

/// Groups that take in every user of the machine, or nearly.
fn everybody(sid: &str) -> bool {
    matches!(sid, "S-1-1-0" | "S-1-5-7" | "S-1-5-11" | "S-1-5-4" | "S-1-5-32-545" | "S-1-5-32-546" | "S-1-5-2" | "S-1-5-13" | "S-1-5-14")
        || sid.strip_prefix("S-1-5-21-").is_some_and(|rest| matches!(rest.rsplit('-').next(), Some("513" | "514" | "515")))
}

pub(crate) fn sid_of(who: &str) -> &str {
    // "NAME (S-1-...)" or the SID alone.
    who.rfind("(S-1-").map_or(who.trim(), |i| who[i + 1..].trim_end_matches(')'))
}

fn name_of(who: &str) -> &str {
    who.rfind(" (S-1-").map_or(who.trim(), |i| who[..i].trim())
}

/// What a run knows about the machine's accounts, to tell how far down a way up starts.
#[derive(Clone, Debug, Default)]
pub struct Context {
    /// Members of the local Administrators group.
    pub admins: Vec<String>,
    /// Local groups that have no members now.
    pub empty_groups: Vec<String>,
}

/// How far down the way starts. 0: any user of the machine. 1: a named account that is not an
/// administrator. 2: only accounts that are administrators already, who skip the elevation
/// prompt by it (it matters where malware runs as such a user without having been let through).
/// 3: nobody at present: a group without members, or an account that no longer exists (a SID
/// Windows has no name for).
pub fn reach(who: &[String], ctx: &Context) -> (u8, String) {
    if who.iter().any(|w| everybody(sid_of(w))) {
        return (0, "any user".into());
    }
    let is = |list: &[String], w: &str| list.iter().any(|a| a.eq_ignore_ascii_case(sid_of(w)));
    let admin = |w: &str| sid_of(w) == "S-1-5-32-544" || is(&ctx.admins, w);
    // Gone or empty: nobody can act as these.
    let nobody = |w: &str| is(&ctx.empty_groups, w) || (name_of(w) == sid_of(w) && sid_of(w).starts_with("S-1-5-21-"));
    let usable: Vec<&String> = who.iter().filter(|w| !nobody(w)).collect();
    if usable.is_empty() {
        return (3, format!("nobody at present ({})", who.iter().map(|w| name_of(w)).collect::<Vec<_>>().join(", ")));
    }
    let names: Vec<&str> = usable.iter().map(|w| name_of(w)).collect();
    if usable.iter().all(|w| admin(w)) {
        return (2, format!("{} (an administrator, without the elevation prompt)", names.join(", ")));
    }
    (1, names.join(", "))
}

/// For each kind of way up: how a person checks it by hand, and how it is closed.
/// Keyed by the `via` text, so every `via` used anywhere has to be listed here.
pub fn advice(via: &str) -> (&'static str, &'static str) {
    match via {
        "the program file can be replaced" => ("icacls \"<the program file>\" : look for (F), (M) or (W) beside an account that is not Administrators, SYSTEM or TrustedInstaller.", "Take the write permission away from that account (file Properties > Security, or icacls /remove), or reinstall the program so its files get the installer's permissions. If the program is not needed, uninstall it."),
        "the service's settings can be changed" => ("sc.exe sdshow <service> for the service, and the Security tab of HKLM\\SYSTEM\\CurrentControlSet\\Services\\<service> in regedit.", "Reset the service's permissions to the default (reinstalling the product does it), or remove the extra account from the service's and the key's permissions."),
        "the program is missing and its folder is writable" => ("Check that the file is really gone (dir), and icacls on its folder.", "Remove the leftover entry (sc.exe delete <service>, or delete the task or the run value) if the program is no longer installed. Otherwise reinstall it and fix the folder's permissions."),
        "a library can be put next to the program (its folder is writable)" => ("icacls \"<the program's folder>\" : look for write rights for accounts that are not administrators.", "Remove the write permission on the folder for those accounts, or move the program to a folder under Program Files."),
        "path without quotes: an earlier program name can be created" => ("sc.exe qc <service> shows the path without quotes; icacls on the folder where the shorter name would be created.", "Put the path in quotes: sc.exe config <service> binPath= \"\\\"C:\\full path\\program.exe\\\"\" (keep any arguments after the closing quote)."),
        "can add a program that starts for everybody" => ("icacls on the folder, or the Security tab of the key in regedit.", "Remove the write permission for accounts that are not administrators."),
        "an installed program's folder is writable" => ("icacls \"<the folder>\" : look for (F), (M) or (W) beside Users, Authenticated Users or Everyone.", "Remove the write permission for those groups, or install the program under Program Files. Where the program needs to update itself as a user (some game launchers), accept it knowingly: anything run from there by an administrator can be swapped."),
        "installer packages run with full rights for these users" => ("reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated, and the same under HKCU.", "Delete both AlwaysInstallElevated values (or the policy that sets them)."),
        "any user may install a printer driver" => ("reg query \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint\".", "Set RestrictDriverInstallationToAdministrators to 1 and remove NoWarningNoElevationOnInstall."),
        "the password database files can be read" => ("icacls C:\\Windows\\System32\\config\\SAM : BUILTIN\\Users must not be listed.", "icacls %windir%\\system32\\config\\*.* /inheritance:e, then delete the shadow copies made before the change (they still hold readable copies)."),
        "the driver file can be replaced" => ("icacls \"<the driver file>\".", "Remove the write permission for accounts that are not administrators, or uninstall the product the driver belongs to."),
        "the driver file is missing and its folder is writable" => ("sc.exe qc <driver> shows the path; dir shows the file is gone.", "Delete the leftover entry: sc.exe delete <driver>. Find out first what created it if the name is unknown."),
        "a loaded hardware-access driver can be opened without administrator rights" => ("Sysinternals: accesschk.exe -o \\\\.\\<device> (or WinObj > GLOBAL?? > the device > Security). The driver may still check its caller itself; that was not tested.", "Uninstall the tool the driver came with, or update it: newer versions of several of these drivers close the device to users. Turning on memory integrity (Core isolation) blocks the drivers Microsoft lists as vulnerable."),
        "a loaded driver hands programs direct access to hardware and memory" => ("driverquery /v, or sc.exe query <driver>. Each driver is marked with whether its device was found and is closed to users.", "Uninstall the tool the driver came with (hardware monitors, lighting and overclocking suites) if it is not needed, and update what stays. Turning on memory integrity (Core isolation) blocks the drivers Microsoft lists as vulnerable."),
        "holds a right that amounts to control of the machine" => ("secpol.msc > Local Policies > User Rights Assignment.", "Take the right away from the account or group unless a product documents that it needs it."),
        "member of a group that amounts to control of the machine" => ("net localgroup \"<group>\".", "Remove the members who do not need it."),
        "a search-path folder is writable" => ("icacls \"<the folder>\", and the machine's Path under System Properties > Environment Variables.", "Remove the folder from the machine's Path, or remove the write permission for accounts that are not administrators."),
        "User Account Control is off" => ("reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v EnableLUA.", "Set EnableLUA to 1 and restart."),
        "administrators are elevated without being asked" => ("reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v ConsentPromptBehaviorAdmin.", "Set the User Account Control slider back to its default (ConsentPromptBehaviorAdmin=5)."),
        "a password is stored for automatic sign-in" => ("reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" /v DefaultUserName (the DefaultPassword value beside it holds the password in plain text).", "Delete the DefaultPassword value and set AutoAdminLogon to 0, then change that account's password. Where automatic sign-in is needed, set it with Sysinternals Autologon, which stores the password protected."),
        "a setup answer file holds a password" => ("Open the file and look for a <Password> or <AdministratorPassword> element.", "Delete the file (setup no longer needs it) and change the password it held, on every machine installed from the same file."),
        "a Group Policy file holds a password" => ("findstr /S /I cpassword \"C:\\ProgramData\\Microsoft\\Group Policy\\History\\*.xml\", and the same under \\\\<domain>\\SYSVOL.", "Remove the password from the policy on the domain (Microsoft KB2962486), change that password on every machine it was set on, and delete the cached file."),
        "another user's stored credentials can be read" => ("icacls \"<the file>\" : only its owner, Administrators and SYSTEM should be listed.", "icacls \"<the file>\" /inheritance:r /grant:r <owner>:F, then replace the credential (new key, new token, new password): assume it was copied."),
        _ => ("See the finding with the same object.", "See the finding with the same object."),
    }
}

pub fn record(s: &Step, ctx: &Context) -> Record {
    let (rank, who) = reach(&s.who, ctx);
    let (check, fix) = advice(s.via);
    Record {
        kind: "ESCALATION",
        fields: vec![
            ("reach", Json::s(["any user", "a named account", "an administrator without the prompt", "nobody at present"][usize::from(rank)])),
            ("who", Json::s(who)),
            ("becomes", Json::s(s.becomes.clone())),
            ("via", Json::s(s.via)),
            ("object", Json::s(s.object.clone())),
            ("when", Json::s(s.when)),
            ("rank", Json::Int(rank.into())),
            ("check", Json::s(check)),
            ("fix", Json::s(fix)),
        ],
    }
}

fn field<'a>(r: &'a Record, name: &str) -> &'a Json {
    r.fields.iter().find(|(k, _)| *k == name).map(|(_, v)| v).unwrap_or(&Json::Null)
}

/// The short lines for the summary: a count, then one line per way up, most reachable first.
pub fn lines<'a>(records: impl Iterator<Item = &'a Record>) -> String {
    let mut steps: Vec<&Record> = records.filter(|r| r.kind == "ESCALATION").collect();
    let rank = |r: &Record| match field(r, "rank") {
        Json::Int(n) => *n,
        _ => 9,
    };
    steps.sort_by_key(|r| (rank(r), field(r, "becomes").text(), field(r, "object").text()));
    let count = |n: i64| steps.iter().filter(|r| rank(r) == n).count();
    let mut out = format!("WAYSUP\t{} found: {} open to any user, {} to a named account, {} that only skip an administrator's elevation prompt", count(0) + count(1) + count(2), count(0), count(1), count(2));
    if count(3) > 0 {
        // Kept in the report, not printed here: a way that needs a group nobody is in.
        out.push_str(&format!("; {} more need an empty group or a deleted account (ESCALATION lines in the report)", count(3)));
    }
    out.push('\n');
    for r in steps.into_iter().filter(|r| rank(r) < 3) {
        out.push_str(&format!("ESC\t{} -> {}\t{}\t{}\t{}\n", field(r, "who").text(), field(r, "becomes").text(), field(r, "via").text(), field(r, "object").text(), field(r, "when").text()));
    }
    out
}

/// The ways up for a person to read and act on: one numbered block each, most reachable first,
/// with how to check it by hand and how to close it.
pub fn human<'a>(records: impl Iterator<Item = &'a Record>) -> String {
    let mut steps: Vec<&Record> = records.filter(|r| r.kind == "ESCALATION").collect();
    let rank = |r: &Record| match field(r, "rank") {
        Json::Int(n) => *n,
        _ => 9,
    };
    steps.sort_by_key(|r| (rank(r), field(r, "becomes").text(), field(r, "object").text()));
    let mut out = String::new();
    if steps.is_empty() {
        out.push_str("  None found by the checks that ran.\n");
        return out;
    }
    let groups = [
        (0, "OPEN TO ANY USER of this machine"),
        (1, "OPEN TO A NAMED ACCOUNT that is not an administrator"),
        (2, "ADMINISTRATORS ONLY: skips the elevation prompt (malware running as that user needs no \"Yes\" click)"),
        (3, "NOT USABLE AT PRESENT: needs a group that has no members, or an account that was deleted"),
    ];
    let mut n = 0;
    for (g, title) in groups {
        let of: Vec<&&Record> = steps.iter().filter(|r| rank(r) == g).collect();
        if of.is_empty() {
            continue;
        }
        out.push_str(&format!("\n  {title} ({})\n", of.len()));
        for r in of {
            n += 1;
            let t = |name: &str| crate::model::cell(&field(r, name).text());
            let mut who = t("who");
            if let Some(first) = who.get(..1) {
                who = format!("{}{}", first.to_uppercase(), &who[1..]);
            }
            out.push('\n');
            crate::human::block(&mut out, 2, &format!("{n:>2}. "), &format!("{who} can become {}", t("becomes")));
            for (label, name) in [("How", "via"), ("Where", "object"), ("When", "when"), ("Check", "check"), ("Fix", "fix")] {
                crate::human::block(&mut out, 8, &format!("{:<7}", format!("{label}:")), &t(name));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(who: &[&str], becomes: &str, object: &str) -> Step {
        Step { who: who.iter().map(|s| s.to_string()).collect(), becomes: becomes.into(), via: "service program writable", object: object.into(), when: "when the service next starts" }
    }

    #[test]
    fn who_can_take_it() {
        let admins = Context { admins: vec!["S-1-5-21-1-2-3-1001".to_string()], empty_groups: vec!["S-1-5-32-556".to_string()] };
        assert_eq!(reach(&["BUILTIN\\Users (S-1-5-32-545)".into(), "PC\\ann (S-1-5-21-1-2-3-1001)".into()], &admins), (0, "any user".to_string()));
        assert_eq!(reach(&["CORP\\Domain Users (S-1-5-21-9-9-9-513)".into()], &admins).0, 0);
        assert_eq!(reach(&["PC\\bob (S-1-5-21-1-2-3-1002)".into()], &admins), (1, "PC\\bob".to_string()));
        assert_eq!(reach(&["PC\\ann (S-1-5-21-1-2-3-1001)".into()], &admins), (2, "PC\\ann (an administrator, without the elevation prompt)".to_string()));
        // One of two is not an administrator: a real way up for that one.
        assert_eq!(reach(&["PC\\ann (S-1-5-21-1-2-3-1001)".into(), "PC\\bob (S-1-5-21-1-2-3-1002)".into()], &admins), (1, "PC\\ann, PC\\bob".to_string()));
        // A deleted account (a SID without a name) beside an administrator: only the administrator can use it.
        assert_eq!(reach(&["S-1-5-21-1-2-3-1000".into(), "PC\\ann (S-1-5-21-1-2-3-1001)".into()], &admins).0, 2);
        // A group nobody is in, or only a deleted account: nobody at present.
        assert_eq!(reach(&["BUILTIN\\Network Configuration Operators (S-1-5-32-556)".into()], &admins), (3, "nobody at present (BUILTIN\\Network Configuration Operators)".to_string()));
        assert_eq!(reach(&["S-1-5-21-1-2-3-1000".into()], &admins).0, 3);
    }

    #[test]
    fn the_summary_is_a_few_short_lines() {
        let admins = Context { admins: vec!["S-1-5-21-1-2-3-1001".to_string()], empty_groups: vec!["S-1-5-32-556".to_string()] };
        let records = vec![
            record(&step(&["BUILTIN\\Network Configuration Operators (S-1-5-32-556)"], "SYSTEM", "service X"), &admins),
            record(&step(&["PC\\ann (S-1-5-21-1-2-3-1001)"], "SYSTEM", r"UpdSvc: C:\Program Files\Upd\u.exe"), &admins),
            Record { kind: "SERVICE", fields: vec![] },
            record(&step(&["BUILTIN\\Users (S-1-5-32-545)"], "the kernel", r"drv: C:\Tools\d.sys"), &admins),
            record(&step(&["PC\\bob (S-1-5-21-1-2-3-1002)"], "SYSTEM", r"BobSvc: C:\Svc\b.exe"), &admins),
        ];
        assert_eq!(
            lines(records.iter()),
            "WAYSUP\t3 found: 1 open to any user, 1 to a named account, 1 that only skip an administrator's elevation prompt; 1 more need an empty group or a deleted account (ESCALATION lines in the report)\n\
             ESC\tany user -> the kernel\tservice program writable\tdrv: C:\\Tools\\d.sys\twhen the service next starts\n\
             ESC\tPC\\bob -> SYSTEM\tservice program writable\tBobSvc: C:\\Svc\\b.exe\twhen the service next starts\n\
             ESC\tPC\\ann (an administrator, without the elevation prompt) -> SYSTEM\tservice program writable\tUpdSvc: C:\\Program Files\\Upd\\u.exe\twhen the service next starts\n"
        );
        assert_eq!(lines(std::iter::empty()), "WAYSUP\t0 found: 0 open to any user, 0 to a named account, 0 that only skip an administrator's elevation prompt\n");
    }

    #[test]
    fn a_person_can_read_it() {
        let ctx = Context { admins: vec!["S-1-5-21-1-2-3-1001".to_string()], empty_groups: vec![] };
        let mut s = step(&["BUILTIN\\Users (S-1-5-32-545)"], "SYSTEM", r"service Upd: C:\Upd\u.exe");
        s.via = "the program file can be replaced";
        let text = human([record(&s, &ctx)].iter());
        assert!(text.contains("OPEN TO ANY USER of this machine (1)") && text.contains("   1. Any user can become SYSTEM\n        How:   the program file can be replaced\n        Where: service Upd: C:\\Upd\\u.exe\n"), "{text}");
        assert!(text.contains("        Check: icacls") && text.contains("        Fix:   Take the write permission away"), "{text}");
        // The Administrators group itself is administrators.
        assert_eq!(reach(&["BUILTIN\\Administrators (S-1-5-32-544)".into()], &ctx).0, 2);
    }

    /// Every `via` text in the source has its own check and fix.
    #[test]
    fn every_way_has_advice() {
        let sources = [include_str!("persist.rs"), include_str!("harden.rs"), include_str!("drivers.rs"), include_str!("identity.rs"), include_str!("env.rs"), include_str!("software.rs"), include_str!("creds.rs")];
        let mut seen = 0;
        for src in sources {
            let code = src.split("#[cfg(test)]").next().unwrap();
            for marker in ["via: \"", "VIA: &str = \""] {
                for part in code.split(marker).skip(1) {
                    let via = part.split('"').next().unwrap();
                    assert_ne!(advice(via).1, "See the finding with the same object.", "no advice for: {via}");
                    seen += 1;
                }
            }
        }
        assert!(seen >= 15, "{seen}");
    }
}
