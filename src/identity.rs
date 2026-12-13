//! Phase 1, identity: what the accounts, groups, policy, rights, sessions and profiles of a box
//! say about how it can be attacked. The facts come from `win::ident`; the judgement is here and
//! is tested on any machine.
//!
//! Three checks are shared with rcalink's `security_posture` and keep its rating and title
//! (docs/SECURITY_POSTURE.md): the Guest account, accounts that need no password, unused accounts.

use crate::clock;
use crate::escalate::Step;
use crate::model::{Finding, Severity};

#[derive(Clone, Debug, Default)]
pub struct Account {
    pub name: String,
    pub rid: u32,
    pub sid: Option<String>,
    pub enabled: bool,
    pub password_required: bool,
    pub password_never_expires: bool,
    pub locked: bool,
    /// Seconds since 1970; None = never signed in.
    pub last_logon: Option<u64>,
    /// None when Windows has no time for it: the password was never set, or must be changed at
    /// the next sign-in.
    pub password_age_days: Option<u32>,
    /// Windows says the password has run out (or must be changed at the next sign-in).
    pub password_expired: bool,
    /// What signs the account in: "local", "Microsoft account", "Entra", "domain", or
    /// "unknown" when Windows could not be asked.
    pub source: &'static str,
    pub full_name: String,
    pub comment: String,
}

#[derive(Clone, Debug, Default)]
pub struct Member {
    pub sid: String,
    /// None when Windows has no name for the SID.
    pub name: Option<String>,
    /// "user", "group", "local group", "well-known group", "computer", "deleted", "unknown" ...
    pub kind: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct Group {
    pub name: String,
    pub sid: Option<String>,
    pub comment: String,
    pub members: Vec<Member>,
}

#[derive(Clone, Debug, Default)]
pub struct Policy {
    pub min_length: u32,
    /// None = passwords never expire.
    pub max_age_days: Option<u32>,
    pub history: u32,
    /// 0 = accounts are never locked out.
    pub lockout_threshold: u32,
    pub lockout_minutes: u32,
    pub lockout_window_minutes: u32,
}

#[derive(Clone, Debug, Default)]
pub struct Entra {
    /// "device joined" or "workplace registered"
    pub join_type: &'static str,
    pub tenant_id: String,
    pub tenant_name: String,
    pub device_id: String,
    pub idp_domain: String,
    pub join_user: String,
}

#[derive(Clone, Debug, Default)]
pub struct Join {
    pub domain: Option<String>,
    pub workgroup: Option<String>,
    pub entra: Option<Entra>,
}

impl Join {
    pub fn state(&self) -> &'static str {
        match (self.domain.is_some(), self.entra.as_ref().map(|e| e.join_type)) {
            (true, Some("device joined")) => "hybrid joined (domain and Entra)",
            (true, _) => "domain joined",
            (false, Some("device joined")) => "Entra joined",
            (false, Some(_)) => "workgroup, Entra registered",
            (false, None) => "workgroup",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Right {
    pub name: &'static str,
    pub holders: Vec<Member>,
}

/// A logon session as the security subsystem knows it.
#[derive(Clone, Debug, Default)]
pub struct Logon {
    pub user: String,
    pub domain: String,
    pub sid: Option<String>,
    pub kind: &'static str,
    pub session_id: u32,
    pub logon_time: Option<u64>,
    pub package: String,
}

/// A desktop session: the console or a Remote Desktop connection.
#[derive(Clone, Debug, Default)]
pub struct Desktop {
    pub session_id: u32,
    pub station: String,
    pub user: String,
    pub domain: String,
    pub state: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct Profile {
    pub sid: String,
    pub name: Option<String>,
    pub path: String,
    pub folder_exists: bool,
    /// Its registry hive is loaded: the user is signed in, or something runs as them.
    pub loaded: bool,
    pub last_load: Option<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub machine_sid: Option<String>,
    pub accounts: Vec<Account>,
    pub groups: Vec<Group>,
    pub policy: Option<Policy>,
    pub join: Join,
    /// None when the rights could not be read (it needs administrator).
    pub rights: Option<Vec<Right>>,
    pub logons: Vec<Logon>,
    pub desktops: Vec<Desktop>,
    pub profiles: Vec<Profile>,
    /// The accounts named in `--privileged-list`: the defender's own list, empty when none was given.
    pub privileged: Vec<String>,
}

/// The defender's own list of accounts that must not leave their sign-in secrets on ordinary
/// machines (domain administrators and the like), one per line: `DOMAIN\name`, a bare `name`
/// (any domain), or a SID. `#` starts a comment.
pub fn parse_privileged(text: &str, file: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for (n, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.contains(['\t', '*', '?', '/']) || line.matches('\\').count() > 1 {
            return Err(format!("--privileged-list: {file} line {}: '{line}' is not an account name (expected DOMAIN\\name, name or a SID)", n + 1));
        }
        out.push(line.to_string());
    }
    if out.is_empty() {
        return Err(format!("--privileged-list: {file} names no account"));
    }
    out.sort_by_key(|a| a.to_lowercase());
    out.dedup_by_key(|a| a.to_lowercase());
    Ok(out)
}

pub fn load_privileged(path: &std::path::Path) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("--privileged-list: {}: {e}", path.display()))?;
    parse_privileged(&text, &path.display().to_string())
}

/// Whether an account is on the defender's list: by SID, by `DOMAIN\name`, or by bare name.
pub fn listed(list: &[String], domain: &str, user: &str, sid: Option<&str>) -> bool {
    list.iter().any(|entry| {
        let e = entry.to_lowercase();
        sid.is_some_and(|s| s.eq_ignore_ascii_case(&e)) || (!user.is_empty() && (e == user.to_lowercase() || e == format!("{}\\{}", domain.to_lowercase(), user.to_lowercase())))
    })
}

/// Where an account's SID comes from.
pub fn sid_origin(sid: &str, machine_sid: Option<&str>) -> &'static str {
    if sid.starts_with("S-1-12-1-") {
        "Entra"
    } else if sid.starts_with("S-1-5-21-") {
        match machine_sid {
            Some(m) if sid.strip_prefix(m).is_some_and(|rest| rest.starts_with('-') && rest[1..].chars().all(|c| c.is_ascii_digit())) => "local",
            Some(_) => "domain",
            None => "local or domain",
        }
    } else if sid.starts_with("S-1-5-32-") {
        "built-in"
    // 80: a service's own identity; 82: an IIS application pool; 99: "RESTRICTED SERVICES", which
    // Server 2025 gives SeImpersonatePrivilege for the print spooler out of the box.
    } else if sid.starts_with("S-1-5-80-") || sid.starts_with("S-1-5-82-") || sid.starts_with("S-1-5-99-") {
        "service"
    } else {
        "well-known"
    }
}

/// Groups that take in everybody, or nearly: a privilege given to one of these is given to all.
fn broad(sid: &str) -> Option<&'static str> {
    match sid {
        "S-1-1-0" => Some("Everyone"),
        "S-1-5-7" => Some("Anonymous"),
        "S-1-5-11" => Some("Authenticated Users"),
        "S-1-5-4" => Some("Interactive (anyone signed in at the machine)"),
        "S-1-5-32-545" => Some("Users"),
        "S-1-5-32-546" => Some("Guests"),
        _ => {
            let rid = sid.strip_prefix("S-1-5-21-").and_then(|r| r.rsplit('-').next())?;
            match rid {
                "513" => Some("Domain Users"),
                "514" => Some("Domain Guests"),
                "515" => Some("Domain Computers"),
                _ => None,
            }
        }
    }
}

fn show(m: &Member) -> String {
    match &m.name {
        Some(n) => format!("{n} ({})", m.sid),
        None => m.sid.clone(),
    }
}

fn list(members: &[&Member]) -> String {
    let mut v: Vec<String> = members.iter().map(|m| show(m)).collect();
    v.sort();
    v.join("; ")
}

/// Rights that amount to control of the machine, and who is expected to hold each on a stock
/// Windows. Service identities (S-1-5-80, S-1-5-82) are expected only where `services` is true.
struct RightRule {
    name: &'static str,
    means: &'static str,
    expected: &'static [&'static str],
    services: bool,
}

const ADMINS: &str = "S-1-5-32-544";

/// Every user right Windows has: the eleven that are judged by `RIGHT_RULES` first, then the
/// other privileges, then the logon rights. All are listed in the report, so a right given to an
/// account or group somebody made (a "shutdown operators" group, say) is visible.
pub const RIGHTS: &[&str] = &[
    "SeDebugPrivilege",
    "SeTcbPrivilege",
    "SeCreateTokenPrivilege",
    "SeAssignPrimaryTokenPrivilege",
    "SeImpersonatePrivilege",
    "SeBackupPrivilege",
    "SeRestorePrivilege",
    "SeTakeOwnershipPrivilege",
    "SeLoadDriverPrivilege",
    "SeEnableDelegationPrivilege",
    "SeRemoteInteractiveLogonRight",
    "SeAuditPrivilege",
    "SeChangeNotifyPrivilege",
    "SeCreateGlobalPrivilege",
    "SeCreatePagefilePrivilege",
    "SeCreatePermanentPrivilege",
    "SeCreateSymbolicLinkPrivilege",
    "SeDelegateSessionUserImpersonatePrivilege",
    "SeIncreaseBasePriorityPrivilege",
    "SeIncreaseQuotaPrivilege",
    "SeIncreaseWorkingSetPrivilege",
    "SeLockMemoryPrivilege",
    "SeMachineAccountPrivilege",
    "SeManageVolumePrivilege",
    "SeProfileSingleProcessPrivilege",
    "SeRelabelPrivilege",
    "SeRemoteShutdownPrivilege",
    "SeSecurityPrivilege",
    "SeShutdownPrivilege",
    "SeSyncAgentPrivilege",
    "SeSystemEnvironmentPrivilege",
    "SeSystemProfilePrivilege",
    "SeSystemtimePrivilege",
    "SeTimeZonePrivilege",
    "SeTrustedCredManAccessPrivilege",
    "SeUndockPrivilege",
    "SeBatchLogonRight",
    "SeInteractiveLogonRight",
    "SeNetworkLogonRight",
    "SeServiceLogonRight",
    "SeDenyBatchLogonRight",
    "SeDenyInteractiveLogonRight",
    "SeDenyNetworkLogonRight",
    "SeDenyRemoteInteractiveLogonRight",
    "SeDenyServiceLogonRight",
];

const RIGHT_RULES: &[RightRule] = &[
    RightRule { name: "SeDebugPrivilege", means: "open any process, including the one that holds sign-in secrets", expected: &[ADMINS], services: false },
    RightRule { name: "SeTcbPrivilege", means: "act as part of the operating system", expected: &[], services: false },
    RightRule { name: "SeCreateTokenPrivilege", means: "make a sign-in token for any identity", expected: &[], services: false },
    RightRule { name: "SeAssignPrimaryTokenPrivilege", means: "start a process as another identity", expected: &["S-1-5-19", "S-1-5-20"], services: true },
    RightRule { name: "SeImpersonatePrivilege", means: "act as any identity that connects to it (the usual step from a service account to SYSTEM)", expected: &[ADMINS, "S-1-5-19", "S-1-5-20", "S-1-5-6", "S-1-5-32-568"], services: true },
    RightRule { name: "SeBackupPrivilege", means: "read every file whatever its permissions, the password database included", expected: &[ADMINS, "S-1-5-32-551", "S-1-5-32-549"], services: false },
    RightRule { name: "SeRestorePrivilege", means: "overwrite every file whatever its permissions", expected: &[ADMINS, "S-1-5-32-551", "S-1-5-32-549"], services: false },
    RightRule { name: "SeTakeOwnershipPrivilege", means: "take ownership of any file or key", expected: &[ADMINS], services: false },
    RightRule { name: "SeLoadDriverPrivilege", means: "load a kernel driver", expected: &[ADMINS, "S-1-5-32-550"], services: false },
    RightRule { name: "SeEnableDelegationPrivilege", means: "let accounts be trusted for delegation", expected: &[ADMINS], services: false },
    RightRule { name: "SeRemoteInteractiveLogonRight", means: "sign in over Remote Desktop", expected: &[ADMINS, "S-1-5-32-555"], services: false },
];

/// The ways up that rights and group memberships give: an account that is not an administrator
/// and holds a right, or sits in a group, that amounts to being one.
pub fn escalations(f: &Facts) -> Vec<Step> {
    let mut out = Vec::new();
    let who = |m: &Member| match &m.name {
        Some(n) => format!("{n} ({})", m.sid),
        None => m.sid.clone(),
    };
    for r in f.rights.iter().flatten() {
        let Some(rule) = RIGHT_RULES.iter().find(|x| x.name == r.name) else { continue };
        // Signing in over Remote Desktop is a way in, not a way up.
        if rule.name == "SeRemoteInteractiveLogonRight" {
            continue;
        }
        let odd: Vec<String> = r.holders.iter().filter(|m| !rule.expected.contains(&m.sid.as_str()) && !crate::perm::is_admin_level(&m.sid) && !(rule.services && sid_origin(&m.sid, None) == "service")).map(who).collect();
        if !odd.is_empty() {
            out.push(Step { who: odd, becomes: "SYSTEM".into(), via: "holds a right that amounts to control of the machine", object: format!("{} ({})", r.name, rule.means), when: "at once" });
        }
    }
    for (sid, what) in [("S-1-5-32-551", "Backup Operators: read and overwrite any file"), ("S-1-5-32-578", "Hyper-V Administrators: control every virtual machine"), ("S-1-5-32-550", "Print Operators: may load drivers")] {
        if let Some(g) = group(f, sid) {
            let members: Vec<String> = g.members.iter().filter(|m| !crate::perm::is_admin_level(&m.sid)).map(who).collect();
            if !members.is_empty() {
                out.push(Step { who: members, becomes: "SYSTEM".into(), via: "member of a group that amounts to control of the machine", object: what.into(), when: "at once" });
            }
        }
    }
    out
}

fn group<'a>(f: &'a Facts, sid: &str) -> Option<&'a Group> {
    f.groups.iter().find(|g| g.sid.as_deref() == Some(sid))
}

fn finding(id: &'static str, severity: Severity, title: impl Into<String>, evidence: String, why: &'static str, fix: &'static str, attack: &'static str, shared: &'static str) -> Finding {
    Finding { id, severity, title: title.into(), evidence, why, fix, attack, section: "identity", shared }
}

/// `now` is seconds since 1970.
pub fn judge(f: &Facts, now: u64) -> Vec<Finding> {
    let mut out = Vec::new();
    let enabled: Vec<&Account> = f.accounts.iter().filter(|a| a.enabled).collect();

    // --- shared with security_posture: same rating, same title ---
    if let Some(g) = enabled.iter().find(|a| a.rid == 501) {
        out.push(finding(
            "HF-ID-GUEST-ENABLED",
            Severity::Medium,
            "The Guest account is enabled",
            g.name.clone(),
            "Anyone can sign in as Guest without a password of their own, and what Guest does cannot be traced to a person.",
            "Disable the Guest account.",
            "T1078.001",
            "guest_account",
        ));
    }
    let mut nopw: Vec<&str> = enabled.iter().filter(|a| !a.password_required).map(|a| a.name.as_str()).collect();
    if !nopw.is_empty() {
        nopw.sort_unstable();
        out.push(finding(
            "HF-ID-NO-PASSWORD-REQUIRED",
            Severity::Medium,
            "Enabled account(s) that may have an empty password",
            nopw.join(", "),
            "An account flagged 'password not required' may have a blank password whatever the password policy says. Whether it has one is not tested.",
            "Set a password, or disable the account.",
            "T1078.003",
            "accounts_no_password_required",
        ));
    }
    let limit = now.saturating_sub(180 * 86_400);
    let mut idle: Vec<String> = enabled.iter().filter_map(|a| a.last_logon.filter(|&t| t < limit).map(|t| format!("{} (last sign-in {})", a.name, &clock::iso(t)[..10]))).collect();
    if !idle.is_empty() {
        idle.sort();
        out.push(finding(
            "HF-ID-UNUSED-ACCOUNT",
            Severity::Low,
            "Enabled local account(s) not used for 180 days",
            idle.join("; "),
            "Nobody notices when an account nobody uses is used. Old accounts also keep old passwords.",
            "Disable or delete accounts nobody uses.",
            "T1078.003",
            "accounts_unused",
        ));
    }

    // --- HuntFacts' own ---
    if let Some(a) = enabled.iter().find(|a| a.rid == 500) {
        out.push(finding(
            "HF-ID-BUILTIN-ADMIN-ENABLED",
            Severity::Low,
            "The built-in Administrator account is enabled",
            format!("{}{}", a.name, a.password_age_days.map_or(String::new(), |d| format!(", password {d} days old"))),
            "It has the same SID ending on every Windows machine, is never locked out by default, and where machines were set up from one image it often has the same password on all of them: one password then opens every box.",
            "Disable it and use named administrator accounts, or manage its password per machine with Windows LAPS.",
            "T1078.003",
            "",
        ));
    }

    if let Some(admins) = group(f, ADMINS) {
        let wide: Vec<&Member> = admins.members.iter().filter(|m| broad(&m.sid).is_some()).collect();
        if !wide.is_empty() {
            out.push(finding(
                "HF-ID-ADMINS-BROAD-GROUP",
                Severity::Critical,
                "Everybody is a local administrator",
                list(&wide),
                "A group that takes in every user is a member of Administrators, so every account that can reach this machine controls it.",
                "Remove the group from Administrators and add only the people who need it.",
                "T1078",
                "",
            ));
        }
        let entra: Vec<&Member> = admins.members.iter().filter(|m| m.sid.starts_with("S-1-12-1-")).collect();
        if !entra.is_empty() {
            out.push(finding(
                "HF-ID-ADMINS-ENTRA-PRINCIPAL",
                Severity::Info,
                "Entra principals are local administrators",
                list(&entra),
                "On an Entra-joined device these stand for Entra roles or groups (the Global Administrator and device administrator roles are added at join). Whoever holds them in the tenant is an administrator here; the box itself cannot say who that is.",
                "Check in the Entra admin center who holds these roles or is in these groups.",
                "T1078.004",
                "",
            ));
        }
        let dead: Vec<&Member> = admins.members.iter().filter(|m| m.name.is_none() && !m.sid.starts_with("S-1-12-1-")).collect();
        if !dead.is_empty() {
            out.push(finding(
                "HF-ID-ADMINS-UNRESOLVED-SID",
                Severity::Low,
                "Administrators has member(s) Windows cannot name",
                list(&dead),
                "Usually a deleted account, or an account of a domain this machine can no longer reach. If the domain account still exists it is still an administrator here.",
                "Remove the entries nobody can account for.",
                "",
                "",
            ));
        }
        let mut forever: Vec<String> = enabled
            .iter()
            .filter(|a| a.password_never_expires && a.sid.as_ref().is_some_and(|s| admins.members.iter().any(|m| &m.sid == s)))
            .map(|a| format!("{}{}", a.name, a.password_age_days.map_or(String::new(), |d| format!(" (password {d} days old)"))))
            .collect();
        if !forever.is_empty() {
            forever.sort();
            out.push(finding(
                "HF-ID-ADMIN-PASSWORD-NEVER-EXPIRES",
                Severity::Low,
                "Local administrator account(s) whose password never expires",
                forever.join("; "),
                "A password that is never changed stays valid for whoever learned it, however long ago.",
                "Fine for an account with a long unique password that is stored safely; otherwise change it or let Windows LAPS manage it.",
                "T1078.003",
                "",
            ));
        }
    }

    // Groups that let people in from the network: broad members open the door to everyone.
    for (sid, what) in [("S-1-5-32-555", "sign in over Remote Desktop"), ("S-1-5-32-580", "run commands remotely (WinRM)"), ("S-1-5-32-562", "start programs remotely over DCOM")] {
        if let Some(g) = group(f, sid) {
            let wide: Vec<&Member> = g.members.iter().filter(|m| broad(&m.sid).is_some()).collect();
            if !wide.is_empty() {
                out.push(finding(
                    "HF-ID-REMOTE-GROUP-BROAD",
                    Severity::High,
                    format!("Everybody may {what}"),
                    format!("{}: {}", g.name, list(&wide)),
                    "A group that takes in every user is a member, so any account, a stolen one included, can use this way into the machine.",
                    "Remove the group and add only the people who need remote access.",
                    "T1021",
                    "",
                ));
            }
        }
    }
    // Groups that are administrator in all but name.
    for (sid, what) in [("S-1-5-32-551", "can read and overwrite every file, the password database included"), ("S-1-5-32-578", "control every virtual machine and can reach the host through them"), ("S-1-5-32-550", "may load drivers")] {
        if let Some(g) = group(f, sid) {
            let who: Vec<&Member> = g.members.iter().filter(|m| !crate::perm::is_admin_level(&m.sid)).collect();
            if !who.is_empty() {
                out.push(finding(
                    "HF-ID-PRIVILEGED-GROUP-MEMBER",
                    if who.iter().any(|m| broad(&m.sid).is_some()) { Severity::Critical } else { Severity::Medium },
                    format!("{} has members: they {what}", g.name),
                    format!("{}: {}", g.name, list(&who)),
                    "Membership of this group can be turned into full control of the machine, but it is not looked at when people count the administrators.",
                    "Remove members who do not need it.",
                    "T1078",
                    "",
                ));
            }
        }
    }

    if let Some(p) = &f.policy {
        if p.lockout_threshold == 0 {
            out.push(finding(
                "HF-ID-NO-LOCKOUT",
                Severity::Low,
                "Accounts are never locked out after wrong passwords",
                "lockout threshold 0".into(),
                "Passwords of local accounts can be guessed without limit, over the network too.",
                "Set an account lockout threshold (Windows 11's default is 10 attempts).",
                "T1110",
                "",
            ));
        }
        if p.min_length < 8 {
            out.push(finding(
                "HF-ID-SHORT-PASSWORDS",
                Severity::Low,
                "Local accounts may have very short passwords",
                format!("minimum password length {}", p.min_length),
                "The policy accepts passwords that are guessed quickly. It says what is allowed, not what the passwords are.",
                "Set a minimum length (at least 8; 14 where passwords are the only factor).",
                "T1110",
                "",
            ));
        }
    }

    if let Some(rights) = &f.rights {
        for r in rights {
            let Some(rule) = RIGHT_RULES.iter().find(|x| x.name == r.name) else { continue };
            let odd: Vec<&Member> = r
                .holders
                .iter()
                .filter(|m| !rule.expected.contains(&m.sid.as_str()) && !crate::perm::is_admin_level(&m.sid) && !(rule.services && sid_origin(&m.sid, None) == "service"))
                .collect();
            if !odd.is_empty() {
                out.push(finding(
                    "HF-ID-RIGHT-UNEXPECTED",
                    if odd.iter().any(|m| broad(&m.sid).is_some()) { Severity::Critical } else { Severity::High },
                    format!("{} is held by account(s) a stock Windows does not give it to", r.name),
                    format!("{}: {}", r.name, list(&odd)),
                    "The right lets its holder take over the machine, and it is not visible in the list of administrators. What it allows is in the title of the right.",
                    "Remove the right from accounts that do not need it (Local Security Policy > User Rights Assignment, or the Group Policy that sets it).",
                    "T1134",
                    "",
                ));
                // The plain-words meaning travels in the evidence, so the technician need not look the name up.
                let last = out.last_mut().unwrap();
                last.evidence.push_str(&format!(" [lets the holder {}]", rule.means));
            }
        }
    }

    // Rights outside the judged eleven, given to an account or group somebody made. Not a fault
    // in itself: it is how a made-up group gets its powers, and nothing else in the report shows it.
    if let Some(rights) = &f.rights {
        let machine = f.machine_sid.as_deref();
        let mut given: Vec<String> = Vec::new();
        for r in rights.iter().filter(|r| !RIGHT_RULES.iter().any(|x| x.name == r.name) && !r.name.starts_with("SeDeny")) {
            let custom: Vec<&Member> = r
                .holders
                .iter()
                .filter(|m| {
                    let stock_account = machine.is_some_and(|ms| ["500", "501", "503", "504"].iter().any(|rid| m.sid == format!("{ms}-{rid}")));
                    matches!(sid_origin(&m.sid, machine), "local" | "domain" | "local or domain" | "Entra") && !stock_account
                })
                .collect();
            if !custom.is_empty() {
                given.push(format!("{}: {}", r.name, list(&custom)));
            }
        }
        if !given.is_empty() {
            out.push(finding(
                "HF-ID-RIGHT-GIVEN-BY-HAND",
                Severity::Info,
                "User right(s) given to accounts or groups that are not built in",
                given.join(" | "),
                "Somebody chose to give these. Each is a power the account has without being an administrator; whether it is wanted is for whoever runs the machine to say.",
                "Check each against what the account is for (Local Security Policy > User Rights Assignment).",
                "",
                "",
            ));
        }
    }

    // A local account that signs in with a cloud identity: its password is the cloud account's.
    let mut cloud: Vec<String> = enabled.iter().filter(|a| matches!(a.source, "Microsoft account" | "Entra")).map(|a| format!("{} ({})", a.name, a.source)).collect();
    if !cloud.is_empty() {
        cloud.sort();
        out.push(finding(
            "HF-ID-CLOUD-LINKED-ACCOUNT",
            Severity::Info,
            "Account(s) that sign in with a cloud identity",
            cloud.join("; "),
            "The password that opens this machine is the cloud account's: whoever takes that account over (phishing, a reused password) can sign in here, over Remote Desktop too if it is on, and the local password policy does not apply to it.",
            "Make sure the cloud account has multi-factor sign-in.",
            "T1078.004",
            "",
        ));
    }

    // The defender's own list of privileged accounts (--privileged-list): where such an account
    // is signed in, or has been, its sign-in secrets are on this machine for whoever controls it.
    if !f.privileged.is_empty() {
        let keeps_secrets = |kind: &str| !matches!(kind, "network" | "other");
        let mut sessions: Vec<(bool, String)> = f
            .logons
            .iter()
            .filter(|l| listed(&f.privileged, &l.domain, &l.user, l.sid.as_deref()))
            .map(|l| (keeps_secrets(l.kind), format!("{}\\{}: {} sign-in{}{}", l.domain, l.user, l.kind, l.logon_time.map(|t| format!(" since {}", crate::clock::iso(t))).unwrap_or_default(), if keeps_secrets(l.kind) { "" } else { " (a network sign-in leaves no reusable secret here)" })))
            .collect();
        // A desktop session Windows lists for a listed account that the sign-in list did not show (it needs administrator).
        for d in f.desktops.iter().filter(|d| listed(&f.privileged, &d.domain, &d.user, None) && !f.logons.iter().any(|l| l.user.eq_ignore_ascii_case(&d.user) && l.session_id == d.session_id)) {
            sessions.push((true, format!("{}\\{}: desktop session {} ({})", d.domain, d.user, d.session_id, d.state)));
        }
        sessions.sort();
        sessions.dedup();
        if !sessions.is_empty() {
            out.push(finding(
                "HF-ID-PRIVILEGED-SESSION",
                if sessions.iter().any(|s| s.0) { Severity::High } else { Severity::Low },
                "An account on your privileged list is signed in on this machine",
                sessions.iter().map(|s| s.1.clone()).collect::<Vec<_>>().join(" | "),
                "While an account is signed in, Windows keeps what is needed to act as it (password-derived keys, tickets) in memory. Anybody who is, or becomes, administrator of this machine can take that and use the account elsewhere: this is how one compromised workstation becomes a compromised domain. A privileged account should sign in only on machines kept for administration.",
                "Sign the account out here and change its password if this machine is not one it is meant to be used on. Keep privileged accounts to administration machines (logon restrictions, the Protected Users group).",
                "T1003.001",
                "",
            ));
        }
        let mut profiles: Vec<String> = f
            .profiles
            .iter()
            .filter(|p| listed(&f.privileged, "", p.name.as_deref().map(|n| n.rsplit('\\').next().unwrap_or(n)).unwrap_or(""), Some(&p.sid)) || p.name.as_deref().is_some_and(|n| f.privileged.iter().any(|e| e.eq_ignore_ascii_case(n))))
            .map(|p| format!("{} -> {}{}", p.name.clone().unwrap_or_else(|| p.sid.clone()), p.path, p.last_load.map(|t| format!(" (last loaded {})", crate::clock::iso(t))).unwrap_or_default()))
            .collect();
        profiles.sort();
        if !profiles.is_empty() {
            out.push(finding(
                "HF-ID-PRIVILEGED-PROFILE",
                Severity::Medium,
                "An account on your privileged list has signed in on this machine before",
                profiles.join(" | "),
                "A profile is made the first time an account signs in at the keyboard or over Remote Desktop. It means the account's sign-in secrets were in this machine's memory at least once, and what the account saved since (stored credentials, tokens, keys, a cached sign-in) may still be in the profile.",
                "Decide whether the account belongs on this machine. If not: change its password, remove the profile, and look at what else happened here on the days it was used (the timeline and the events section).",
                "T1078.002",
                "",
            ));
        }
    }

    // A disconnected Remote Desktop session keeps the user's sign-in secrets in memory.
    let mut left: Vec<String> = f.desktops.iter().filter(|d| d.state == "disconnected" && !d.user.is_empty()).map(|d| format!("{}\\{} (session {})", d.domain, d.user, d.session_id)).collect();
    if !left.is_empty() {
        left.sort();
        out.push(finding(
            "HF-ID-DISCONNECTED-SESSION",
            Severity::Low,
            "Signed-in session(s) left disconnected",
            left.join("; "),
            "The session's programs keep running and its sign-in secrets stay in memory, where an administrator of this machine (or an attacker who becomes one) can use them to act as that user elsewhere.",
            "Sign the sessions out, and set a time limit for disconnected sessions.",
            "T1563.002",
            "",
        ));
    }

    let mut gone: Vec<String> = f
        .profiles
        .iter()
        .filter(|p| !p.folder_exists || (p.name.is_none() && sid_origin(&p.sid, f.machine_sid.as_deref()) == "local"))
        .map(|p| format!("{} -> {}{}", p.sid, p.path, if p.folder_exists { " (account deleted)" } else { " (folder missing)" }))
        .collect();
    if !gone.is_empty() {
        gone.sort();
        out.push(finding(
            "HF-ID-ORPHAN-PROFILE",
            Severity::Info,
            "Profile(s) left over from accounts or folders that are gone",
            gone.join("; "),
            "Shows that an account existed here and was removed. Worth a look when nobody remembers it; a folder that remains may still hold that user's files and saved credentials.",
            "Remove leftover profiles once their files are not needed.",
            "",
            "",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: &str = "S-1-5-21-1-2-3";
    const NOW: u64 = 1_796_593_205; // 2026-12-06

    fn acct(name: &str, rid: u32) -> Account {
        Account { name: name.into(), rid, sid: Some(format!("{M}-{rid}")), enabled: true, password_required: true, ..Default::default() }
    }

    fn mem(sid: &str, name: Option<&str>) -> Member {
        Member { sid: sid.into(), name: name.map(String::from), kind: "user" }
    }

    fn grp(name: &str, sid: &str, members: Vec<Member>) -> Group {
        Group { name: name.into(), sid: Some(sid.into()), comment: String::new(), members }
    }

    fn ids(f: &Facts) -> Vec<&'static str> {
        let mut v: Vec<_> = judge(f, NOW).into_iter().map(|x| x.id).collect();
        v.sort_unstable();
        v
    }

    /// A stock, healthy PC: one user who is an administrator, built-ins disabled, default rights.
    fn healthy() -> Facts {
        let mut admin = acct("Administrator", 500);
        admin.enabled = false;
        let mut guest = acct("Guest", 501);
        (guest.enabled, guest.password_required) = (false, false);
        let mut alice = acct("alice", 1001);
        alice.last_logon = Some(NOW - 86_400);
        Facts {
            machine_sid: Some(M.into()),
            accounts: vec![admin, guest, alice],
            groups: vec![
                grp("Administrators", ADMINS, vec![mem(&format!("{M}-500"), Some("PC\\Administrator")), mem(&format!("{M}-1001"), Some("PC\\alice"))]),
                grp("Remote Desktop Users", "S-1-5-32-555", vec![]),
                grp("Backup Operators", "S-1-5-32-551", vec![]),
            ],
            policy: Some(Policy { min_length: 8, lockout_threshold: 10, ..Default::default() }),
            rights: Some(vec![
                Right { name: "SeDebugPrivilege", holders: vec![mem(ADMINS, Some("BUILTIN\\Administrators"))] },
                Right { name: "SeImpersonatePrivilege", holders: vec![mem(ADMINS, None), mem("S-1-5-19", None), mem("S-1-5-20", None), mem("S-1-5-6", None), mem("S-1-5-80-1-2-3-4-5", Some("NT SERVICE\\x"))] },
                Right { name: "SeTcbPrivilege", holders: vec![] },
            ]),
            desktops: vec![Desktop { session_id: 1, station: "Console".into(), user: "alice".into(), domain: "PC".into(), state: "active" }],
            profiles: vec![Profile { sid: format!("{M}-1001"), name: Some("PC\\alice".into()), path: "C:\\Users\\alice".into(), folder_exists: true, loaded: true, last_load: None }],
            ..Default::default()
        }
    }

    #[test]
    fn rights_given_by_hand_and_cloud_accounts_are_pointed_out() {
        let mut f = healthy();
        let rights = f.rights.as_mut().unwrap();
        // Stock holders of unjudged rights: nothing to say.
        rights.push(Right { name: "SeInteractiveLogonRight", holders: vec![mem(&format!("{M}-501"), Some("PC\\Guest")), mem(ADMINS, None), mem("S-1-5-32-545", None)] });
        rights.push(Right { name: "SeServiceLogonRight", holders: vec![mem("S-1-5-80-0", Some("NT SERVICE\\ALL SERVICES"))] });
        rights.push(Right { name: "SeDenyNetworkLogonRight", holders: vec![mem(&format!("{M}-1009"), Some("PC\\kiosk"))] });
        assert_eq!(ids(&f), Vec::<&str>::new());
        // A group somebody made, given the remote shutdown right; and a domain account allowed to run as a service.
        let rights = f.rights.as_mut().unwrap();
        rights.push(Right { name: "SeRemoteShutdownPrivilege", holders: vec![mem(ADMINS, None), mem(&format!("{M}-1004"), Some("PC\\Kiosk_Operators"))] });
        rights[4].holders.push(mem("S-1-5-21-9-9-9-1105", Some("CORP\\svc_sql")));
        f.accounts[2].source = "Microsoft account";
        let got = judge(&f, NOW);
        let by = |id: &str| got.iter().find(|x| x.id == id).unwrap_or_else(|| panic!("{id} missing: {got:?}"));
        let r = by("HF-ID-RIGHT-GIVEN-BY-HAND");
        assert_eq!((r.severity, r.evidence.as_str()), (Severity::Info, "SeServiceLogonRight: CORP\\svc_sql (S-1-5-21-9-9-9-1105) | SeRemoteShutdownPrivilege: PC\\Kiosk_Operators (S-1-5-21-1-2-3-1004)"));
        assert_eq!(by("HF-ID-CLOUD-LINKED-ACCOUNT").evidence, "alice (Microsoft account)");
        assert_eq!(got.len(), 2);
        // Every judged right is in the list that is read, and no right is listed twice.
        assert!(RIGHT_RULES.iter().all(|r| RIGHTS.contains(&r.name)));
        let mut names = RIGHTS.to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), RIGHTS.len());
    }

    #[test]
    fn ways_up_by_rights_and_groups() {
        let mut f = healthy();
        assert!(escalations(&f).is_empty());
        f.rights.as_mut().unwrap()[0].holders.push(mem(&format!("{M}-1005"), Some("PC\\bob")));
        f.groups[2].members.push(mem("S-1-5-32-545", Some("BUILTIN\\Users")));
        let got: Vec<_> = escalations(&f).into_iter().map(|s| (s.who.join(","), s.via, s.object)).collect();
        assert_eq!(got, [
            (format!("PC\\bob ({M}-1005)"), "holds a right that amounts to control of the machine", "SeDebugPrivilege (open any process, including the one that holds sign-in secrets)".to_string()),
            ("BUILTIN\\Users (S-1-5-32-545)".to_string(), "member of a group that amounts to control of the machine", "Backup Operators: read and overwrite any file".to_string()),
        ]);
    }

    #[test]
    fn a_healthy_pc_has_no_findings() {
        assert_eq!(ids(&healthy()), Vec::<&str>::new());
    }

    #[test]
    fn shared_checks_keep_the_shared_rating() {
        let mut f = healthy();
        f.accounts[1].enabled = true; // Guest on: enabled, and it needs no password
        let mut old = acct("temp", 1002);
        old.last_logon = Some(NOW - 181 * 86_400);
        let mut never = acct("never", 1003); // never signed in: not "unused", as in security_posture
        never.last_logon = None;
        f.accounts.extend([old, never]);
        let got = judge(&f, NOW);
        let by = |id: &str| got.iter().find(|x| x.id == id).unwrap_or_else(|| panic!("{id} missing"));
        let g = by("HF-ID-GUEST-ENABLED");
        assert_eq!((g.severity, g.title.as_str(), g.shared, g.evidence.as_str()), (Severity::Medium, "The Guest account is enabled", "guest_account", "Guest"));
        let n = by("HF-ID-NO-PASSWORD-REQUIRED");
        assert_eq!((n.severity, n.title.as_str(), n.shared, n.evidence.as_str()), (Severity::Medium, "Enabled account(s) that may have an empty password", "accounts_no_password_required", "Guest"));
        let u = by("HF-ID-UNUSED-ACCOUNT");
        assert_eq!((u.severity, u.title.as_str(), u.shared), (Severity::Low, "Enabled local account(s) not used for 180 days", "accounts_unused"));
        assert_eq!(u.evidence, "temp (last sign-in 2026-06-08)");
        assert_eq!(got.len(), 3);
    }

    #[test]
    fn administrators() {
        let mut f = healthy();
        f.accounts[0].enabled = true;
        f.accounts[0].password_age_days = Some(900);
        f.accounts[2].password_never_expires = true;
        f.groups[0].members.extend([mem("S-1-5-21-9-9-9-513", Some("CORP\\Domain Users")), mem("S-1-5-21-7-7-7-1105", None), mem("S-1-12-1-1-2-3-4", None)]);
        let got = judge(&f, NOW);
        assert_eq!(ids(&f), ["HF-ID-ADMIN-PASSWORD-NEVER-EXPIRES", "HF-ID-ADMINS-BROAD-GROUP", "HF-ID-ADMINS-ENTRA-PRINCIPAL", "HF-ID-ADMINS-UNRESOLVED-SID", "HF-ID-BUILTIN-ADMIN-ENABLED"]);
        let by = |id: &str| got.iter().find(|x| x.id == id).unwrap();
        assert_eq!((by("HF-ID-ADMINS-BROAD-GROUP").severity, by("HF-ID-ADMINS-BROAD-GROUP").evidence.as_str()), (Severity::Critical, "CORP\\Domain Users (S-1-5-21-9-9-9-513)"));
        assert_eq!(by("HF-ID-ADMINS-UNRESOLVED-SID").evidence, "S-1-5-21-7-7-7-1105"); // the Entra SID is not "unresolved"
        assert_eq!(by("HF-ID-ADMINS-ENTRA-PRINCIPAL").evidence, "S-1-12-1-1-2-3-4");
        assert_eq!(by("HF-ID-BUILTIN-ADMIN-ENABLED").evidence, "Administrator, password 900 days old");
        assert_eq!(by("HF-ID-ADMIN-PASSWORD-NEVER-EXPIRES").evidence, "alice"); // the built-in one is not flagged never-expires here
    }

    #[test]
    fn groups_policy_rights_sessions_profiles() {
        let mut f = healthy();
        f.groups[1].members.push(mem("S-1-5-11", Some("NT AUTHORITY\\Authenticated Users")));
        f.groups[2].members.push(mem(&format!("{M}-1005"), Some("PC\\bob")));
        f.policy = Some(Policy { min_length: 0, lockout_threshold: 0, ..Default::default() });
        let rights = f.rights.as_mut().unwrap();
        rights[0].holders.push(mem(&format!("{M}-1005"), Some("PC\\bob")));
        rights[1].holders.push(mem("S-1-5-32-545", Some("BUILTIN\\Users")));
        rights[2].holders.push(mem("S-1-5-80-1-2-3-4-5", Some("NT SERVICE\\x"))); // a service SID is not expected to hold SeTcb
        f.desktops.push(Desktop { session_id: 3, station: String::new(), user: "carol".into(), domain: "CORP".into(), state: "disconnected" });
        f.desktops.push(Desktop { session_id: 4, station: "Services".into(), user: String::new(), domain: String::new(), state: "disconnected" });
        f.profiles.push(Profile { sid: format!("{M}-1009"), name: None, path: "C:\\Users\\old".into(), folder_exists: true, loaded: false, last_load: None });
        f.profiles.push(Profile { sid: "S-1-5-21-9-9-9-1500".into(), name: None, path: "C:\\Users\\dom".into(), folder_exists: true, loaded: false, last_load: None }); // a domain user we cannot name: not an orphan
        let got = judge(&f, NOW);
        let ev = |id: &str| got.iter().filter(|x| x.id == id).map(|x| (x.severity, x.evidence.clone())).collect::<Vec<_>>();
        assert_eq!(ev("HF-ID-REMOTE-GROUP-BROAD"), [(Severity::High, "Remote Desktop Users: NT AUTHORITY\\Authenticated Users (S-1-5-11)".to_string())]);
        assert_eq!(ev("HF-ID-PRIVILEGED-GROUP-MEMBER"), [(Severity::Medium, format!("Backup Operators: PC\\bob ({M}-1005)"))]);
        assert_eq!((ev("HF-ID-NO-LOCKOUT").len(), ev("HF-ID-SHORT-PASSWORDS")[0].1.as_str()), (1, "minimum password length 0"));
        let r = ev("HF-ID-RIGHT-UNEXPECTED");
        assert_eq!(r.len(), 3, "{r:?}");
        assert!(r[0].0 == Severity::High && r[0].1.starts_with(&format!("SeDebugPrivilege: PC\\bob ({M}-1005) [lets the holder open any process")), "{r:?}");
        assert!(r[1].0 == Severity::Critical && r[1].1.starts_with("SeImpersonatePrivilege: BUILTIN\\Users (S-1-5-32-545)"), "{r:?}");
        assert!(r[2].1.starts_with("SeTcbPrivilege: NT SERVICE\\x"), "{r:?}");
        assert_eq!(ev("HF-ID-DISCONNECTED-SESSION")[0].1, "CORP\\carol (session 3)");
        assert_eq!(ev("HF-ID-ORPHAN-PROFILE")[0].1, format!("{M}-1009 -> C:\\Users\\old (account deleted)"));
    }

    #[test]
    fn origins_and_join_states() {
        assert_eq!(sid_origin(&format!("{M}-1001"), Some(M)), "local");
        assert_eq!(sid_origin("S-1-5-21-1-2-33-1001", Some(M)), "domain"); // a longer number is another machine or domain
        assert_eq!(sid_origin("S-1-5-21-9-9-9-1001", Some(M)), "domain");
        assert_eq!(sid_origin("S-1-12-1-1-2-3-4", Some(M)), "Entra");
        assert_eq!((sid_origin("S-1-5-32-544", None), sid_origin("S-1-5-18", None), sid_origin("S-1-5-80-1", None)), ("built-in", "well-known", "service"));
        assert_eq!(sid_origin("S-1-5-99-216390572-1995538116-3857911515-2404958512-2623887229", None), "service");
        let entra = |t| Some(Entra { join_type: t, ..Default::default() });
        assert_eq!(Join { workgroup: Some("WORKGROUP".into()), ..Default::default() }.state(), "workgroup");
        assert_eq!(Join { domain: Some("CORP".into()), ..Default::default() }.state(), "domain joined");
        assert_eq!(Join { domain: Some("CORP".into()), entra: entra("device joined"), ..Default::default() }.state(), "hybrid joined (domain and Entra)");
        assert_eq!(Join { entra: entra("device joined"), ..Default::default() }.state(), "Entra joined");
        assert_eq!(Join { entra: entra("workplace registered"), ..Default::default() }.state(), "workgroup, Entra registered");
    }

    #[test]
    fn the_defenders_own_privileged_accounts() {
        // The file: names, a SID, comments, a Notepad byte-order mark; the same account twice is one.
        let list = parse_privileged("\u{feff}# tier 0\r\nCORP\\da-ann\r\nbreakglass   # any domain\r\nS-1-5-21-9-9-9-500\r\ncorp\\DA-ANN\r\n\r\n", "list.txt").unwrap();
        assert_eq!(list, ["breakglass", "CORP\\da-ann", "S-1-5-21-9-9-9-500"]);
        assert!(parse_privileged("# nothing\n", "list.txt").unwrap_err().contains("names no account"));
        assert!(parse_privileged("CORP\\ops\\x\n", "list.txt").unwrap_err().contains("line 1"));
        assert!(parse_privileged("da-*\n", "list.txt").unwrap_err().contains("is not an account name"));
        assert_eq!(
            [listed(&list, "CORP", "DA-Ann", None), listed(&list, "OTHER", "da-ann", None), listed(&list, "PC", "Breakglass", None), listed(&list, "X", "y", Some("s-1-5-21-9-9-9-500")), listed(&list, "CORP", "", None), listed(&[], "CORP", "da-ann", None)],
            [true, false, true, true, false, false]
        );
        let logon = |domain: &str, user: &str, kind: &'static str, session: u32| Logon { user: user.into(), domain: domain.into(), sid: Some("S-1-5-21-9-9-9-1104".into()), kind, session_id: session, logon_time: Some(1_781_000_000), package: "Kerberos".into() };
        let profile = |sid: &str, name: &str| Profile { sid: sid.into(), name: Some(name.into()), path: format!(r"C:\Users\{}", name.rsplit('\\').next().unwrap()), folder_exists: true, loaded: false, last_load: None };
        let f = Facts {
            logons: vec![logon("CORP", "da-ann", "remote desktop", 2), logon("CORP", "da-ann", "network", 0), logon("CORP", "carol", "interactive", 1)],
            desktops: vec![Desktop { session_id: 3, station: String::new(), user: "breakglass".into(), domain: "PC".into(), state: "disconnected" }, Desktop { session_id: 2, station: "RDP-Tcp#0".into(), user: "da-ann".into(), domain: "CORP".into(), state: "active" }],
            profiles: vec![profile("S-1-5-21-9-9-9-1104", "CORP\\da-ann"), profile("S-1-5-21-9-9-9-1200", "CORP\\carol"), profile("S-1-5-21-9-9-9-500", "CORP\\Administrator")],
            privileged: list.clone(),
            ..Default::default()
        };
        let got = judge(&f, 1_781_100_000);
        let hit = got.iter().find(|x| x.id == "HF-ID-PRIVILEGED-SESSION").expect("the session finding");
        assert_eq!((hit.severity, hit.attack), (Severity::High, "T1003.001"));
        let since = crate::clock::iso(1_781_000_000);
        assert_eq!(hit.evidence, format!("CORP\\da-ann: network sign-in since {since} (a network sign-in leaves no reusable secret here) | CORP\\da-ann: remote desktop sign-in since {since} | PC\\breakglass: desktop session 3 (disconnected)"));
        let prof = got.iter().find(|x| x.id == "HF-ID-PRIVILEGED-PROFILE").expect("the profile finding");
        assert_eq!((prof.severity, prof.evidence.as_str()), (Severity::Medium, r"CORP\Administrator -> C:\Users\Administrator | CORP\da-ann -> C:\Users\da-ann"));
        // Only a network sign-in: said, one step lower. No list: nothing at all.
        let net = judge(&Facts { logons: vec![logon("CORP", "da-ann", "network", 0)], privileged: list, ..Default::default() }, 1_781_100_000);
        assert_eq!(net.iter().find(|x| x.id == "HF-ID-PRIVILEGED-SESSION").map(|x| x.severity), Some(Severity::Low));
        assert!(!judge(&Facts { privileged: vec![], ..f }, 1_781_100_000).iter().any(|x| x.id.starts_with("HF-ID-PRIVILEGED-S") || x.id == "HF-ID-PRIVILEGED-PROFILE"));
    }
}
