//! Stored credentials that let somebody move: to another machine on the network, up to an
//! administrator, or out to a cloud tenant (a Global Administrator's token). Where they lie, who
//! they belong to and who else can read them. Personal and developer secrets (package
//! registries, source hosting) are left alone on purpose: the aim is the network and this box. The judgement is here and is tested on any machine. No value
//! of a credential is ever kept or written: only where it is, what kind, and whose.

use crate::escalate::Step;
use crate::model::{Finding, Severity};

/// How usable what is stored is to somebody who can read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grade {
    /// Usable as it lies: plain text, or encoded in a way anybody can undo.
    Plain,
    /// Encrypted for the owner by Windows: of use to whoever runs as that user, not to a reader of the file.
    Protected,
    /// Not told apart: it may hold a usable credential.
    Unknown,
    /// No credential, only where the user connects to.
    Pointer,
}

impl Grade {
    pub fn name(self) -> &'static str {
        match self {
            Grade::Plain => "usable as it lies",
            Grade::Protected => "encrypted for its owner",
            Grade::Unknown => "not told apart",
            Grade::Pointer => "names of hosts only",
        }
    }
}

/// One place credentials are kept.
#[derive(Clone, Debug)]
pub struct Store {
    /// What it is: "Azure CLI sign-in tokens", "SSH private key", ...
    pub kind: &'static str,
    /// True for sign-in tokens of a cloud directory or platform (Azure, AWS, Google).
    pub cloud: bool,
    /// Whose: "PC\ann (S-1-5-21-...)", or the SID.
    pub owner: String,
    /// The file or registry key.
    pub path: String,
    /// What was seen, never a value: "3 sessions with a saved password".
    pub detail: String,
    pub grade: Grade,
    /// Who below administrator level, other than the owner, can read it.
    pub others: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// WDigest's UseLogonCredential: 1 keeps every signed-in user's password in memory in plain text.
    pub wdigest: Option<u32>,
    /// LSA protection (RunAsPPL): 1 or 2 is on.
    pub run_as_ppl: Option<u32>,
    /// How many domain sign-ins are kept for use without the domain (text, as stored).
    pub cached_logons: Option<String>,
    /// Group Policy preference files kept on the box that hold a password, with who below
    /// administrator level can read each.
    pub gpp: Vec<(String, Vec<String>)>,
    pub stores: Vec<Store>,
    /// Microsoft Entra Connect (directory synchronisation) is installed here.
    pub sync_server: bool,
    /// PowerShell modules for administering a tenant or a domain that are installed, with where:
    /// a sign that accounts used on this machine are privileged ones.
    pub admin_modules: Vec<String>,
}

/// Whether a Group Policy preference file sets a password (`cpassword="..."`, not empty). The
/// key that encrypts these is published, so the password is as good as plain.
pub fn gpp_has_password(text: &str) -> bool {
    text.split("cpassword=\"").skip(1).any(|rest| rest.split('"').next().is_some_and(|v| !v.trim().is_empty()))
}

fn base64(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// Whether an SSH private key file is protected by a passphrase. None: not a private key.
pub fn ssh_key_protected(text: &str) -> Option<bool> {
    if !text.contains("PRIVATE KEY-----") {
        return None;
    }
    if text.contains("BEGIN OPENSSH PRIVATE KEY") {
        // "openssh-key-v1\0", then the cipher's name as a length and text: "none" is no passphrase.
        let body: String = text.lines().filter(|l| !l.starts_with("-----")).take(3).collect();
        let raw = base64(&body);
        let rest = raw.strip_prefix(b"openssh-key-v1\0")?;
        let len = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        return Some(rest.get(4..4 + len)? != b"none");
    }
    // The older formats say so in the text.
    Some(text.contains("ENCRYPTED"))
}

/// How many lines of a command history look like they carry a password or key. The lines
/// themselves are not kept.
pub fn history_hits(text: &str) -> u32 {
    const WORDS: &[&str] = &["password", "passwd", "-pass ", "-pw ", "secret", "apikey", "api_key", "token", "convertto-securestring", "net user ", "cmdkey", "-credential", "bearer "];
    text.lines().filter(|l| {
        let l = l.to_lowercase();
        WORDS.iter().any(|w| l.contains(w))
    }).count() as u32
}

/// What a file of a known name holds, by a look at its text: (what was seen, how usable).
/// None: nothing of interest in it.
pub fn look(kind: &str, text: &str) -> Option<(String, Grade)> {
    let lower = text.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| lower.contains(w));
    match kind {
        "ssh" => ssh_key_protected(text).map(|p| if p { ("private key with a passphrase".into(), Grade::Protected) } else { ("private key WITHOUT a passphrase".into(), Grade::Plain) }),
        "aws" => has(&["aws_secret_access_key", "aws_session_token"]).then(|| ("access key(s)".into(), Grade::Plain)),
        "kube" => has(&["token:", "client-key-data:", "password:"]).then(|| ("cluster credential(s)".into(), Grade::Plain)),
        "filezilla" => has(&["<pass"]).then(|| ("saved server password(s)".into(), Grade::Plain)),
        "azure-json" => has(&["\"secret\"", "refresh_token", "refreshtoken", "accesstoken", "access_token"]).then(|| ("sign-in tokens in plain text".into(), Grade::Plain)),
        "history" => match history_hits(text) {
            0 => None,
            n => Some((format!("{n} line(s) that look like they carry a password or key"), Grade::Plain)),
        },
        _ => None,
    }
}

fn finding(id: &'static str, severity: Severity, title: &str, evidence: String, why: &'static str, fix: &'static str, attack: &'static str) -> Finding {
    Finding { id, severity, title: title.into(), evidence, why, fix, attack, section: "credentials", shared: "" }
}

fn line(s: &Store) -> String {
    format!("{}: {} ({}; of {})", s.kind, s.path, s.detail, s.owner)
}

/// Ways from one account to another through credentials somebody else can read.
pub fn escalations(f: &Facts) -> Vec<Step> {
    let mut out = Vec::new();
    for (file, who) in f.gpp.iter().filter(|(_, who)| !who.is_empty()) {
        out.push(Step { who: who.clone(), becomes: "the account whose password the policy sets (often a local administrator, the same on many machines)".into(), via: "a Group Policy file holds a password", object: file.clone(), when: "at once" });
    }
    for s in f.stores.iter().filter(|s| !s.others.is_empty() && matches!(s.grade, Grade::Plain | Grade::Unknown)) {
        out.push(Step { who: s.others.clone(), becomes: format!("{} (wherever that credential is accepted)", s.owner), via: "another user's stored credentials can be read", object: format!("{}: {}", s.kind, s.path), when: "at once" });
    }
    out
}

pub fn judge(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    if f.wdigest == Some(1) {
        out.push(finding(
            "HF-CRED-WDIGEST",
            Severity::High,
            "Windows keeps signed-in users' passwords in memory in plain text",
            "WDigest UseLogonCredential=1".into(),
            "With this set, whoever gets administrator rights on the machine can read the password of everybody signed in, a domain administrator's included. Windows has had it off by default since 8.1; attackers turn it on and wait.",
            "Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\\UseLogonCredential to 0, and find out who set it to 1.",
            "T1003.001",
        ));
    }
    if !matches!(f.run_as_ppl, Some(1 | 2)) {
        out.push(finding(
            "HF-CRED-LSA-UNPROTECTED",
            Severity::Low,
            "LSA protection is off",
            format!("RunAsPPL {}", f.run_as_ppl.map_or("not set".into(), |n| format!("= {n}"))),
            "The process that holds everybody's sign-in secrets can be read by any program with administrator rights. With protection on, the usual credential-dumping tools fail.",
            "Turn on LSA protection: Windows Security > Device security > Core isolation > Local Security Authority protection, or RunAsPPL=1 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa, then restart.",
            "T1003.001",
        ));
    }
    if !f.gpp.is_empty() {
        out.push(finding(
            "HF-CRED-GPP-PASSWORD",
            Severity::High,
            "Group Policy file(s) on this machine hold a password",
            f.gpp.iter().map(|(file, who)| if who.is_empty() { format!("{file} (administrators only)") } else { format!("{file} (readable by {})", who.join(", ")) }).collect::<Vec<_>>().join(" | "),
            "Group Policy preferences could set passwords (local accounts, services, tasks, drive maps). They are encrypted with a key Microsoft published, so anybody who reads the file has the password, and the same policy usually reaches many machines.",
            "Remove the password from the policy on the domain (Microsoft's KB2962486 explains how to find them all), change that password everywhere, and delete the cached file.",
            "T1552.006",
        ));
    }
    if f.sync_server {
        out.push(finding(
            "HF-CRED-ENTRA-CONNECT",
            Severity::Medium,
            "This machine synchronises the domain with Microsoft Entra ID",
            "the ADSync service is installed (Microsoft Entra Connect)".into(),
            "Its service accounts can read every password hash in the domain and write to the cloud directory. Whoever becomes administrator on this machine can take both the domain and the tenant, so it must be guarded like a domain controller.",
            "Treat it as a top-tier server: only domain administrators sign in, no other software, no browsing, every way up in this report closed first.",
            "T1003.006",
        ));
    }
    if !f.admin_modules.is_empty() {
        out.push(finding(
            "HF-CRED-ADMIN-TOOLS",
            Severity::Info,
            "Tools for administering a cloud tenant or a domain are installed",
            f.admin_modules.join(" | "),
            "Somebody administers a tenant or a domain from this machine, so the accounts that sign in here are likely privileged ones (a Global Administrator, a domain administrator). That makes every way up on this machine a way to the tenant or the domain. Which roles the accounts hold cannot be seen from here.",
            "Check the roles of the accounts used here. Do privileged work from a dedicated admin machine that is not used for mail or browsing.",
            "T1078.004",
        ));
    }
    let open: Vec<String> = f.stores.iter().filter(|s| !s.others.is_empty() && matches!(s.grade, Grade::Plain | Grade::Unknown)).map(|s| format!("{} (readable by {})", line(s), s.others.join(", "))).collect();
    if !open.is_empty() {
        out.push(finding(
            "HF-CRED-READABLE-BY-OTHERS",
            Severity::High,
            "Stored credentials of one user can be read by other users",
            open.join(" | "),
            "Whoever can read the file can act as its owner wherever the credential is accepted: another server, a cloud account, a code repository.",
            "Restrict the file to its owner (icacls <file> /inheritance:r /grant:r <owner>:F), then replace the credential: assume it was copied.",
            "T1552.001",
        ));
    }
    let cloud: Vec<String> = f.stores.iter().filter(|s| s.cloud && s.grade != Grade::Pointer).map(line).collect();
    if !cloud.is_empty() {
        out.push(finding(
            "HF-CRED-CLOUD-TOKENS",
            Severity::Medium,
            "Cloud sign-in tokens are stored on this machine",
            cloud.join(" | "),
            "These let a program act as the user in the cloud without a password or a second factor, for as long as the token lasts. What the account may do there cannot be seen from this machine: if it is a Global Administrator or holds another privileged role, whoever takes this machine or this user takes the tenant.",
            "Check each account's roles in the cloud. Do privileged work from a separate admin account on a separate machine, sign out of the tool when done (az logout, Disconnect-AzAccount, aws sso logout), and revoke the sessions if this machine is in doubt.",
            "T1528",
        ));
    }
    let plain: Vec<String> = f.stores.iter().filter(|s| !s.cloud && s.grade == Grade::Plain && s.kind != "PowerShell command history").map(line).collect();
    if !plain.is_empty() {
        out.push(finding(
            "HF-CRED-PLAIN-STORED",
            Severity::Medium,
            "Passwords or keys are stored in a form anybody who reads them can use",
            plain.join(" | "),
            "Nothing protects these beyond the file's permissions: malware running as the user, a backup, or anybody with administrator rights has them, and each one opens another system.",
            "Give SSH keys a passphrase (ssh-keygen -p), use a credential manager instead of files with saved passwords, and remove saved passwords from tools that keep them weakly protected.",
            "T1552.001",
        ));
    }
    let history: Vec<String> = f.stores.iter().filter(|s| s.kind == "PowerShell command history").map(|s| format!("{} ({}; of {})", s.path, s.detail, s.owner)).collect();
    if !history.is_empty() {
        out.push(finding(
            "HF-CRED-PS-HISTORY",
            Severity::Low,
            "PowerShell command history may hold passwords typed on the command line",
            history.join(" | "),
            "PowerShell keeps every command typed, for good, in a text file. Passwords given as arguments stay there. The lines are not copied into this report.",
            "Read the file, change any password found in it, and delete those lines.",
            "T1552.001",
        ));
    }
    let moves: Vec<String> = f.stores.iter().filter(|s| matches!(s.grade, Grade::Pointer | Grade::Protected) && !s.cloud).map(line).collect();
    if !moves.is_empty() {
        out.push(finding(
            "HF-CRED-SAVED-CONNECTIONS",
            Severity::Info,
            "Saved connections and protected credentials: where this machine's users can go from here",
            moves.join(" | "),
            "These show which other systems the users of this machine reach, and where Windows holds a saved credential for them. Whoever runs as the user can use the protected ones without knowing the password.",
            "Nothing to fix by itself. Remove saved credentials that are no longer needed (Credential Manager; the tool's own list of sessions).",
            "T1021",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(kind: &'static str, cloud: bool, grade: Grade, others: &[&str]) -> Store {
        Store { kind, cloud, owner: "PC\\ann (S-1-5-21-1-2-3-1001)".into(), path: r"C:\Users\ann\x".into(), detail: "d".into(), grade, others: others.iter().map(|s| s.to_string()).collect() }
    }

    #[test]
    fn what_a_file_holds() {
        assert!(gpp_has_password(r#"<Properties action="U" userName="Administrator" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw"/>"#));
        assert!(!gpp_has_password(r#"<Properties cpassword="" userName="x"/>"#) && !gpp_has_password("<Groups/>"));
        // A real-format OpenSSH key header: cipher "none" is no passphrase, "aes256-ctr" is one.
        let open = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n";
        let locked = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABD\n-----END OPENSSH PRIVATE KEY-----\n";
        assert_eq!((ssh_key_protected(open), ssh_key_protected(locked)), (Some(false), Some(true)));
        assert_eq!(ssh_key_protected("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"), Some(true));
        assert_eq!(ssh_key_protected("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n"), Some(false));
        assert_eq!(ssh_key_protected("ssh-ed25519 AAAA ann@pc"), None);
        assert_eq!(history_hits("ls\nnet user bob Hunter2 /add\n$p = ConvertTo-SecureString 'x' -AsPlainText\ncd ..\n"), 2);
        assert_eq!(look("history", "dir\ncd x\n"), None);
        assert_eq!(look("aws", "[default]\naws_access_key_id=AKIA\naws_secret_access_key=abc\n").unwrap().1, Grade::Plain);
        assert!(look("aws", "[profile x]\nregion=eu\n").is_none());
        assert_eq!(look("ssh", open).unwrap(), ("private key WITHOUT a passphrase".to_string(), Grade::Plain));
    }

    #[test]
    fn what_is_pointed_out() {
        let quiet = Facts { run_as_ppl: Some(1), wdigest: Some(0), ..Default::default() };
        assert!(judge(&quiet).is_empty() && escalations(&quiet).is_empty());
        let users = "BUILTIN\\Users (S-1-5-32-545)";
        let f = Facts {
            wdigest: Some(1),
            run_as_ppl: None,
            cached_logons: None,
            gpp: vec![(r"C:\ProgramData\Microsoft\Group Policy\History\{x}\Machine\Preferences\Groups\Groups.xml".into(), vec![users.into()])],
            stores: vec![
                store("Azure CLI sign-in tokens", true, Grade::Protected, &[]),
                store("SSH private key", false, Grade::Plain, &[users]),
                store("SSH private key", false, Grade::Protected, &[users]),
                store("PowerShell command history", false, Grade::Plain, &[]),
                store("Remote Desktop: saved servers", false, Grade::Pointer, &[]),
            ],
            ..Default::default()
        };
        let admin = Facts { run_as_ppl: Some(1), sync_server: true, admin_modules: vec![r"Az.Accounts (C:\Program Files\WindowsPowerShell\Modules)".into()], ..Default::default() };
        assert_eq!(judge(&admin).iter().map(|x| x.id).collect::<Vec<_>>(), ["HF-CRED-ENTRA-CONNECT", "HF-CRED-ADMIN-TOOLS"]);
        let ids: Vec<_> = judge(&f).iter().map(|x| (x.id, x.severity)).collect();
        assert_eq!(ids, [
            ("HF-CRED-WDIGEST", Severity::High),
            ("HF-CRED-LSA-UNPROTECTED", Severity::Low),
            ("HF-CRED-GPP-PASSWORD", Severity::High),
            ("HF-CRED-READABLE-BY-OTHERS", Severity::High),
            ("HF-CRED-CLOUD-TOKENS", Severity::Medium),
            ("HF-CRED-PLAIN-STORED", Severity::Medium),
            ("HF-CRED-PS-HISTORY", Severity::Low),
            ("HF-CRED-SAVED-CONNECTIONS", Severity::Info),
        ]);
        // A key with a passphrase that others can read is no way to its owner; the open one is.
        let up: Vec<_> = escalations(&f).into_iter().map(|s| (s.via, s.becomes)).collect();
        assert_eq!(up.len(), 2);
        assert_eq!(up[0].0, "a Group Policy file holds a password");
        assert_eq!(up[1], ("another user's stored credentials can be read", "PC\\ann (S-1-5-21-1-2-3-1001) (wherever that credential is accepted)".to_string()));
    }
}
