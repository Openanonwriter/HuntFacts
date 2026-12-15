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
    /// Copies of the password hives, dumps of the sign-in process and copies of the directory
    /// database found in the folders such things are left in.
    pub secret_copies: Vec<SecretCopy>,
    /// How many files were looked at for that, and whether the look ran out of time.
    pub secret_files_checked: u64,
    pub secret_check_cut_short: bool,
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

/// A file that holds sign-in secrets of the whole machine, lying where such a file has no
/// business: a copy of a password hive, a memory dump of the sign-in process, a copy of the
/// directory database.
#[derive(Clone, Debug, PartialEq)]
pub struct SecretCopy {
    pub path: String,
    /// "SAM", "SECURITY", "SYSTEM", "LSASS dump" or "NTDS".
    pub kind: &'static str,
    pub len: u64,
    /// Seconds since 1970, when the file system gave it.
    pub modified: Option<u64>,
    /// Who below administrator level can read it.
    pub others: Vec<String>,
}

/// Whether a file is a copy of one of the hives that hold the machine's sign-in secrets, from
/// its first bytes and its name. A registry hive starts with "regf" and carries the end of its
/// own original path at byte 48; where that is empty the file's name decides.
pub fn hive_copy_kind(name: &str, head: &[u8]) -> Option<&'static str> {
    if head.get(..4) != Some(b"regf") {
        return None;
    }
    let inner: String = head.get(48..112).map(|b| String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect::<Vec<_>>())).unwrap_or_default();
    let stem = |s: &str| s.rsplit(['\\', '/']).next().unwrap_or("").split('.').next().unwrap_or("").to_uppercase();
    // The hive's own record of what it is decides; only a hive that carries none is judged by its file's name.
    match (if inner.trim().is_empty() { stem(name) } else { stem(&inner) }).as_str() {
        "SAM" => Some("SAM"),
        "SECURITY" => Some("SECURITY"),
        "SYSTEM" => Some("SYSTEM"),
        _ => None,
    }
}

/// The names of a registry hive file's top-level keys, read from the file itself. `read` gives
/// `len` bytes at an offset. None when the file is not a hive or is damaged. At most 64 names.
pub fn hive_top_keys(read: &mut dyn FnMut(u64, usize) -> Option<Vec<u8>>) -> Option<Vec<String>> {
    let u16_at = |b: &[u8], at: usize| b.get(at..at + 2).map(|x| u16::from_le_bytes([x[0], x[1]]) as usize);
    let u32_at = |b: &[u8], at: usize| b.get(at..at + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]));
    let header = read(0, 0x28)?;
    if header.get(..4) != Some(b"regf") {
        return None;
    }
    // Every offset in a hive counts from byte 4096, and each cell starts with its own size.
    fn cell(offset: u32) -> u64 {
        0x1000u64 + u64::from(offset) + 4
    }
    // A key record ("nk"): how many subkeys, where their list is, and its own name.
    fn key(read: &mut dyn FnMut(u64, usize) -> Option<Vec<u8>>, offset: u32) -> Option<(u32, u32, String)> {
        let u16_at = |b: &[u8], at: usize| b.get(at..at + 2).map(|x| u16::from_le_bytes([x[0], x[1]]) as usize);
        let u32_at = |b: &[u8], at: usize| b.get(at..at + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]));
        let nk = read(cell(offset), 0x4C)?;
        if nk.get(..2) != Some(b"nk") {
            return None;
        }
        let (flags, len) = (u16_at(&nk, 2)?, u16_at(&nk, 0x48)?.min(512));
        let raw = read(cell(offset) + 0x4C, len)?;
        // Flag 0x20: the name is stored one byte per character.
        let name = if flags & 0x20 != 0 { raw.iter().map(|c| *c as char).collect() } else { String::from_utf16_lossy(&raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()) };
        Some((u32_at(&nk, 0x14)?, u32_at(&nk, 0x1C)?, name))
    }
    let (count, list, _) = key(read, u32_at(&header, 0x24)?)?;
    if count == 0 {
        return Some(Vec::new());
    }
    // The list of subkeys: "lf" and "lh" hold (offset, hint) pairs, "li" offsets, "ri" further lists.
    let mut offsets: Vec<u32> = Vec::new();
    let mut lists = vec![list];
    while let Some(at) = lists.pop() {
        let head = read(cell(at), 4)?;
        let n = u16_at(&head, 2)?.min(1024);
        let (step, nested) = match head.get(..2)? {
            b"lf" | b"lh" => (8, false),
            b"li" => (4, false),
            b"ri" => (4, true),
            _ => return None,
        };
        let body = read(cell(at) + 4, n * step)?;
        for i in 0..n {
            let o = u32_at(&body, i * step)?;
            if nested {
                lists.push(o);
            } else if offsets.len() < 64 {
                offsets.push(o);
            }
        }
        if lists.len() > 64 {
            return None;
        }
    }
    let mut names: Vec<String> = offsets.into_iter().filter_map(|o| key(read, o).map(|k| k.2)).collect();
    names.sort_by_key(|n| n.to_lowercase());
    Some(names)
}

/// Which of the hives that hold sign-in secrets a hive is, by its top-level keys: what no
/// renaming of the file changes.
pub fn hive_kind_by_keys(keys: &[String]) -> Option<&'static str> {
    let has = |name: &str| keys.iter().any(|k| k.eq_ignore_ascii_case(name));
    if keys.len() == 1 && has("SAM") {
        Some("SAM")
    } else if has("Policy") && (has("RXACT") || has("Cache")) {
        Some("SECURITY")
    } else if has("Select") && keys.iter().any(|k| k.to_lowercase().starts_with("controlset")) {
        Some("SYSTEM")
    } else {
        None
    }
}

/// Whether a file is a copy of a domain controller's directory database, by name and first bytes.
pub fn ntds_copy(name: &str, head: &[u8]) -> bool {
    name.eq_ignore_ascii_case("ntds.dit") && head.get(4..8) == Some(&[0xEF, 0xCD, 0xAB, 0x89])
}

/// For a memory dump (a file that starts with "MDMP"): the program the dump is of, read from
/// the dump's own list of loaded modules, whose first entry is the program itself. `read`
/// gives `len` bytes at an offset of the file. None when the file is not such a dump or the
/// list cannot be read. A dump's name says nothing: one of the sign-in process is usually renamed.
pub fn dump_of(read: &mut dyn FnMut(u64, usize) -> Option<Vec<u8>>) -> Option<String> {
    let u32_at = |b: &[u8], at: usize| b.get(at..at + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]));
    let header = read(0, 32)?;
    if header.get(..4) != Some(b"MDMP") {
        return None;
    }
    let (streams, directory) = (u32_at(&header, 8)?.min(256) as usize, u64::from(u32_at(&header, 12)?));
    let entries = read(directory, streams * 12)?;
    // Stream type 4 is the module list: a count, then one 108-byte record per module.
    let list = (0..streams).find(|i| u32_at(&entries, i * 12) == Some(4)).and_then(|i| u32_at(&entries, i * 12 + 8))?;
    let first = read(u64::from(list), 4 + 108)?;
    if u32_at(&first, 0)? == 0 {
        return None;
    }
    // The module's name: a length in bytes, then UTF-16.
    let name_at = u64::from(u32_at(&first, 4 + 20)?);
    let len = (u32_at(&read(name_at, 4)?, 0)? as usize).min(1040);
    let raw = read(name_at + 4, len)?;
    Some(String::from_utf16_lossy(&raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()))
}

/// True when a dump is of the Windows sign-in process.
pub fn is_lsass(program: &str) -> bool {
    program.rsplit(['\\', '/']).next().is_some_and(|n| n.eq_ignore_ascii_case("lsass.exe"))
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
        "rdp" => {
            // A saved connection: where to, as whom, and whether a password is saved in it.
            let get = |key: &str| text.lines().find_map(|l| l.trim().strip_prefix(key)).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
            let host = get("full address:s:")?;
            let saved = text.lines().any(|l| l.trim().len() > 20 && l.trim_start().to_lowercase().starts_with("password 51:b:"));
            let detail = format!("to {host}{}{}{}", get("username:s:").map(|u| format!(" as {u}")).unwrap_or_default(), get("gatewayhostname:s:").map(|g| format!(" through gateway {g}")).unwrap_or_default(), if saved { ", with a saved password" } else { "" });
            Some((detail, if saved { Grade::Protected } else { Grade::Pointer }))
        }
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
    // Copies of what holds every account's sign-in secrets, lying in ordinary folders.
    let copy = |c: &SecretCopy| format!("{} ({} bytes{}{})", c.path, c.len, c.modified.map(|t| format!("; last written {}", crate::clock::iso(t))).unwrap_or_default(), if c.others.is_empty() { String::new() } else { format!("; readable by {}", c.others.join(", ")) });
    let hives: Vec<&SecretCopy> = f.secret_copies.iter().filter(|c| matches!(c.kind, "SAM" | "SECURITY" | "SYSTEM")).collect();
    if !hives.is_empty() {
        let only_system = hives.iter().all(|c| c.kind == "SYSTEM");
        out.push(finding(
            "HF-CRED-HIVE-COPY",
            if only_system { Severity::Low } else { Severity::High },
            if only_system { "A copy of the SYSTEM registry hive lies outside Windows' own folder" } else { "A copy of the machine's password database lies in an ordinary folder" },
            hives.iter().map(|c| format!("{} hive: {}", c.kind, copy(c))).collect::<Vec<_>>().join(" | "),
            "The SAM hive holds the password hashes of every local account and the SECURITY hive holds cached domain sign-ins and service passwords; the SYSTEM hive holds the key that unlocks both. Windows keeps the live files locked. A copy has no such protection: whoever can read it takes it away and works on it elsewhere. Saving these hives is the standard first step of credential theft; a backup tool's copy looks the same and is as dangerous.",
            "Find out who made the copy and when (the timeline, and the folder's other contents). Delete it securely. If it is not explained, treat every local account's password, and every account that signed in on this machine, as known to somebody else.",
            "T1003.002",
        ));
    }
    let dumps: Vec<String> = f.secret_copies.iter().filter(|c| c.kind == "LSASS dump").map(copy).collect();
    if !dumps.is_empty() {
        out.push(finding(
            "HF-CRED-LSASS-DUMP",
            Severity::High,
            "A memory dump of the Windows sign-in process lies on the disk",
            dumps.join(" | "),
            "The sign-in process (LSASS) holds what is needed to act as every account signed in on the machine. A dump of its memory is that material in a file, and it is what credential-theft tools produce to carry away. The file says itself which process it is a dump of; its name does not matter and is usually changed.",
            "Find out who made it and when. Delete it securely, and change the password of every account that was signed in on this machine at that time.",
            "T1003.001",
        ));
    }
    let ntds: Vec<String> = f.secret_copies.iter().filter(|c| c.kind == "NTDS").map(copy).collect();
    if !ntds.is_empty() {
        out.push(finding(
            "HF-CRED-NTDS-COPY",
            Severity::High,
            "A copy of an Active Directory database lies on this machine",
            ntds.join(" | "),
            "ntds.dit is a domain controller's database: every account of the domain and its password hash. A copy outside a domain controller's own data folder means somebody took the whole domain's credentials.",
            "Find out where it came from. If it is not a deliberate, protected backup, the domain's accounts have to be treated as compromised (including the krbtgt account).",
            "T1003.003",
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
/// Tests only. A hive file built by hand from the documented layout, with the given top-level keys:
/// header, one bin, a root key record, a subkey list and one key record per name.
pub(crate) fn hive_file(keys: &[&str], list_kind: &[u8; 2]) -> Vec<u8> {
    let mut b = vec![0u8; 0x1000 + 0x400 + keys.len() * 0x100];
    b[..4].copy_from_slice(b"regf");
    b[0x24..0x28].copy_from_slice(&0x20u32.to_le_bytes()); // the root key's cell
    b[0x1000..0x1004].copy_from_slice(b"hbin");
    let nk = |b: &mut Vec<u8>, at: usize, name: &str, subkeys: u32, list: u32| {
        let d = 0x1000 + at + 4;
        b[d..d + 2].copy_from_slice(b"nk");
        b[d + 2..d + 4].copy_from_slice(&0x20u16.to_le_bytes());
        b[d + 0x14..d + 0x18].copy_from_slice(&subkeys.to_le_bytes());
        b[d + 0x1C..d + 0x20].copy_from_slice(&list.to_le_bytes());
        b[d + 0x48..d + 0x4A].copy_from_slice(&(name.len() as u16).to_le_bytes());
        b[d + 0x4C..d + 0x4C + name.len()].copy_from_slice(name.as_bytes());
    };
    nk(&mut b, 0x20, "ROOT", keys.len() as u32, 0x200);
    let l = 0x1000 + 0x200 + 4;
    b[l..l + 2].copy_from_slice(list_kind);
    b[l + 2..l + 4].copy_from_slice(&(keys.len() as u16).to_le_bytes());
    let step = if list_kind == b"li" { 4 } else { 8 };
    for (i, name) in keys.iter().enumerate() {
        let at = 0x400 + i * 0x100;
        b[l + 4 + i * step..l + 8 + i * step].copy_from_slice(&(at as u32).to_le_bytes());
        nk(&mut b, at, name, 0, 0);
    }
    b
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

    #[test]
    fn copies_of_what_holds_the_sign_in_secrets() {
        // A registry hive: "regf", and at byte 48 the end of its own original path in UTF-16.
        let hive = |inner: &str| {
            let mut b = b"regf".to_vec();
            b.resize(48, 0);
            b.extend(inner.encode_utf16().flat_map(|u| u.to_le_bytes()));
            b.resize(4096, 0);
            b
        };
        assert_eq!(hive_copy_kind("backup1.tmp", &hive(r"emRoot\System32\Config\SAM")), Some("SAM"));
        // The field holds the last 32 characters of the path, as Windows writes it.
        assert_eq!(hive_copy_kind("x", &hive(r"emRoot\System32\Config\SECURITY")), Some("SECURITY"));
        // No path inside (as some tools write it): the file's own name decides.
        assert_eq!((hive_copy_kind("system.save", &hive("")), hive_copy_kind("SAM", &hive("")), hive_copy_kind("notes.hiv", &hive(""))), (Some("SYSTEM"), Some("SAM"), None));
        // A user's own hive, and a file that is only named like one, are not it.
        assert_eq!((hive_copy_kind("sam.save", &hive(r"\??\C:\Users\ann\ntuser.dat")), hive_copy_kind("sam.save", b"not a hive at all, just a name"), hive_copy_kind("sam", b"")), (None, None, None));
        let mut ese = vec![0u8; 16];
        ese[4..8].copy_from_slice(&[0xEF, 0xCD, 0xAB, 0x89]);
        assert_eq!((ntds_copy("NTDS.dit", &ese), ntds_copy("other.dit", &ese), ntds_copy("ntds.dit", b"regf....")), (true, false, false));

        // A memory dump, laid out as Windows writes one: header, stream directory, module list, name.
        let dump = |program: &str| {
            let name: Vec<u8> = program.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            let mut b = b"MDMP".to_vec();
            b.extend([0x93, 0xA7, 0, 0]);
            b.extend(2u32.to_le_bytes()); // two streams
            b.extend(32u32.to_le_bytes()); // the directory follows the header
            b.resize(32, 0);
            for (kind, size, at) in [(3u32, 0u32, 0u32), (4, 112, 56)] {
                b.extend(kind.to_le_bytes());
                b.extend(size.to_le_bytes());
                b.extend(at.to_le_bytes());
            }
            b.extend(1u32.to_le_bytes()); // one module, at byte 56
            let mut module = vec![0u8; 108];
            module[20..24].copy_from_slice(&168u32.to_le_bytes());
            b.extend(module);
            b.extend((name.len() as u32).to_le_bytes()); // the name, at byte 168
            b.extend(name);
            b
        };
        let read_from = |bytes: Vec<u8>| move |at: u64, len: usize| bytes.get(at as usize..at as usize + len).map(<[u8]>::to_vec);
        let of = |bytes: Vec<u8>| dump_of(&mut read_from(bytes));
        assert_eq!(of(dump(r"C:\Windows\System32\lsass.exe")).as_deref(), Some(r"C:\Windows\System32\lsass.exe"));
        assert_eq!(of(dump(r"C:\Program Files\App\app.exe")).as_deref(), Some(r"C:\Program Files\App\app.exe"));
        assert_eq!([is_lsass(r"C:\Windows\System32\lsass.exe"), is_lsass(r"C:\WINDOWS\system32\LSASS.EXE"), is_lsass(r"C:\Tools\notlsass.exe"), is_lsass(r"C:\lsass.exe.bak"), is_lsass("")], [true, true, false, false, false]);
        // Not a dump, and a dump cut short anywhere: no answer and no crash.
        assert_eq!(of(b"MZ this is a program, not a dump of one, padded to be long enough".to_vec()), None);
        let whole = dump(r"C:\Windows\System32\lsass.exe");
        for cut in 0..whole.len() {
            let _ = of(whole[..cut].to_vec());
        }
        assert_eq!(of(whole[..100].to_vec()), None);

        // A saved Remote Desktop connection, as the Remote Desktop client writes it.
        let rdp = "screen mode id:i:2\r\nfull address:s:files01.corp.example\r\nusername:s:CORP\\ann\r\ngatewayhostname:s:gw.example.org\r\npassword 51:b:01000000D08C9DDF0115D1118C7A00C04FC297EB01000000\r\n";
        assert_eq!(look("rdp", rdp), Some((r"to files01.corp.example as CORP\ann through gateway gw.example.org, with a saved password".to_string(), Grade::Protected)));
        assert_eq!(look("rdp", "full address:s:10.1.2.9\r\nprompt for credentials:i:1\r\n"), Some(("to 10.1.2.9".to_string(), Grade::Pointer)));
        assert_eq!((look("rdp", "screen mode id:i:2\r\n"), look("rdp", "")), (None, None));

        let c = |kind: &'static str, path: &str, others: &[&str]| SecretCopy { path: path.into(), kind, len: 65_536, modified: Some(1_800_000_000), others: others.iter().map(|s| s.to_string()).collect() };
        let got = judge(&Facts { wdigest: Some(0), run_as_ppl: Some(1), secret_copies: vec![c("SAM", r"C:\Users\Public\s.tmp", &["BUILTIN\\Users (S-1-5-32-545)"]), c("SYSTEM", r"C:\Users\Public\y.tmp", &[]), c("LSASS dump", r"C:\Windows\Temp\debug.bin", &[]), c("NTDS", r"D:\x\ntds.dit", &[])], ..Default::default() });
        assert_eq!(got.iter().map(|x| (x.id, x.severity, x.attack)).collect::<Vec<_>>(), [("HF-CRED-HIVE-COPY", Severity::High, "T1003.002"), ("HF-CRED-LSASS-DUMP", Severity::High, "T1003.001"), ("HF-CRED-NTDS-COPY", Severity::High, "T1003.003")]);
        assert_eq!(got[0].evidence, r"SAM hive: C:\Users\Public\s.tmp (65536 bytes; last written 2027-01-15T08:00:00Z; readable by BUILTIN\Users (S-1-5-32-545)) | SYSTEM hive: C:\Users\Public\y.tmp (65536 bytes; last written 2027-01-15T08:00:00Z)");
        // The SYSTEM hive alone unlocks nothing by itself: said, lower.
        let alone = judge(&Facts { wdigest: Some(0), run_as_ppl: Some(1), secret_copies: vec![c("SYSTEM", r"C:\b\system.bak", &[])], ..Default::default() });
        assert_eq!(alone.iter().map(|x| (x.id, x.severity)).collect::<Vec<_>>(), [("HF-CRED-HIVE-COPY", Severity::Low)]);
    }

    #[test]
    fn a_hive_is_told_by_its_own_keys() {
        let keys_of = |bytes: Vec<u8>| hive_top_keys(&mut |at: u64, len: usize| bytes.get(at as usize..at as usize + len).map(<[u8]>::to_vec));
        // The three that matter, as their top-level keys are on a real Windows, whatever the list form.
        assert_eq!(keys_of(hive_file(&["SAM"], b"lh")), Some(vec!["SAM".to_string()]));
        assert_eq!(keys_of(hive_file(&["Policy", "RXACT", "Cache", "SAM"], b"lf")).map(|k| hive_kind_by_keys(&k)), Some(Some("SECURITY")));
        assert_eq!(keys_of(hive_file(&["Select", "MountedDevices", "ControlSet001", "Setup"], b"li")).map(|k| hive_kind_by_keys(&k)), Some(Some("SYSTEM")));
        assert_eq!(hive_kind_by_keys(&["SAM".to_string()]), Some("SAM"));
        // A user's hive and a software hive are hives, and not these.
        assert_eq!(keys_of(hive_file(&["Software", "Environment", "Console"], b"lh")).map(|k| hive_kind_by_keys(&k)), Some(None));
        assert_eq!(hive_kind_by_keys(&["SAM".to_string(), "Software".to_string()]), None);
        assert_eq!(keys_of(hive_file(&[], b"lh")), Some(vec![]));
        // Not a hive, and a hive cut short anywhere: no answer and no crash.
        assert_eq!(keys_of(b"regf".to_vec()), None);
        assert_eq!(keys_of(vec![0u8; 8192]), None);
        let whole = hive_file(&["SAM"], b"lh");
        for cut in (0..whole.len()).step_by(37) {
            let _ = keys_of(whole[..cut].to_vec());
        }
    }
}
