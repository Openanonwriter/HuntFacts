//! Who can change a file, folder or key besides administrators? The judgement is here, apart from
//! the Windows calls that read the permissions (`win::acl`), so it is tested on any machine.
//!
//! The answer is deliberately simple and errs towards reporting: every "allow" entry that grants a
//! right to change the object counts, for any account that is not an administrator-level one, and
//! "deny" entries are not weighed against it. A rare object that grants and denies the same right
//! is therefore reported although the write would fail; a hunter loses a minute, not a finding.

/// The rights that let an account change what an object holds or who controls it.
const CHANGE_RIGHTS: &[(u32, &str)] = &[
    (0x0000_0002, "write"),              // FILE_WRITE_DATA / FILE_ADD_FILE / KEY_SET_VALUE
    (0x0000_0004, "append"),             // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY / KEY_CREATE_SUB_KEY
    (0x0000_0040, "delete-child"),       // FILE_DELETE_CHILD
    (0x0004_0000, "change-permissions"), // WRITE_DAC
    (0x0008_0000, "take-ownership"),     // WRITE_OWNER
    (0x4000_0000, "generic-write"),
    (0x1000_0000, "generic-all"),
];

/// One entry of an object's permission list, as read.
#[derive(Clone, Debug)]
pub struct Ace {
    pub sid: String,
    pub mask: u32,
    pub allow: bool,
    /// Applies only to things created inside, not to the object itself.
    pub inherit_only: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Security {
    pub owner: Option<String>,
    /// No permission list at all: everyone has full control.
    pub null_dacl: bool,
    pub aces: Vec<Ace>,
}

/// An account that is not administrator-level and can change the object.
#[derive(Clone, Debug, PartialEq)]
pub struct Writer {
    pub sid: String,
    /// Sorted: names from `CHANGE_RIGHTS`, "owner", or "everything (no permission list)".
    pub rights: Vec<&'static str>,
}

/// Accounts that already control the machine: what they can write is not a finding.
pub fn is_admin_level(sid: &str) -> bool {
    const FIXED: &[&str] = &[
        "S-1-5-18",                                                       // SYSTEM
        "S-1-5-32-544",                                                   // Administrators
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // TrustedInstaller
    ];
    if FIXED.contains(&sid) {
        return true;
    }

    // In a machine or domain: the built-in Administrator (500), Domain Admins (512), Enterprise Admins (519).
    sid.strip_prefix("S-1-5-21-").is_some_and(|rest| {
        let parts: Vec<&str> = rest.split('-').collect();
        parts.len() == 4 && matches!(parts[3], "500" | "512" | "519")
    })
}

/// A service's own identity (S-1-5-80-...) or one of Windows' restricted services (S-1-5-99-...,
/// the print spooler's for one). Not an account anybody signs in with: what Windows lets a
/// service write is how the service works, so it is not listed among those who can change a file.
pub fn is_service_identity(sid: &str) -> bool {
    // 19 and 20 are LOCAL SERVICE and NETWORK SERVICE, the accounts Windows' own services run as.
    sid == "S-1-5-19" || sid == "S-1-5-20" || sid.starts_with("S-1-5-80-") || sid.starts_with("S-1-5-99-")
}

/// The accounts below administrator level that can put content of their own into the object:
/// replace a file, add a file to a folder, set a value in a registry key, or take the object
/// over. Narrower than `writers`: the right to create a subfolder or subkey, to append, or to
/// delete what is inside does not let anybody plant a program or change a setting. (On a stock
/// Windows every user may create folders in `C:\`, and nobody may create a file there.)
pub fn putters(sec: &Security) -> Vec<Writer> {
    writers(sec).into_iter().filter(|w| w.rights.iter().any(|r| matches!(*r, "write" | "generic-write" | "generic-all" | "change-permissions" | "take-ownership" | "owner" | "everything (no permission list)"))).collect()
}

/// The rights that let an account change what a service runs or who controls it. The numbers
/// mean other things on a service than on a file: 4 there is "list what depends on it".
const SERVICE_RIGHTS: &[(u32, &str)] = &[
    (0x0000_0002, "change-config"), // SERVICE_CHANGE_CONFIG: the program, the account, the start type
    (0x0004_0000, "change-permissions"),
    (0x0008_0000, "take-ownership"),
    (0x4000_0000, "generic-write"),
    (0x1000_0000, "generic-all"),
];

/// The accounts below administrator level that can change a file, folder or registry key.
pub fn writers(sec: &Security) -> Vec<Writer> {
    writers_by(sec, CHANGE_RIGHTS)
}

/// The accounts below administrator level that can change a service's settings.
pub fn service_writers(sec: &Security) -> Vec<Writer> {
    writers_by(sec, SERVICE_RIGHTS)
}

/// The accounts below administrator level that can write to a named pipe.
pub fn pipe_writers(sec: &Security) -> Vec<Writer> {
    writers_by(sec, CHANGE_RIGHTS)
}

/// The accounts below administrator level that can read a file (for files nobody but
/// administrators should read, such as the password database).
pub fn readers(sec: &Security) -> Vec<Writer> {
    // FILE_READ_DATA, generic read, generic all.
    writers_by(sec, &[(0x0000_0001, "read"), (0x8000_0000, "generic-read"), (0x1000_0000, "generic-all")]).into_iter().filter(|w| w.rights != ["owner"]).collect()
}

fn writers_by(sec: &Security, table: &[(u32, &'static str)]) -> Vec<Writer> {
    let names = |mask: u32| -> Vec<&'static str> { table.iter().filter(|(bit, _)| mask & bit != 0).map(|(_, n)| *n).collect() };
    let mut out: Vec<Writer> = Vec::new();
    let mut add = |sid: &str, rights: Vec<&'static str>| {
        if rights.is_empty() || is_admin_level(sid) || is_service_identity(sid) {
            return;
        }
        match out.iter_mut().find(|w| w.sid == sid) {
            Some(w) => w.rights.extend(rights),
            None => out.push(Writer { sid: sid.to_string(), rights }),
        }
    };
    if sec.null_dacl {
        add("S-1-1-0", vec!["everything (no permission list)"]);
    }
    // An owner can always rewrite the permissions, whatever they say now.
    if let Some(owner) = &sec.owner {
        add(owner, vec!["owner"]);
    }
    for ace in sec.aces.iter().filter(|a| a.allow && !a.inherit_only) {
        match ace.sid.as_str() {
            // CREATOR OWNER is a placeholder that only means something when inherited.
            "S-1-3-0" => {}
            // OWNER RIGHTS: what the owner gets, whoever that is.
            "S-1-3-4" => {
                if let Some(owner) = &sec.owner {
                    add(owner, names(ace.mask));
                }
            }
            sid => add(sid, names(ace.mask)),
        }
    }
    for w in &mut out {
        w.rights.sort_unstable();
        w.rights.dedup();
    }
    out.sort_by(|a, b| a.sid.cmp(&b.sid));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const USERS: &str = "S-1-5-32-545";
    const ALICE: &str = "S-1-5-21-1-2-3-1001";

    fn ace(sid: &str, mask: u32) -> Ace {
        Ace { sid: sid.into(), mask, allow: true, inherit_only: false }
    }

    fn sec(owner: &str, aces: Vec<Ace>) -> Security {
        Security { owner: Some(owner.into()), null_dacl: false, aces }
    }

    #[test]
    fn services_and_secret_files_have_their_own_rights() {
        // Users may ask a service what depends on it and pause it (4 and 0x40): neither changes what it runs.
        let harmless = Security { owner: Some("S-1-5-18".into()), null_dacl: false, aces: vec![ace(USERS, 0x4 | 0x40 | 0x20000)] };
        assert!(service_writers(&harmless).is_empty() && !writers(&harmless).is_empty());
        let open = Security { owner: Some("S-1-5-18".into()), null_dacl: false, aces: vec![ace(USERS, 0x2), ace(ALICE, 0xF01FF)] };
        assert_eq!(service_writers(&open).iter().map(|w| (w.sid.as_str(), w.rights.clone())).collect::<Vec<_>>(), [(ALICE, vec!["change-config", "change-permissions", "take-ownership"]), (USERS, vec!["change-config"])]);
        // The password database: Users may read it (the fault of 2021), administrators and SYSTEM are not listed.
        let sam = Security { owner: Some("S-1-5-32-544".into()), null_dacl: false, aces: vec![ace("S-1-5-18", 0x1F01FF), ace("S-1-5-32-544", 0x1F01FF), ace(USERS, 0x1200A9)] };
        assert_eq!(readers(&sam).iter().map(|w| w.sid.as_str()).collect::<Vec<_>>(), [USERS]);
        let closed = Security { owner: Some("S-1-5-32-544".into()), null_dacl: false, aces: vec![ace("S-1-5-18", 0x1F01FF), ace("S-1-5-32-544", 0x1F01FF)] };
        assert!(readers(&closed).is_empty());
    }

    #[test]
    fn creating_a_folder_or_deleting_is_not_putting_a_file() {
        // C:\ as Windows ships it: Authenticated Users may create folders (append), not files.
        let root = Security { owner: Some("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464".into()), null_dacl: false, aces: vec![ace("S-1-5-11", 0x4), ace(USERS, 0x1200A9)] };
        assert_eq!(writers(&root).len(), 1);
        assert!(putters(&root).is_empty());
        // The all-users Startup folder with a leftover entry that may only delete.
        let startup = Security { owner: Some("S-1-5-32-544".into()), null_dacl: false, aces: vec![ace(ALICE, 0x40 | 0x10000)] };
        assert!(putters(&startup).is_empty());
        // Modify, or the right to rewrite the permissions, is putting.
        let open = Security { owner: Some("S-1-5-18".into()), null_dacl: false, aces: vec![ace(USERS, 0x1301BF), ace(ALICE, 0x40000)] };
        assert_eq!(putters(&open).iter().map(|w| w.sid.as_str()).collect::<Vec<_>>(), [ALICE, USERS]);
        // A registry key where a group may only create subkeys: its values cannot be changed by them.
        let key = Security { owner: Some("S-1-5-18".into()), null_dacl: false, aces: vec![ace("S-1-5-32-556", 0x20019 | 0x4)] };
        assert!(putters(&key).is_empty());
        assert!(is_service_identity("S-1-5-19") && is_service_identity("S-1-5-20"));
    }

    #[test]
    fn service_identities_are_not_listed_as_writers() {
        let spooler = "S-1-5-99-216390572-1995538116-3857911515-2404958512-2623887229";
        let sec = Security { owner: Some("S-1-5-18".into()), null_dacl: false, aces: vec![ace(spooler, 0x1F01FF), ace("S-1-5-80-1-2-3-4-5", 0x1F01FF), ace(USERS, 0x1F01FF)] };
        assert_eq!(writers(&sec).iter().map(|w| w.sid.as_str()).collect::<Vec<_>>(), [USERS]);
        // They are still not administrator level where that is what is asked (who holds a right).
        assert!(is_service_identity(spooler) && !is_admin_level(spooler) && !is_service_identity(USERS));
    }

    #[test]
    fn admin_level() {
        for s in ["S-1-5-18", "S-1-5-32-544", "S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3-512", "S-1-5-21-1-2-3-519"] {
            assert!(is_admin_level(s), "{s}");
        }
        // Users, Everyone, an ordinary account, Backup Operators, an Entra account, and SIDs that only look close.
        for s in [USERS, "S-1-1-0", ALICE, "S-1-5-32-551", "S-1-12-1-1-2-3-4", "S-1-5-21-1-2-500", "S-1-5-21-1-2-3-5000", "S-1-5-32-5440"] {
            assert!(!is_admin_level(s), "{s}");
        }
    }

    #[test]
    fn a_normal_system_folder_has_no_writers() {
        // Like System32: TrustedInstaller owns it, admins and SYSTEM modify, Users read and execute.
        let ti = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        let s = sec(ti, vec![ace(ti, 0x1F01FF), ace("S-1-5-18", 0x1301BF), ace("S-1-5-32-544", 0x1301BF), ace(USERS, 0x1200A9), ace("S-1-3-0", 0x1000_0000)]);
        assert_eq!(writers(&s), vec![]);
    }

    #[test]
    fn writers_are_found_and_merged() {
        let mut inherit = ace("S-1-1-0", 0x1F01FF);
        inherit.inherit_only = true; // says nothing about the folder itself
        let mut deny = ace(ALICE, 0x2);
        deny.allow = false;
        let s = sec("S-1-5-32-544", vec![ace(USERS, 0x2), ace(USERS, 0x4 | 0x1200A9), ace(ALICE, 0x4_0000), inherit, deny]);
        assert_eq!(
            writers(&s),
            vec![Writer { sid: ALICE.into(), rights: vec!["change-permissions"] }, Writer { sid: USERS.into(), rights: vec!["append", "write"] }]
        );
    }

    #[test]
    fn owners_and_missing_lists() {
        // A file a user owns: the owner counts even when the list grants nothing.
        assert_eq!(writers(&sec(ALICE, vec![ace(USERS, 0x1200A9)])), vec![Writer { sid: ALICE.into(), rights: vec!["owner"] }]);
        // OWNER RIGHTS go to whoever the owner is; an admin-level owner is not reported.
        assert_eq!(writers(&sec(ALICE, vec![ace("S-1-3-4", 0x2)])), vec![Writer { sid: ALICE.into(), rights: vec!["owner", "write"] }]);
        assert_eq!(writers(&sec("S-1-5-18", vec![ace("S-1-3-4", 0x2)])), vec![]);
        let open = Security { owner: Some("S-1-5-18".into()), null_dacl: true, aces: vec![] };
        assert_eq!(writers(&open), vec![Writer { sid: "S-1-1-0".into(), rights: vec!["everything (no permission list)"] }]);
    }
}
