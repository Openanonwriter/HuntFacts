//! Phase 1 facts from Windows: accounts, groups, password policy, join state, user rights, logon
//! and desktop sessions, profiles. Every call here asks this machine only and changes nothing.
//! What cannot be read becomes a line in `errors`; the rest is still returned.

use std::ffi::c_void;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, LUID};
use windows_sys::Win32::Security::PSID;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetFreeAadJoinInformation, NetGetAadJoinInformation, NetGetJoinInformation, NetLocalGroupEnum, NetLocalGroupGetMembers, NetSetupDomainName, NetSetupWorkgroupName,
    NetUserEnum, NetUserModalsGet, DSREG_DEVICE_JOIN, DSREG_JOIN_INFO, DSREG_WORKPLACE_JOIN, FILTER_NORMAL_ACCOUNT, LOCALGROUP_INFO_1, LOCALGROUP_MEMBERS_INFO_2, MAX_PREFERRED_LENGTH,
    USER_INFO_3, USER_MODALS_INFO_0, USER_MODALS_INFO_3,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    LsaClose, LsaEnumerateAccountsWithUserRight, LsaEnumerateLogonSessions, LsaFreeMemory, LsaFreeReturnBuffer, LsaGetLogonSessionData, LsaNtStatusToWinError, LsaOpenPolicy,
    LSA_ENUMERATION_INFORMATION, LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, POLICY_LOOKUP_NAMES, POLICY_VIEW_LOCAL_INFORMATION, SECURITY_LOGON_SESSION_DATA,
};
use windows_sys::Win32::System::RemoteDesktop::{WTSEnumerateSessionsExW, WTSFreeMemoryExW, WTSTypeSessionInfoLevel1, WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFO_1W};

use super::reg::{Key, Root, View};
use super::{sid, wide, win_err};
use crate::identity::{Account, Desktop, Entra, Facts, Group, Join, Logon, Member, Policy, Profile, Right, RIGHTS};

/// A NUL-terminated UTF-16 string from Windows; empty for a null pointer.
unsafe fn pw(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let len = (0..).take_while(|&i| *p.add(i) != 0).count();
    String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
}

unsafe fn lsa_str(s: &LSA_UNICODE_STRING) -> String {
    if s.Buffer.is_null() {
        return String::new();
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(s.Buffer, usize::from(s.Length) / 2))
}

/// Seconds since 1970 for a Windows file time (100 ns since 1601); None for "never" values.
pub fn filetime_to_unix(ft: i64) -> Option<u64> {
    const TO_1970: i64 = 11_644_473_600;
    let secs = ft / 10_000_000 - TO_1970;
    // 0 and the far-future "never" value both mean there is no time.
    (ft > 0 && secs > 0 && secs < 32_503_680_000).then_some(secs as u64)
}

fn kind_name(sid_name_use: i32) -> &'static str {
    match sid_name_use {
        1 => "user",
        2 => "group",
        3 => "domain",
        4 => "local group",
        5 => "well-known group",
        6 => "deleted",
        9 => "computer",
        _ => "unknown",
    }
}

fn member_for(sid_text: String) -> Member {
    match sid::lookup_str(&sid_text) {
        Ok(a) => Member { name: Some(a.full()), kind: kind_name(a.kind), sid: sid_text },
        Err(_) => Member { name: None, kind: "unknown", sid: sid_text },
    }
}

/// Windows' own answer to "what signs this account in": the call PowerShell's Get-LocalUser uses
/// for its PrincipalSource column. It is not in the documented API, so it is looked up at run
/// time and its absence is an answer ("unknown"), not a failure to start.
struct AccountType(Option<unsafe extern "system" fn(PSID, *mut i32) -> i32>);

impl AccountType {
    fn load() -> AccountType {
        for dll in ["sechost.dll", "api-ms-win-security-lsalookup-l1-1-2.dll"] {
            // SAFETY: a system DLL by name, searched for in System32 only; the handle is kept for
            // the life of the process. The function's shape is the one PowerShell declares for it.
            unsafe {
                let h = LoadLibraryExW(wide(dll).as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
                if h.is_null() {
                    continue;
                }
                if let Some(f) = GetProcAddress(h, b"LsaLookupUserAccountType\0".as_ptr()) {
                    return AccountType(Some(std::mem::transmute::<unsafe extern "system" fn() -> isize, unsafe extern "system" fn(PSID, *mut i32) -> i32>(f)));
                }
            }
        }
        AccountType(None)
    }

    fn of(&self, sid_text: &str) -> &'static str {
        let Some(f) = self.0 else { return "unknown" };
        let mut kind = 0i32;
        // SAFETY: a valid SID and a valid out pointer.
        match sid::with_sid(sid_text, |p| unsafe { f(p, &mut kind) }) {
            Some(0) => match kind {
                1 => "local",
                2 | 3 => "domain",
                4 | 6 | 7 => "Microsoft account",
                5 => "Entra",
                _ => "unknown",
            },
            _ => "unknown",
        }
    }
}

/// Local accounts. On a domain controller these are the domain's accounts; at most `cap` are read.
fn accounts(machine_sid: Option<&str>, cap: usize, errors: &mut Vec<String>) -> Vec<Account> {
    let mut out = Vec::new();
    let mut resume = 0u32;
    let account_type = AccountType::load();
    if account_type.0.is_none() {
        errors.push("account source (local or Microsoft account): this Windows does not offer the call that tells; reported as unknown".into());
    }
    loop {
        let (mut buf, mut read, mut total): (*mut u8, u32, u32) = (null_mut(), 0, 0);
        // SAFETY: valid out pointers; on success or ERROR_MORE_DATA `buf` holds `read` USER_INFO_3
        // records and is freed once below.
        let e = unsafe { NetUserEnum(null(), 3, FILTER_NORMAL_ACCOUNT, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, &mut resume) };
        if e != 0 && e != ERROR_MORE_DATA {
            errors.push(format!("list local accounts: {}", win_err(e)));
            break;
        }
        if !buf.is_null() {
            // SAFETY: as above.
            unsafe {
                for u in std::slice::from_raw_parts(buf as *const USER_INFO_3, read as usize) {
                    let flags = u.usri3_flags;
                    let sid_text = machine_sid.map(|m| format!("{m}-{}", u.usri3_user_id));
                    out.push(Account {
                        name: pw(u.usri3_name),
                        rid: u.usri3_user_id,
                        source: sid_text.as_deref().map_or("unknown", |s| account_type.of(s)),
                        sid: sid_text,
                        enabled: flags & 0x2 == 0,              // UF_ACCOUNTDISABLE
                        locked: flags & 0x10 != 0,              // UF_LOCKOUT
                        password_required: flags & 0x20 == 0,   // UF_PASSWD_NOTREQD
                        password_never_expires: flags & 0x1_0000 != 0, // UF_DONT_EXPIRE_PASSWD
                        last_logon: (u.usri3_last_logon != 0).then_some(u64::from(u.usri3_last_logon)),
                        // 0 seconds is what Windows gives when it has no time of the last change
                        // (never set, or "must change at next sign-in"), not a password set this second.
                        password_age_days: (u.usri3_password_age != 0).then_some(u.usri3_password_age / 86_400),
                        password_expired: u.usri3_password_expired != 0,
                        full_name: pw(u.usri3_full_name),
                        comment: pw(u.usri3_comment),
                    });
                }
                NetApiBufferFree(buf as *const c_void);
            }
        }
        if e != ERROR_MORE_DATA {
            break;
        }
        if out.len() >= cap {
            errors.push(format!("local accounts: stopped after {} (this looks like a domain controller)", out.len()));
            break;
        }
    }
    out.sort_by_key(|a| a.rid);
    out
}

fn members(group: &str, errors: &mut Vec<String>) -> Vec<Member> {
    let wgroup = wide(group);
    let mut out = Vec::new();
    let mut resume = 0usize;
    loop {
        let (mut buf, mut read, mut total): (*mut u8, u32, u32) = (null_mut(), 0, 0);
        // SAFETY: as in `accounts`, with LOCALGROUP_MEMBERS_INFO_2 records.
        let e = unsafe { NetLocalGroupGetMembers(null(), wgroup.as_ptr(), 2, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, &mut resume) };
        if e != 0 && e != ERROR_MORE_DATA {
            errors.push(format!("members of {group}: {}", win_err(e)));
            break;
        }
        if !buf.is_null() {
            // SAFETY: as above; each SID pointer points into `buf`.
            unsafe {
                for m in std::slice::from_raw_parts(buf as *const LOCALGROUP_MEMBERS_INFO_2, read as usize) {
                    let Some(text) = sid::to_string(m.lgrmi2_sid) else { continue };
                    let name = pw(m.lgrmi2_domainandname);
                    // For a SID with no account Windows hands back the SID itself as the "name".
                    let named = !name.is_empty() && name != text && m.lgrmi2_sidusage != 6 && m.lgrmi2_sidusage != 8;
                    out.push(Member { name: named.then_some(name), kind: kind_name(m.lgrmi2_sidusage), sid: text });
                }
                NetApiBufferFree(buf as *const c_void);
            }
        }
        if e != ERROR_MORE_DATA {
            break;
        }
    }
    out.sort_by(|a, b| a.sid.cmp(&b.sid));
    out
}

fn groups(errors: &mut Vec<String>) -> Vec<Group> {
    let mut out = Vec::new();
    let mut resume = 0usize;
    loop {
        let (mut buf, mut read, mut total): (*mut u8, u32, u32) = (null_mut(), 0, 0);
        // SAFETY: as in `accounts`, with LOCALGROUP_INFO_1 records.
        let e = unsafe { NetLocalGroupEnum(null(), 1, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, &mut resume) };
        if e != 0 && e != ERROR_MORE_DATA {
            errors.push(format!("list local groups: {}", win_err(e)));
            break;
        }
        if !buf.is_null() {
            // SAFETY: as above.
            unsafe {
                for g in std::slice::from_raw_parts(buf as *const LOCALGROUP_INFO_1, read as usize) {
                    out.push(Group { name: pw(g.lgrpi1_name), comment: pw(g.lgrpi1_comment), sid: None, members: Vec::new() });
                }
                NetApiBufferFree(buf as *const c_void);
            }
        }
        if e != ERROR_MORE_DATA {
            break;
        }
    }
    for g in &mut out {
        // A local group is found by its bare name; the kind tells it from a user of the same name.
        g.sid = sid::lookup_name(&g.name).ok().filter(|(_, kind)| *kind == 4).map(|(s, _)| s);
        g.members = members(&g.name, errors);
    }
    out.sort_by_key(|g| g.name.to_lowercase());
    out
}

fn policy(errors: &mut Vec<String>) -> Option<Policy> {
    let mut p = Policy::default();
    // SAFETY: valid out pointers; each buffer holds the record for its level and is freed once.
    unsafe {
        let mut buf: *mut u8 = null_mut();
        let e = NetUserModalsGet(null(), 0, &mut buf);
        if e != 0 || buf.is_null() {
            errors.push(format!("password policy: {}", win_err(e)));
            return None;
        }
        let m = &*(buf as *const USER_MODALS_INFO_0);
        p.min_length = m.usrmod0_min_passwd_len;
        p.max_age_days = (m.usrmod0_max_passwd_age != u32::MAX).then_some(m.usrmod0_max_passwd_age / 86_400); // TIMEQ_FOREVER
        p.history = m.usrmod0_password_hist_len;
        NetApiBufferFree(buf as *const c_void);

        let mut buf: *mut u8 = null_mut();
        let e = NetUserModalsGet(null(), 3, &mut buf);
        if e != 0 || buf.is_null() {
            errors.push(format!("lockout policy: {}", win_err(e)));
            return None;
        }
        let m = &*(buf as *const USER_MODALS_INFO_3);
        p.lockout_threshold = m.usrmod3_lockout_threshold;
        p.lockout_minutes = m.usrmod3_lockout_duration / 60;
        p.lockout_window_minutes = m.usrmod3_lockout_observation_window / 60;
        NetApiBufferFree(buf as *const c_void);
    }
    Some(p)
}

fn join(errors: &mut Vec<String>) -> Join {
    let mut j = Join::default();
    // SAFETY: valid out pointers; the name buffer is freed once.
    unsafe {
        let (mut name, mut status): (*mut u16, i32) = (null_mut(), 0);
        let e = NetGetJoinInformation(null(), &mut name, &mut status);
        if e != 0 {
            errors.push(format!("domain join state: {}", win_err(e)));
        } else {
            let n = pw(name);
            if status == NetSetupDomainName {
                j.domain = Some(n);
            } else if status == NetSetupWorkgroupName {
                j.workgroup = Some(n);
            }
            NetApiBufferFree(name as *const c_void);
        }
        // Entra: a null tenant asks about the device join, or failing that the user's registration.
        let mut info: *mut DSREG_JOIN_INFO = null_mut();
        let hr = NetGetAadJoinInformation(null(), &mut info);
        if hr < 0 {
            errors.push(format!("Entra join state: HRESULT {hr:#010x}"));
        } else if !info.is_null() {
            let i = &*info;
            j.entra = Some(Entra {
                join_type: match i.joinType {
                    DSREG_DEVICE_JOIN => "device joined",
                    DSREG_WORKPLACE_JOIN => "workplace registered",
                    _ => "unknown",
                },
                tenant_id: pw(i.pszTenantId),
                tenant_name: pw(i.pszTenantDisplayName),
                device_id: pw(i.pszDeviceId),
                idp_domain: pw(i.pszIdpDomain),
                join_user: pw(i.pszJoinUserEmail),
            });
            NetFreeAadJoinInformation(info);
        }
    }
    j
}

/// Who holds each right in `RIGHTS`. Needs administrator: None, with the reason, without it.
fn rights(errors: &mut Vec<String>) -> Option<Vec<Right>> {
    let mut handle: LSA_HANDLE = 0;
    let attrs = LSA_OBJECT_ATTRIBUTES { Length: size_of::<LSA_OBJECT_ATTRIBUTES>() as u32, ..Default::default() };
    // SAFETY: valid pointers; the handle is closed once at the end.
    let st = unsafe { LsaOpenPolicy(null(), &attrs, (POLICY_VIEW_LOCAL_INFORMATION | POLICY_LOOKUP_NAMES) as u32, &mut handle) };
    if st < 0 {
        errors.push(format!("user rights: {} (reading them needs administrator)", win_err(unsafe { LsaNtStatusToWinError(st) })));
        return None;
    }
    let mut out = Vec::new();
    for &name in RIGHTS {
        let mut w: Vec<u16> = name.encode_utf16().collect();
        let us = LSA_UNICODE_STRING { Length: (w.len() * 2) as u16, MaximumLength: (w.len() * 2) as u16, Buffer: w.as_mut_ptr() };
        let (mut buf, mut count): (*mut c_void, u32) = (null_mut(), 0);
        // SAFETY: `us` points at `w`, which outlives the call; on success `buf` holds `count`
        // records whose SID pointers point into it, and it is freed once.
        let st = unsafe { LsaEnumerateAccountsWithUserRight(handle, &us, &mut buf, &mut count) };
        let mut holders = Vec::new();
        if st >= 0 && !buf.is_null() {
            unsafe {
                for e in std::slice::from_raw_parts(buf as *const LSA_ENUMERATION_INFORMATION, count as usize) {
                    if let Some(text) = sid::to_string(e.Sid) {
                        holders.push(member_for(text));
                    }
                }
                LsaFreeMemory(buf);
            }
        } else if st as u32 == 0xC000_0022 {
            // STATUS_ACCESS_DENIED: the same answer would come for every right, so say it once.
            errors.push("user rights: access denied (reading them needs administrator)".into());
            // SAFETY: opened above.
            unsafe { LsaClose(handle) };
            return None;
        } else if st as u32 != 0x8000_001A && st as u32 != 0xC000_0060 {
            // Not "nobody holds it" (STATUS_NO_MORE_ENTRIES) and not "no such right on this Windows".
            errors.push(format!("holders of {name}: {}", win_err(unsafe { LsaNtStatusToWinError(st) })));
        }
        holders.sort_by(|a, b| a.sid.cmp(&b.sid));
        out.push(Right { name, holders });
    }
    // SAFETY: opened above.
    unsafe { LsaClose(handle) };
    Some(out)
}

fn logon_kind(t: u32) -> &'static str {
    match t {
        2 => "interactive",
        3 => "network",
        4 => "batch",
        5 => "service",
        7 => "unlock",
        8 => "network cleartext",
        9 => "new credentials",
        10 => "remote desktop",
        11 => "cached interactive",
        12 => "cached remote desktop",
        13 => "cached unlock",
        _ => "other",
    }
}

/// Logon sessions of people and service accounts. The machine's own (SYSTEM, the two service
/// identities, the window manager and font driver accounts) are left out. Without administrator
/// rights Windows shows only the caller's own sessions.
fn logons(errors: &mut Vec<String>) -> Vec<Logon> {
    let mut out: Vec<Logon> = Vec::new();
    let (mut count, mut list): (u32, *mut LUID) = (0, null_mut());
    // SAFETY: valid out pointers; the list and each session record are freed once.
    unsafe {
        let st = LsaEnumerateLogonSessions(&mut count, &mut list);
        if st < 0 || list.is_null() {
            errors.push(format!("logon sessions: {}", win_err(LsaNtStatusToWinError(st))));
            return out;
        }
        for luid in std::slice::from_raw_parts(list, count as usize) {
            let mut data: *mut SECURITY_LOGON_SESSION_DATA = null_mut();
            if LsaGetLogonSessionData(luid, &mut data) < 0 || data.is_null() {
                continue; // another user's session, seen without the rights to read it
            }
            let d = &*data;
            let sid_text = if d.Sid.is_null() { None } else { sid::to_string(d.Sid) };
            let own = sid_text.as_deref().is_some_and(|s| matches!(s, "S-1-5-18" | "S-1-5-19" | "S-1-5-20") || s.starts_with("S-1-5-90-") || s.starts_with("S-1-5-96-"));
            if !own && sid_text.is_some() {
                out.push(Logon {
                    user: lsa_str(&d.UserName),
                    domain: lsa_str(&d.LogonDomain),
                    sid: sid_text,
                    kind: logon_kind(d.LogonType),
                    session_id: d.Session,
                    logon_time: filetime_to_unix(d.LogonTime),
                    package: lsa_str(&d.AuthenticationPackage),
                });
            }
            LsaFreeReturnBuffer(data as *const c_void);
        }
        LsaFreeReturnBuffer(list as *const c_void);
    }
    out.sort_by(|a, b| (a.session_id, &a.domain, &a.user, a.logon_time, a.kind).cmp(&(b.session_id, &b.domain, &b.user, b.logon_time, b.kind)));
    // An interactive sign-in shows up as two sessions (full and filtered token): one line is enough.
    out.dedup_by(|a, b| a.sid == b.sid && a.kind == b.kind && a.session_id == b.session_id && a.logon_time == b.logon_time);
    out
}

fn desktops(errors: &mut Vec<String>) -> Vec<Desktop> {
    let mut out = Vec::new();
    let (mut level, mut info, mut count): (u32, *mut WTS_SESSION_INFO_1W, u32) = (1, null_mut(), 0);
    // SAFETY: valid out pointers; the array is freed once with the matching call.
    unsafe {
        if WTSEnumerateSessionsExW(WTS_CURRENT_SERVER_HANDLE, &mut level, 0, &mut info, &mut count) == 0 || info.is_null() {
            errors.push(format!("desktop sessions: {}", std::io::Error::last_os_error()));
            return out;
        }
        for s in std::slice::from_raw_parts(info, count as usize) {
            out.push(Desktop {
                session_id: s.SessionId,
                station: pw(s.pSessionName),
                user: pw(s.pUserName),
                domain: pw(s.pDomainName),
                state: match s.State {
                    0 => "active",
                    1 => "connected",
                    4 => "disconnected",
                    5 => "idle",
                    6 => "listening",
                    _ => "other",
                },
            });
        }
        WTSFreeMemoryExW(WTSTypeSessionInfoLevel1, info as *const c_void, count);
    }
    out.sort_by_key(|d| d.session_id);
    out
}

/// "%SystemRoot%\x" with the two variables profile paths use filled in; anything else is left as it is.
fn expand(path: &str) -> String {
    let mut s = path.to_string();
    for var in ["SystemRoot", "SystemDrive"] {
        if let Ok(v) = std::env::var(var) {
            for form in [format!("%{var}%"), format!("%{}%", var.to_lowercase()), format!("%{}%", var.to_uppercase())] {
                s = s.replace(&form, &v);
            }
        }
    }
    s
}

/// Every profile Windows has on record, the machine's own three (SYSTEM and the service identities) left out.
fn profiles(errors: &mut Vec<String>) -> Vec<Profile> {
    let mut out = Vec::new();
    let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let list = match Key::open(Root::Machine, base, View::Native64) {
        Ok(Some(k)) => k,
        Ok(None) => return out,
        Err(e) => {
            errors.push(e);
            return out;
        }
    };
    let loaded: Vec<String> = Key::open(Root::Users, "", View::Native64).ok().flatten().and_then(|k| k.subkeys().ok()).unwrap_or_default();
    for sid_text in list.subkeys().unwrap_or_default() {
        if matches!(sid_text.as_str(), "S-1-5-18" | "S-1-5-19" | "S-1-5-20") || !sid_text.starts_with("S-1-") {
            continue;
        }
        let Ok(Some(k)) = Key::open(Root::Machine, &format!("{base}\\{sid_text}"), View::Native64) else { continue };
        let path = expand(&k.string("ProfileImagePath").unwrap_or_default());
        let last_load = match (k.dword("LocalProfileLoadTimeHigh"), k.dword("LocalProfileLoadTimeLow")) {
            (Some(h), Some(l)) => filetime_to_unix(((u64::from(h) << 32) | u64::from(l)) as i64),
            _ => None,
        };
        out.push(Profile {
            name: sid::lookup_str(&sid_text).ok().map(|a| a.full()),
            folder_exists: !path.is_empty() && Path::new(&path).is_dir(),
            loaded: loaded.iter().any(|l| l.eq_ignore_ascii_case(&sid_text)),
            last_load,
            path,
            sid: sid_text,
        });
    }
    out.sort_by(|a, b| a.sid.cmp(&b.sid));
    out
}

/// Who is an administrator here and which local groups are empty, read once per run. Used to
/// tell a way up for a normal account from one that only spares an administrator the elevation
/// prompt, and from one that nobody can take at present.
pub fn escalation_context() -> crate::escalate::Context {
    static CACHE: std::sync::OnceLock<crate::escalate::Context> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            let all = groups(&mut Vec::new());
            crate::escalate::Context {
                admins: all.iter().filter(|g| g.sid.as_deref() == Some("S-1-5-32-544")).flat_map(|g| g.members.iter().map(|m| m.sid.clone())).collect(),
                empty_groups: all.iter().filter(|g| g.members.is_empty()).filter_map(|g| g.sid.clone()).collect(),
            }
        })
        .clone()
}

pub fn collect(errors: &mut Vec<String>) -> Facts {
    // The machine's own SID: every local account's SID is this plus a number.
    let machine_sid = match super::sys::netbios_name().ok_or("no computer name".to_string()).and_then(|n| sid::lookup_name(&n)) {
        Ok((s, 3)) => Some(s), // 3 = a domain, which is what a machine's account database is
        Ok((s, kind)) => {
            errors.push(format!("machine SID: the computer's name resolved to {s} of kind {kind}, not to the machine; account SIDs are left out"));
            None
        }
        Err(e) => {
            errors.push(format!("machine SID: {e}"));
            None
        }
    };
    Facts {
        accounts: accounts(machine_sid.as_deref(), 5000, errors),
        groups: groups(errors),
        policy: policy(errors),
        join: join(errors),
        rights: rights(errors),
        logons: logons(errors),
        desktops: desktops(errors),
        profiles: profiles(errors),
        privileged: Vec::new(),
        machine_sid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_times() {
        assert_eq!(filetime_to_unix(0), None);
        assert_eq!(filetime_to_unix(i64::MAX), None);
        assert_eq!(filetime_to_unix(116_444_736_000_000_000), None); // 1970-01-01 exactly: nothing was ever at that moment
        assert_eq!(filetime_to_unix(134_096_668_050_000_000), Some(1_765_193_205));
    }

    #[test]
    fn this_machine() {
        let mut errors = Vec::new();
        let f = collect(&mut errors);
        let m = f.machine_sid.clone().expect("machine SID");
        assert!(m.starts_with("S-1-5-21-") && m.split('-').count() == 7, "{m}");
        // The two accounts every Windows has, by their fixed numbers, with SIDs built on the machine's.
        let admin = f.accounts.iter().find(|a| a.rid == 500).expect("built-in Administrator");
        assert_eq!(admin.sid.as_deref(), Some(format!("{m}-500").as_str()));
        assert!(f.accounts.iter().any(|a| a.rid == 501));
        // The account behind that SID is the one Windows names for it.
        assert!(sid::lookup_str(&format!("{m}-500")).unwrap().name.eq_ignore_ascii_case(&admin.name));
        let admins = f.groups.iter().find(|g| g.sid.as_deref() == Some("S-1-5-32-544")).expect("Administrators");
        assert!(!admins.members.is_empty() && admins.members.iter().all(|x| x.sid.starts_with("S-1-")), "{admins:?}");
        assert!(f.groups.iter().any(|g| g.sid.as_deref() == Some("S-1-5-32-545")));
        assert!(f.policy.is_some(), "{errors:?}");
        assert!(f.join.domain.is_some() || f.join.workgroup.is_some(), "{errors:?}");
        assert!(f.desktops.iter().any(|d| d.session_id == 0 || !d.station.is_empty()), "{:?}", f.desktops);
        // The user running the test has a logon session that Windows will show them.
        let (me, _) = super::super::sys::current_user().unwrap();
        assert!(me == "S-1-5-18" || f.logons.iter().any(|l| l.sid.as_deref() == Some(me.as_str())), "{:?} {errors:?}", f.logons);
    }
}
