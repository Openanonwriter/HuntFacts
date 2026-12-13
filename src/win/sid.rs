//! Security identifiers: as text, and as the account name Windows knows them by.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::{LookupAccountNameW, LookupAccountSidW, PSID};

use super::{from_wide, wide, win_err};

/// `S-1-5-21-...` for a SID in memory.
///
/// # Safety
/// `sid` must point at a valid SID.
pub unsafe fn to_string(sid: PSID) -> Option<String> {
    let mut p: *mut u16 = null_mut();
    if ConvertSidToStringSidW(sid, &mut p) == 0 || p.is_null() {
        return None;
    }
    let len = (0..).take_while(|&i| *p.add(i) != 0).count();
    let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
    LocalFree(p as *mut c_void);
    Some(s)
}

#[derive(Debug, PartialEq)]
pub struct Account {
    pub domain: String,
    pub name: String,
    /// SID_NAME_USE: 1 user, 2 group, 4 alias (local group), 5 well-known group, 9 computer ...
    pub kind: i32,
}

impl Account {
    pub fn full(&self) -> String {
        if self.domain.is_empty() { self.name.clone() } else { format!("{}\\{}", self.domain, self.name) }
    }
}

/// The account a SID belongs to, asked of this machine only (it asks a domain controller when the
/// SID is a domain one and one is reachable; that is Windows' doing, not a query HuntFacts builds).
///
/// # Safety
/// `sid` must point at a valid SID.
pub unsafe fn lookup(sid: PSID) -> Result<Account, String> {
    let (mut name, mut domain) = ([0u16; 512], [0u16; 512]);
    let (mut nlen, mut dlen, mut kind) = (name.len() as u32, domain.len() as u32, 0i32);
    if LookupAccountSidW(null(), sid, name.as_mut_ptr(), &mut nlen, domain.as_mut_ptr(), &mut dlen, &mut kind) == 0 {
        return Err(win_err(GetLastError()));
    }
    Ok(Account { domain: from_wide(&domain), name: from_wide(&name), kind })
}

/// The SID an account, group or machine name stands for on this machine, and its kind (SID_NAME_USE).
pub fn lookup_name(name: &str) -> Result<(String, i32), String> {
    // u64 elements so the SID is aligned; a SID is at most 68 bytes.
    let (mut sid_buf, mut domain) = ([0u64; 16], [0u16; 512]);
    let (mut slen, mut dlen, mut kind) = (size_of_val(&sid_buf) as u32, domain.len() as u32, 0i32);
    // SAFETY: the name is NUL-terminated; both buffers are as long as the lengths passed.
    unsafe {
        if LookupAccountNameW(null(), wide(name).as_ptr(), sid_buf.as_mut_ptr() as PSID, &mut slen, domain.as_mut_ptr(), &mut dlen, &mut kind) == 0 {
            return Err(format!("no account named '{name}': {}", win_err(GetLastError())));
        }
        to_string(sid_buf.as_mut_ptr() as PSID).map(|s| (s, kind)).ok_or_else(|| "the SID could not be written as text".to_string())
    }
}

/// The account for a SID given as text, e.g. `S-1-5-32-544`.
pub fn lookup_str(sid: &str) -> Result<Account, String> {
    let mut p: PSID = null_mut();
    // SAFETY: the string is NUL-terminated; on success `p` is a SID that LocalFree releases.
    unsafe {
        if ConvertStringSidToSidW(wide(sid).as_ptr(), &mut p) == 0 || p.is_null() {
            return Err(format!("'{sid}' is not a SID: {}", win_err(GetLastError())));
        }
        let r = lookup(p);
        LocalFree(p);
        r
    }
}

/// Runs `f` with the SID that `sid` (as text) stands for. None when the text is not a SID.
pub fn with_sid<T>(sid: &str, f: impl FnOnce(PSID) -> T) -> Option<T> {
    let mut p: PSID = null_mut();
    // SAFETY: the string is NUL-terminated; on success `p` is a SID that LocalFree releases.
    unsafe {
        if ConvertStringSidToSidW(wide(sid).as_ptr(), &mut p) == 0 || p.is_null() {
            return None;
        }
        let r = f(p);
        LocalFree(p);
        Some(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_known() {
        // Names are in the system's language; the kinds are not.
        let admins = lookup_str("S-1-5-32-544").unwrap();
        assert!(!admins.name.is_empty() && admins.kind == 4, "{admins:?}");
        let system = lookup_str("S-1-5-18").unwrap();
        assert!(system.full().contains('\\') && system.kind == 5, "{system:?}");
        assert!(lookup_str("not a sid").is_err());
        // And the other way round, by the name this system's language gives the group.
        assert_eq!(lookup_name(&admins.name).unwrap(), ("S-1-5-32-544".to_string(), 4));
        assert!(lookup_name("HuntFacts no such account").is_err());
        // A well-formed SID nobody has: an error, not a made-up name.
        assert!(lookup_str("S-1-5-21-1-2-3-999999").is_err());
    }
}
