//! Read the owner and permission list of a file, folder, service or registry key. `crate::perm`
//! judges them.

use std::ffi::c_void;
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT, SE_REGISTRY_KEY, SE_SERVICE};
use windows_sys::Win32::Security::{GetAce, IsValidSid, ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, PSID};

use super::{sid, wide, win_err};
use crate::perm::{Ace, Security};

/// Entry types whose layout is header, mask, SID: allow (0), deny (1), and their conditional
/// forms (9, 10). A conditional allow is counted as an allow: its condition is not evaluated.
const ALLOW: [u8; 2] = [0, 9];
const DENY: [u8; 2] = [1, 10];

pub fn read(path: &Path) -> Result<Security, String> {
    read_object(&wide(path), SE_FILE_OBJECT, &path.display().to_string())
}

/// A service, by its name.
pub fn read_service(name: &str) -> Result<Security, String> {
    read_object(&wide(name), SE_SERVICE, &format!("service {name}"))
}

/// A registry key under HKEY_LOCAL_MACHINE, by its path below that (`SYSTEM\CurrentControlSet\...`).
pub fn read_machine_key(path: &str) -> Result<Security, String> {
    read_object(&wide(format!(r"MACHINE\{path}")), SE_REGISTRY_KEY, &format!(r"HKLM\{path}"))
}

/// A shared folder, by its share name: the permissions of the share itself, not of the folder.
pub fn read_share(name: &str) -> Result<Security, String> {
    // SE_LMSHARE
    read_object(&wide(name), 5, &format!("share {name}"))
}

/// A named pipe, by its name (without the `\\.\pipe\` prefix): its permissions, and the process
/// id of the program serving it.
///
/// To a pipe's server, an open is a client connecting, and it takes one of the pipe's waiting
/// instances until the handle is closed. So this opens the pipe ONCE, asks both questions on that
/// one handle, and closes it at once. (Asking by name and then opening again for the server's
/// process found the second open refused with "all pipe instances are busy": the first had
/// taken the instance.) The handle is opened for reading the permissions only: nothing can be
/// read from or written to the pipe through it.
pub fn read_pipe(name: &str) -> Result<(Security, Option<u32>), String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(name: *const u16, access: u32, share: u32, security: *const u8, disposition: u32, flags: u32, template: *mut c_void) -> *mut c_void;
        fn GetNamedPipeServerProcessId(pipe: *mut c_void, pid: *mut u32) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
    }
    let path = wide(format!(r"\\.\pipe\{name}"));
    let (mut owner, mut dacl, mut sd): (PSID, *mut ACL, *mut c_void) = (null_mut(), null_mut(), null_mut());
    // SAFETY: the path is NUL-terminated; the handle is checked before use and closed once; the
    // out pointers are valid, and `owner` and `dacl` point into `sd`, which is freed once after use.
    unsafe {
        // READ_CONTROL; share read, write and delete; OPEN_EXISTING.
        let h = CreateFileW(path.as_ptr(), 0x0002_0000, 7, std::ptr::null(), 3, 0, null_mut());
        if h.is_null() || h as isize == -1 {
            return Err(format!("open pipe {name}: {}", std::io::Error::last_os_error()));
        }
        let mut pid = 0u32;
        let server = (GetNamedPipeServerProcessId(h, &mut pid) != 0 && pid != 0).then_some(pid);
        let e = GetSecurityInfo(h as _, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &mut owner, null_mut(), &mut dacl, null_mut(), &mut sd);
        CloseHandle(h);
        if e != ERROR_SUCCESS {
            return Err(format!("read permissions of pipe {name}: {}", win_err(e)));
        }
        let sec = security(owner, dacl);
        LocalFree(sd);
        Ok((sec, server))
    }
}

fn read_object(name: &[u16], kind: i32, shown: &str) -> Result<Security, String> {
    let (mut owner, mut dacl, mut sd): (PSID, *mut ACL, *mut c_void) = (null_mut(), null_mut(), null_mut());
    // SAFETY: the path is NUL-terminated; the out pointers are valid. On success `owner` and
    // `dacl` point into `sd`, which is freed once at the end of this function and not used after.
    unsafe {
        let e = GetNamedSecurityInfoW(name.as_ptr(), kind, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &mut owner, null_mut(), &mut dacl, null_mut(), &mut sd);
        if e != ERROR_SUCCESS {
            return Err(format!("read permissions of {shown}: {}", win_err(e)));
        }
        let sec = security(owner, dacl);
        LocalFree(sd);
        Ok(sec)
    }
}

/// The owner and permission list Windows handed back, as this program keeps them.
///
/// # Safety
/// `owner` and `dacl` must be null or point into a security descriptor that is still allocated.
unsafe fn security(owner: PSID, dacl: *mut ACL) -> Security {
    let mut sec = Security { owner: if owner.is_null() { None } else { sid::to_string(owner) }, null_dacl: dacl.is_null(), aces: Vec::new() };
    if !dacl.is_null() {
        for i in 0..u32::from((*dacl).AceCount) {
            let mut p: *mut c_void = null_mut();
            if GetAce(dacl, i, &mut p) == 0 || p.is_null() {
                continue;
            }
            let ace = &*(p as *const ACCESS_ALLOWED_ACE);
            let kind = ace.Header.AceType;
            if !ALLOW.contains(&kind) && !DENY.contains(&kind) {
                continue; // object and audit entries: not about who may write this file
            }
            let psid = &ace.SidStart as *const u32 as PSID;
            if IsValidSid(psid) == 0 {
                continue;
            }
            if let Some(text) = sid::to_string(psid) {
                sec.aces.push(Ace { sid: text, mask: ace.Mask, allow: ALLOW.contains(&kind), inherit_only: u32::from(ace.Header.AceFlags) & INHERIT_ONLY_ACE != 0 });
            }
        }
    }
    sec
}

/// `BUILTIN\Users (S-1-5-32-545)`, or the SID alone when Windows has no name for it.
pub fn display(sid_text: &str) -> String {
    match sid::lookup_str(sid_text) {
        Ok(a) => format!("{} ({sid_text})", a.full()),
        Err(_) => sid_text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::perm::writers;

    #[test]
    fn system32_is_closed() {
        let p = Path::new(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join("System32");
        let sec = read(&p).unwrap();
        assert!(sec.owner.is_some() && !sec.null_dacl && sec.aces.len() >= 3, "{sec:?}");
        assert_eq!(writers(&sec), vec![], "{sec:?}");
        assert!(read(Path::new(r"C:\HuntFacts\no such folder")).is_err());
        assert!(display("S-1-5-32-545").ends_with("(S-1-5-32-545)") && display("S-1-5-32-545").contains('\\'));
    }
}
