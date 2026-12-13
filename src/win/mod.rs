//! Windows plumbing shared by every section. Reads only: nothing here writes to the registry,
//! changes a setting, or opens another process.

pub mod acl;
pub mod audit;
pub mod browser;
pub mod certs;
pub mod creds;
pub mod defend;
pub mod downloads;
pub mod drivers;
pub mod env;
pub mod events;
pub mod exes;
#[cfg(test)]
mod fixtures;
pub mod harden;
pub mod hash;
pub mod ident;
pub mod lateral;
pub mod persist;
pub mod procs;
#[cfg(test)]
pub mod proof;
pub mod reg;
pub mod secure;
pub mod sid;
pub mod sign;
pub mod software;
pub mod svc;
pub mod version;
pub mod wmi;
pub mod sys;

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

/// A NUL-terminated UTF-16 string for a Win32 call.
pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// UTF-16 up to the first NUL (or all of it), with bad pairs replaced rather than refused.
pub fn from_wide(w: &[u16]) -> String {
    let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..end])
}

/// "error 5: Access is denied." for a Win32 error code.
pub fn win_err(code: u32) -> String {
    std::io::Error::from_raw_os_error(code as i32).to_string()
}

/// The fixed drives Windows has now, each as its root ("C:\") and its file system ("NTFS",
/// "FAT32", ...; empty when Windows would not say). Removable, network and optical drives are
/// left out: what is on them is not this machine's.
pub fn fixed_drives() -> Vec<(std::path::PathBuf, String)> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW};
    let mut out = Vec::new();
    // SAFETY: each root is NUL-terminated; the name buffer is as long as the call is told.
    unsafe {
        let mask = GetLogicalDrives();
        for i in 0..26u32 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let root = format!("{}:\\", (b'A' + i as u8) as char);
            let w = wide(&root);
            // DRIVE_FIXED = 3
            if GetDriveTypeW(w.as_ptr()) != 3 {
                continue;
            }
            let mut fs = [0u16; 64];
            let named = GetVolumeInformationW(w.as_ptr(), std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), fs.as_mut_ptr(), fs.len() as u32) != 0;
            out.push((std::path::PathBuf::from(root), if named { from_wide(&fs) } else { String::new() }));
        }
    }
    out
}
