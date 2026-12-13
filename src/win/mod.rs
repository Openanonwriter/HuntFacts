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
