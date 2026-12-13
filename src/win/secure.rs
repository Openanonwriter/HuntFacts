//! Create a report file that only administrators and SYSTEM can open. The permissions are set
//! in the same call that creates the file, so there is no moment at which others can read it.

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::core::w;
use windows_sys::Win32::Foundation::{GetLastError, LocalFree, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ};

use super::{acl, wide, win_err};

/// Read the permissions back: true only when every entry that allows anything is for SYSTEM or
/// Administrators. Asking for a protected file is not the same as getting one: a network share
/// or a FAT volume takes the file and ignores the permissions.
pub fn is_admin_only(path: &Path) -> Result<bool, String> {
    let sec = acl::read(path)?;
    let mut allows = sec.aces.iter().filter(|a| a.allow).peekable();
    Ok(!sec.null_dacl && allows.peek().is_some() && allows.all(|a| a.sid == "S-1-5-18" || a.sid == "S-1-5-32-544"))
}

/// A new file with full control for SYSTEM and Administrators and nothing inherited from the
/// folder. Fails if the name exists: a file somebody put there first is never written through.
pub fn create_admin_only(path: &Path) -> Result<File, String> {
    let mut sd: *mut c_void = null_mut();
    // SAFETY: a constant, valid descriptor string; `sd` is freed after the file is created.
    unsafe {
        // D:P = a protected list (no inheritance); full file access for SYSTEM (SY) and Administrators (BA).
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(w!("D:P(A;;FA;;;SY)(A;;FA;;;BA)"), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
            return Err(format!("build the report file's permissions: {}", win_err(GetLastError())));
        }
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let h = CreateFileW(wide(path).as_ptr(), GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, null_mut());
        let err = GetLastError();
        LocalFree(sd);
        if h == INVALID_HANDLE_VALUE {
            return Err(format!("create {}: {}", path.display(), win_err(err)));
        }
        Ok(File::from_raw_handle(h))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protection_is_read_back() {
        // Windows' own folder is readable by Users: not administrators-only.
        let system32 = Path::new(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join("System32");
        assert_eq!(is_admin_only(&system32), Ok(false));
        assert!(is_admin_only(Path::new(r"C:\HuntFacts\no such file")).is_err());
        // A file created here is, when this test runs elevated; unelevated the creation may still
        // work (the creator keeps access as owner) and the answer must then also be true.
        let p = std::env::temp_dir().join(format!("huntfacts-secure-{}.tmp", std::process::id()));
        let _ = std::fs::remove_file(&p);
        {
            create_admin_only(&p).expect("a protected file can be created in the temporary folder");
            assert_eq!(is_admin_only(&p), Ok(true));
            assert!(create_admin_only(&p).is_err(), "an existing file is never written through");
            let _ = std::fs::remove_file(&p);
        }
    }
}
