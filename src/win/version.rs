//! The version information a program or driver file carries: who says they made it, what they
//! call it, which version. Written by whoever built the file, so it describes; it proves nothing.

use std::ffi::c_void;
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};

use super::wide;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Info {
    pub company: String,
    pub description: String,
    pub version: String,
}

pub fn info(path: &Path) -> Option<Info> {
    let wpath = wide(path);
    // SAFETY: the path is NUL-terminated; the buffer is as long as Windows asked for; the
    // pointers VerQueryValueW hands back point into that buffer and are read before it is dropped.
    unsafe {
        let mut handle = 0u32;
        let size = GetFileVersionInfoSizeW(wpath.as_ptr(), &mut handle);
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        if GetFileVersionInfoW(wpath.as_ptr(), 0, size, buf.as_mut_ptr() as *mut c_void) == 0 {
            return None;
        }
        // The first language the file has strings in.
        let (mut p, mut len): (*mut c_void, u32) = (null_mut(), 0);
        let (lang, codepage) = if VerQueryValueW(buf.as_ptr() as *const c_void, wide(r"\VarFileInfo\Translation").as_ptr(), &mut p, &mut len) != 0 && len >= 4 && !p.is_null() {
            let t = std::slice::from_raw_parts(p as *const u16, 2);
            (t[0], t[1])
        } else {
            (0x0409, 0x04B0) // US English, Unicode: what most files without a table use
        };
        let text = |name: &str| -> String {
            let (mut p, mut len): (*mut c_void, u32) = (null_mut(), 0);
            let key = wide(format!(r"\StringFileInfo\{lang:04x}{codepage:04x}\{name}"));
            if VerQueryValueW(buf.as_ptr() as *const c_void, key.as_ptr(), &mut p, &mut len) == 0 || p.is_null() || len == 0 {
                return String::new();
            }
            // `len` counts characters, the closing NUL included.
            let s = std::slice::from_raw_parts(p as *const u16, len as usize);
            String::from_utf16_lossy(s).trim_end_matches('\0').trim().to_string()
        };
        Some(Info { company: text("CompanyName"), description: text("FileDescription"), version: text("FileVersion") })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_files_say_who_made_them() {
        let root = std::env::var("SystemRoot").unwrap();
        let i = info(Path::new(&format!(r"{root}\System32\kernel32.dll"))).expect("kernel32 has version information");
        assert!(i.company.contains("Microsoft") && !i.description.is_empty() && i.version.starts_with("10."), "{i:?}");
        assert_eq!(info(Path::new(&format!(r"{root}\System32\drivers\etc\hosts"))), None);
        assert_eq!(info(Path::new(r"C:\no\such\file.sys")), None);
    }
}
