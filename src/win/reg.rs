//! Registry reads. Keys are opened read-only and closed when dropped. A 64-bit or 32-bit view is
//! always named, so the answer does not depend on how HuntFacts itself was built.

use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_BINARY, REG_DWORD,
    REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ,
};

use super::{from_wide, wide, win_err};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Root {
    /// HKEY_LOCAL_MACHINE
    Machine,
    /// HKEY_USERS: the hives of signed-in users, by SID. Hives of other users are never loaded.
    Users,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum View {
    Native64,
    Wow32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Str(String),
    /// REG_EXPAND_SZ, as stored: variables are not expanded.
    Expand(String),
    Multi(Vec<String>),
    Dword(u32),
    Qword(u64),
    Binary(Vec<u8>),
    /// Any other type, with its number.
    Other(u32, Vec<u8>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) | Value::Expand(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_u32(&self) -> Option<u32> {
        match self {
            Value::Dword(n) => Some(*n),
            _ => None,
        }
    }
}

pub struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle came from RegOpenKeyExW and is closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

fn utf16(data: &[u8]) -> Vec<u16> {
    data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect()
}

fn decode(kind: u32, data: Vec<u8>) -> Value {
    match kind {
        REG_SZ => Value::Str(from_wide(&utf16(&data))),
        REG_EXPAND_SZ => Value::Expand(from_wide(&utf16(&data))),
        REG_MULTI_SZ => Value::Multi(utf16(&data).split(|&c| c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect()),
        REG_DWORD if data.len() >= 4 => Value::Dword(u32::from_le_bytes([data[0], data[1], data[2], data[3]])),
        REG_QWORD if data.len() >= 8 => Value::Qword(u64::from_le_bytes(data[..8].try_into().unwrap())),
        REG_BINARY => Value::Binary(data),
        other => Value::Other(other, data),
    }
}

impl Key {
    /// Ok(None) when the key is not there; Err for anything else (access denied and the like).
    pub fn open(root: Root, path: &str, view: View) -> Result<Option<Key>, String> {
        let hroot = match root {
            Root::Machine => HKEY_LOCAL_MACHINE,
            Root::Users => HKEY_USERS,
        };
        let sam = KEY_READ | if view == View::Wow32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
        let mut h: HKEY = null_mut();
        // SAFETY: `path` is NUL-terminated and outlives the call; `h` is a valid out pointer.
        match unsafe { RegOpenKeyExW(hroot, wide(path).as_ptr(), 0, sam, &mut h) } {
            ERROR_SUCCESS => Ok(Some(Key(h))),
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
            e => Err(format!("open {path}: {}", win_err(e))),
        }
    }

    /// Ok(None) when the value is not there.
    pub fn value(&self, name: &str) -> Result<Option<Value>, String> {
        let wname = wide(name);
        let mut buf = vec![0u8; 512];
        loop {
            let (mut kind, mut len) = (0u32, buf.len() as u32);
            // SAFETY: `buf` is `len` bytes long; the other pointers are valid for the call.
            match unsafe { RegQueryValueExW(self.0, wname.as_ptr(), null(), &mut kind, buf.as_mut_ptr(), &mut len) } {
                ERROR_SUCCESS => {
                    buf.truncate(len as usize);
                    return Ok(Some(decode(kind, buf)));
                }
                // `len` now holds the size needed; a value can also grow between the two calls.
                ERROR_MORE_DATA => buf = vec![0u8; (len as usize).max(buf.len() * 2)],
                ERROR_FILE_NOT_FOUND => return Ok(None),
                e => return Err(format!("read value {name}: {}", win_err(e))),
            }
        }
    }

    pub fn string(&self, name: &str) -> Option<String> {
        self.value(name).ok().flatten().and_then(|v| v.as_str().map(str::to_string))
    }

    pub fn dword(&self, name: &str) -> Option<u32> {
        self.value(name).ok().flatten().and_then(|v| v.as_u32())
    }

    /// Names of the subkeys, sorted without regard to case.
    pub fn subkeys(&self) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for i in 0.. {
            let mut name = [0u16; 256]; // a key name is at most 255 characters
            let mut len = name.len() as u32;
            // SAFETY: `name` is `len` characters long; unused out parameters are null.
            match unsafe { RegEnumKeyExW(self.0, i, name.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut()) } {
                ERROR_SUCCESS => out.push(String::from_utf16_lossy(&name[..len as usize])),
                ERROR_NO_MORE_ITEMS => break,
                e => return Err(format!("list subkeys: {}", win_err(e))),
            }
        }
        out.sort_by_key(|s| s.to_lowercase());
        Ok(out)
    }

    /// Every value with its name ("" is the default value), sorted by name without regard to case.
    pub fn values(&self) -> Result<Vec<(String, Value)>, String> {
        let mut out = Vec::new();
        let mut data = vec![0u8; 1024];
        let mut i = 0;
        loop {
            let mut name = vec![0u16; 16_384]; // a value name is at most 16,383 characters
            let (mut nlen, mut kind, mut dlen) = (name.len() as u32, 0u32, data.len() as u32);
            // SAFETY: both buffers are as long as the lengths passed with them.
            match unsafe { RegEnumValueW(self.0, i, name.as_mut_ptr(), &mut nlen, null(), &mut kind, data.as_mut_ptr(), &mut dlen) } {
                ERROR_SUCCESS => {
                    out.push((String::from_utf16_lossy(&name[..nlen as usize]), decode(kind, data[..dlen as usize].to_vec())));
                    i += 1;
                }
                ERROR_MORE_DATA => data = vec![0u8; (dlen as usize).max(data.len() * 2)],
                ERROR_NO_MORE_ITEMS => break,
                e => return Err(format!("list values: {}", win_err(e))),
            }
        }
        out.sort_by_key(|(n, _)| n.to_lowercase());
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn decoding() {
        assert_eq!(decode(REG_SZ, le("abc\0")), Value::Str("abc".into()));
        assert_eq!(decode(REG_SZ, le("no terminator")), Value::Str("no terminator".into()));
        assert_eq!(decode(REG_EXPAND_SZ, le("%TEMP%\\x\0")), Value::Expand("%TEMP%\\x".into()));
        assert_eq!(decode(REG_MULTI_SZ, le("a\0bc\0\0")), Value::Multi(vec!["a".into(), "bc".into()]));
        assert_eq!(decode(REG_DWORD, vec![1, 0, 0, 0]), Value::Dword(1));
        assert_eq!(decode(REG_DWORD, vec![1]), Value::Other(REG_DWORD, vec![1])); // too short to be one
        assert_eq!(decode(REG_QWORD, vec![2, 0, 0, 0, 0, 0, 0, 0]), Value::Qword(2));
    }

    #[test]
    fn live_registry() {
        let k = Key::open(Root::Machine, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", View::Native64).unwrap().unwrap();
        assert!(k.string("ProductName").is_some_and(|s| s.contains("Windows")));
        assert!(k.string("CurrentBuildNumber").is_some_and(|s| s.parse::<u32>().is_ok()));
        assert_eq!(k.value("HuntFacts no such value").unwrap(), None);
        assert!(k.values().unwrap().iter().any(|(n, _)| n == "ProductName"));
        assert!(Key::open(Root::Machine, r"SOFTWARE\HuntFacts\NoSuchKey", View::Native64).unwrap().is_none());
        let sw = Key::open(Root::Machine, "SOFTWARE", View::Native64).unwrap().unwrap();
        assert!(sw.subkeys().unwrap().iter().any(|s| s.eq_ignore_ascii_case("Microsoft")));
        // The 32-bit view is a different place: it has no WOW6432Node of its own.
        let sw32 = Key::open(Root::Machine, "SOFTWARE", View::Wow32).unwrap().unwrap();
        assert!(!sw32.subkeys().unwrap().iter().any(|s| s.eq_ignore_ascii_case("WOW6432Node")));
        assert!(sw.subkeys().unwrap().iter().any(|s| s.eq_ignore_ascii_case("WOW6432Node")));
        // Signed-in users' hives are listed by SID.
        let users = Key::open(Root::Users, "", View::Native64).unwrap().unwrap();
        assert!(users.subkeys().unwrap().iter().any(|s| s.starts_with("S-1-5-")));
    }
}
