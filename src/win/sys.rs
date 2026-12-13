//! Who is running HuntFacts, with what rights, on which machine and Windows build.

use std::ffi::c_void;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TokenUser, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::SystemInformation::{ComputerNameDnsHostname, ComputerNameNetBIOS, GetComputerNameExW};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::reg::{Key, Root, View};
use super::{from_wide, sid, win_err};

struct Token(HANDLE);

impl Token {
    fn own() -> Result<Token, String> {
        let mut h: HANDLE = null_mut();
        // SAFETY: the pseudo handle of this process is always valid; `h` is a valid out pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h) } == 0 {
            return Err(format!("open own token: {}", win_err(unsafe { GetLastError() })));
        }
        Ok(Token(h))
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenProcessToken and is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Whether this process has administrator rights in effect (an elevated administrator, or SYSTEM).
pub fn elevated() -> Result<bool, String> {
    let t = Token::own()?;
    let (mut e, mut got) = (TOKEN_ELEVATION { TokenIsElevated: 0 }, 0u32);
    // SAFETY: the buffer is a TOKEN_ELEVATION of the size passed.
    if unsafe { GetTokenInformation(t.0, TokenElevation, &mut e as *mut _ as *mut c_void, size_of::<TOKEN_ELEVATION>() as u32, &mut got) } == 0 {
        return Err(format!("read token elevation: {}", win_err(unsafe { GetLastError() })));
    }
    Ok(e.TokenIsElevated != 0)
}

/// The SID this process runs as, and its account name when Windows can name it.
pub fn current_user() -> Result<(String, Option<String>), String> {
    let t = Token::own()?;
    // u64 elements so the TOKEN_USER at the start is aligned; a SID is at most 68 bytes.
    let mut buf = [0u64; 32];
    let mut got = 0u32;
    // SAFETY: the buffer is as long as the size passed; on success it starts with a TOKEN_USER
    // whose SID pointer points into the same buffer, which lives until the end of this function.
    unsafe {
        if GetTokenInformation(t.0, TokenUser, buf.as_mut_ptr() as *mut c_void, size_of_val(&buf) as u32, &mut got) == 0 {
            return Err(format!("read token user: {}", win_err(GetLastError())));
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let text = sid::to_string(user.User.Sid).ok_or("the token's SID could not be written as text")?;
        Ok((text, sid::lookup(user.User.Sid).ok().map(|a| a.full())))
    }
}

/// The machine's own DNS host name (not the cluster name, not an environment variable).
pub fn host_name() -> Option<String> {
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    // SAFETY: the buffer is `len` characters long.
    (unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut len) } != 0).then(|| from_wide(&buf)).filter(|s| !s.is_empty())
}

/// The machine's short (NetBIOS) name: the "domain" part of its local accounts' names.
pub fn netbios_name() -> Option<String> {
    let mut buf = [0u16; 64];
    let mut len = buf.len() as u32;
    // SAFETY: the buffer is `len` characters long.
    (unsafe { GetComputerNameExW(ComputerNameNetBIOS, buf.as_mut_ptr(), &mut len) } != 0).then(|| from_wide(&buf)).filter(|s| !s.is_empty())
}

#[derive(Debug, Default)]
pub struct Os {
    pub product: Option<String>,
    pub display_version: Option<String>,
    pub build: Option<String>,
    pub revision: Option<u32>,
    pub edition: Option<String>,
    pub install_type: Option<String>,
}

impl Os {
    /// "Windows 11 Pro 24H2 build 26100.2314". The registry's ProductName still says "Windows 10"
    /// on Windows 11, so the name is corrected from the build number (22000 and later are 11).
    pub fn describe(&self) -> String {
        let mut name = self.product.clone().unwrap_or_else(|| "Windows".into());
        let build: u32 = self.build.as_deref().and_then(|b| b.parse().ok()).unwrap_or(0);
        if build >= 22_000 && self.install_type.as_deref() == Some("Client") {
            name = name.replace("Windows 10", "Windows 11");
        }
        let mut s = name;
        if let Some(v) = &self.display_version {
            s.push_str(&format!(" {v}"));
        }
        if let Some(b) = &self.build {
            s.push_str(&format!(" build {b}"));
            if let Some(r) = self.revision {
                s.push_str(&format!(".{r}"));
            }
        }
        s
    }
}

pub fn os() -> Result<Os, String> {
    let k = Key::open(Root::Machine, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", View::Native64)?.ok_or("the Windows version key is missing")?;
    Ok(Os {
        product: k.string("ProductName"),
        display_version: k.string("DisplayVersion"),
        build: k.string("CurrentBuildNumber"),
        revision: k.dword("UBR"),
        edition: k.string("EditionID"),
        install_type: k.string("InstallationType"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describe() {
        let os = Os { product: Some("Windows 10 Pro".into()), display_version: Some("24H2".into()), build: Some("26100".into()), revision: Some(2314), edition: None, install_type: Some("Client".into()) };
        assert_eq!(os.describe(), "Windows 11 Pro 24H2 build 26100.2314");
        let srv = Os { product: Some("Windows Server 2022 Datacenter".into()), build: Some("20348".into()), install_type: Some("Server".into()), ..Default::default() };
        assert_eq!(srv.describe(), "Windows Server 2022 Datacenter build 20348");
        assert_eq!(Os::default().describe(), "Windows");
    }

    #[test]
    fn live() {
        let (sid, name) = current_user().unwrap();
        assert!(sid.starts_with("S-1-5-") && name.is_some_and(|n| !n.is_empty()));
        assert!(host_name().is_some());
        assert!(elevated().is_ok());
        let os = os().unwrap();
        assert!(os.build.is_some() && os.describe().starts_with("Windows"), "{os:?}");
    }
}
