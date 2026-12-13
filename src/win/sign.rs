//! Is a program file signed, by whom, and does Windows trust the signature?
//!
//! Two places hold a signature. An embedded one is inside the file. Most files that ship with
//! Windows have none inside: their hash is listed in a signed catalog instead. A check that looks
//! only inside the file calls most of Windows unsigned, so both are checked here.
//!
//! Nothing is fetched from the network: revocation is not checked, and certificate downloads are
//! limited to what is already cached on the box. The verdict is therefore "trusted by this box as
//! it stands", which is what a hunt wants to know.

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::core::w;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, TRUST_E_NOSIGNATURE};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext,
    CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

use super::{from_wide, wide};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    /// A signature inside the file that this box trusts.
    Embedded,
    /// The file's hash is in a signed catalog that this box trusts.
    Catalog,
    /// There is a signature, but Windows does not trust it (see `status`): expired without a
    /// timestamp, an unknown root, a file changed after signing, and so on.
    Untrusted,
    /// No signature inside the file and no catalog lists it.
    Unsigned,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Embedded => "embedded",
            Kind::Catalog => "catalog",
            Kind::Untrusted => "untrusted",
            Kind::Unsigned => "unsigned",
        }
    }
}

#[derive(Debug)]
pub struct Signature {
    pub kind: Kind,
    /// The name on the signing certificate, when there is one. A name is only as good as `kind`:
    /// on an untrusted signature anyone can have written it.
    pub signer: Option<String>,
    /// WinVerifyTrust's answer (an HRESULT; 0 is trusted) for the signature that decided `kind`.
    pub status: i32,
}

impl Signature {
    pub fn trusted(&self) -> bool {
        matches!(self.kind, Kind::Embedded | Kind::Catalog)
    }
}

/// Run WinVerifyTrust on prepared data, read the signer's name, and release the state.
///
/// # Safety
/// `data` must be fully set up for its union choice, and everything it points at must stay alive
/// for the duration of this call.
unsafe fn verify_with(data: &mut WINTRUST_DATA) -> (i32, Option<String>) {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    // No window: INVALID_HANDLE_VALUE tells WinTrust there is no interactive user to ask.
    let status = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, data as *mut _ as *mut c_void);
    let mut signer = None;
    if !data.hWVTStateData.is_null() {
        let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
        let sgnr = if prov.is_null() { null_mut() } else { WTHelperGetProvSignerFromChain(prov, 0, 0, 0) };
        let cert = if sgnr.is_null() { null_mut() } else { WTHelperGetProvCertFromChain(sgnr, 0) };
        if !cert.is_null() && !(*cert).pCert.is_null() {
            let mut name = [0u16; 256];
            let n = CertGetNameStringW((*cert).pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, null(), name.as_mut_ptr(), name.len() as u32);
            if n > 1 {
                signer = Some(from_wide(&name));
            }
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, data as *mut _ as *mut c_void);
    (status, signer)
}

fn base_data() -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    }
}

fn embedded(wpath: &[u16]) -> (i32, Option<String>) {
    let mut file = WINTRUST_FILE_INFO { cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: wpath.as_ptr(), ..Default::default() };
    let mut data = base_data();
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous.pFile = &mut file;
    // SAFETY: `file` and `wpath` outlive the call.
    unsafe { verify_with(&mut data) }
}

/// Look the file's hash up in the box's catalogs. None when no catalog lists it.
fn catalog(wpath: &[u16], handle: HANDLE) -> Option<(i32, Option<String>)> {
    // Current catalogs list SHA-256 hashes; older ones SHA-1. Ask for both, newest first.
    for alg in [w!("SHA256"), w!("SHA1")] {
        let mut admin = 0isize;
        // SAFETY: valid out pointer; a null subsystem means the system's driver and OS catalogs.
        if unsafe { CryptCATAdminAcquireContext2(&mut admin, null(), alg, null(), 0) } == 0 {
            continue;
        }
        let mut hash = [0u8; 64];
        let mut len = hash.len() as u32;
        let mut found = None;
        // SAFETY: `hash` is `len` bytes long; `handle` is an open file; every context acquired
        // here is released before leaving the block.
        unsafe {
            if CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut len, hash.as_mut_ptr(), 0) != 0 {
                let cat = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), len, 0, null_mut());
                if cat != 0 {
                    let mut info = CATALOG_INFO { cbStruct: size_of::<CATALOG_INFO>() as u32, ..Default::default() };
                    if CryptCATCatalogInfoFromContext(cat, &mut info, 0) != 0 {
                        // The member tag of a file in a catalog is its hash in upper-case hex.
                        let tag = wide(hash[..len as usize].iter().map(|b| format!("{b:02X}")).collect::<String>());
                        let mut ci = WINTRUST_CATALOG_INFO {
                            cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                            pcwszCatalogFilePath: info.wszCatalogFile.as_ptr(),
                            pcwszMemberTag: tag.as_ptr(),
                            pcwszMemberFilePath: wpath.as_ptr(),
                            hMemberFile: handle,
                            pbCalculatedFileHash: hash.as_mut_ptr(),
                            cbCalculatedFileHash: len,
                            hCatAdmin: admin,
                            ..Default::default()
                        };
                        let mut data = base_data();
                        data.dwUnionChoice = WTD_CHOICE_CATALOG;
                        data.Anonymous.pCatalog = &mut ci;
                        found = Some(verify_with(&mut data));
                    }
                    CryptCATAdminReleaseCatalogContext(admin, cat, 0);
                }
            }
            CryptCATAdminReleaseContext(admin, 0);
        }
        if found.is_some() {
            return found;
        }
    }
    None
}

/// As `check`, for programs that may belong to an app package: a file that has no signature of
/// its own and lies inside an installed package is reported as "package", with the publisher
/// where its id is a known one. The package's own signature is NOT verified here: the claim
/// rests on the WindowsApps folder, which only Windows' installer can write to.
pub fn check_program(path: &Path) -> Result<(&'static str, Option<String>), String> {
    let s = check(path)?;
    if s.kind == Kind::Unsigned {
        if let Some(package) = crate::exes::app_package(&path.to_string_lossy()) {
            let publisher = crate::exes::package_publisher(package);
            return Ok(("package", Some(if publisher.is_empty() { format!("app package {package}") } else { publisher.to_string() })));
        }
    }
    Ok((s.kind.name(), s.signer))
}

/// Check one file. A caller must not pass a cloud-only file (see `walk`): this opens it.
pub fn check(path: &Path) -> Result<Signature, String> {
    let file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let wpath = wide(path);
    let (status, signer) = embedded(&wpath);
    if status == 0 {
        return Ok(Signature { kind: Kind::Embedded, signer, status });
    }
    match catalog(&wpath, file.as_raw_handle() as HANDLE) {
        Some((0, cat_signer)) => Ok(Signature { kind: Kind::Catalog, signer: cat_signer, status: 0 }),
        // Listed in a catalog that is itself not trusted: say so, with the catalog's answer.
        Some((cat_status, cat_signer)) if status == TRUST_E_NOSIGNATURE => Ok(Signature { kind: Kind::Untrusted, signer: cat_signer, status: cat_status }),
        _ if status == TRUST_E_NOSIGNATURE => Ok(Signature { kind: Kind::Unsigned, signer: None, status }),
        // An embedded signature Windows refused. Files it cannot read as signable at all
        // (a text file, say) also end here when they carry no signature the provider knows:
        // without a signer name they are unsigned.
        _ if signer.is_none() => Ok(Signature { kind: Kind::Unsigned, signer: None, status }),
        _ => Ok(Signature { kind: Kind::Untrusted, signer, status }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn system32(name: &str) -> std::path::PathBuf {
        Path::new(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join("System32").join(name)
    }

    #[test]
    fn windows_files_are_trusted() {
        // Whichever way each is signed on this build of Windows, the box trusts it and Microsoft signed it.
        for name in ["kernel32.dll", "cmd.exe", "ntdll.dll"] {
            let s = check(&system32(name)).unwrap();
            assert!(s.trusted() && s.signer.as_deref().is_some_and(|n| n.contains("Microsoft")), "{name}: {s:?}");
        }
    }

    #[test]
    fn unsigned_and_missing() {
        // The test program itself: freshly built, signed by nobody, listed in no catalog.
        let s = check(&std::env::current_exe().unwrap()).unwrap();
        assert_eq!((s.kind, s.trusted(), &s.signer), (Kind::Unsigned, false, &None), "{s:?}");
        // Not a program at all.
        // (Not a file Windows ships: on current builds even drivers\etc\hosts is listed in a catalog,
        // and Get-AuthenticodeSignature says Valid for it.)
        let text = std::env::temp_dir().join(format!("huntfacts-sign-test-{}.txt", std::process::id()));
        std::fs::write(&text, "not a program, and listed in no catalog\n").unwrap();
        let s = check(&text);
        let _ = std::fs::remove_file(&text);
        let s = s.unwrap();
        assert_eq!(s.kind, Kind::Unsigned, "{s:?}");
        assert!(check(Path::new(r"C:\HuntFacts\no such file.exe")).is_err());
    }
}
