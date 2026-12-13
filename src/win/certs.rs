//! Root certificates the machine trusts from its own stores: the machine's registry store, the
//! one Group Policy fills and the enterprise one. The list Windows downloads from Microsoft is
//! not here. Certificates are listed, never exported; private keys are not touched.

use std::ffi::c_void;
use std::ptr::null;

use windows_sys::Win32::Security::Cryptography::{
    CertCloseStore, CertEnumCertificatesInStore, CertGetCertificateContextProperty, CertGetNameStringW, CertOpenStore, CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_SHA1_HASH_PROP_ID, CERT_STORE_OPEN_EXISTING_FLAG,
    CERT_STORE_PROV_SYSTEM_REGISTRY_W, CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_LOCAL_MACHINE,
};

use super::{from_wide, ident::filetime_to_unix, wide};
use crate::harden::Root;

unsafe fn name(cert: *const CERT_CONTEXT, issuer: bool) -> String {
    let mut buf = [0u16; 512];
    // Flag 1 asks for the issuer's name instead of the subject's.
    CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, u32::from(issuer), null(), buf.as_mut_ptr(), buf.len() as u32);
    from_wide(&buf)
}

pub fn roots(errors: &mut Vec<String>) -> Vec<Root> {
    let mut out = Vec::new();
    // Where the store lives: the machine itself, Group Policy (8 << 16), the enterprise (9 << 16).
    for (location, store) in [(CERT_SYSTEM_STORE_LOCAL_MACHINE, "machine"), (8 << 16, "group policy"), (9 << 16, "enterprise")] {
        let wname = wide("ROOT");
        // SAFETY: a valid store name; the store is opened read-only and closed below; every
        // certificate context is freed by the next call to the enumeration, the last by its end.
        unsafe {
            let h = CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0, location | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, wname.as_ptr() as *const c_void);
            if h.is_null() {
                // The policy and enterprise stores are simply not there on a machine nobody manages.
                if store == "machine" {
                    errors.push(format!("root certificates ({store}): {}", std::io::Error::last_os_error()));
                }
                continue;
            }
            let mut cert: *const CERT_CONTEXT = null();
            loop {
                cert = CertEnumCertificatesInStore(h, cert);
                if cert.is_null() {
                    break;
                }
                let (mut hash, mut len) = ([0u8; 20], 20u32);
                let sha1 = if CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, hash.as_mut_ptr() as *mut c_void, &mut len) != 0 { hash[..len as usize].iter().map(|b| format!("{b:02x}")).collect() } else { String::new() };
                let info = (*cert).pCertInfo;
                let not_after = if info.is_null() { None } else { filetime_to_unix(((u64::from((*info).NotAfter.dwHighDateTime) << 32) | u64::from((*info).NotAfter.dwLowDateTime)) as i64) };
                // Property 2 (key provider info) is set when a private key for the certificate is
                // stored on this machine. Only its presence is asked; the key is not opened.
                let mut key_len = 0u32;
                let key_on_machine = CertGetCertificateContextProperty(cert, 2, std::ptr::null_mut(), &mut key_len) != 0;
                out.push(Root { store, subject: name(cert, false), issuer: name(cert, true), sha1, not_after, key_on_machine });
            }
            CertCloseStore(h, 0);
        }
    }
    out.sort_by(|a, b| (a.store, a.subject.to_lowercase(), &a.sha1).cmp(&(b.store, b.subject.to_lowercase(), &b.sha1)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine() {
        let mut errors = Vec::new();
        let r = roots(&mut errors);
        // Every Windows carries Microsoft's own roots in the machine store.
        assert!(r.iter().any(|c| c.store == "machine" && c.subject.contains("Microsoft") && c.sha1.len() == 40 && c.not_after.is_some()), "{} roots, {errors:?}", r.len());
    }
}
