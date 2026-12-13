//! The audit policy in force: for every subcategory, whether successes and failures are written
//! to the Security log. Reading it needs administrator.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::core::GUID;
use windows_sys::Win32::Security::Authentication::Identity::{AuditEnumerateSubCategories, AuditFree, AuditLookupSubCategoryNameW, AuditQuerySystemPolicy, AUDIT_POLICY_INFORMATION};

use crate::harden::Audit;

pub fn guid_text(g: &GUID) -> String {
    let d = g.data4;
    format!("{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}", g.data1, g.data2, g.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7])
}

pub fn policy() -> Result<Vec<Audit>, String> {
    let mut out = Vec::new();
    // SAFETY: valid out pointers; each buffer Windows hands back is freed once with AuditFree.
    unsafe {
        let (mut guids, mut count): (*mut GUID, u32) = (null_mut(), 0);
        if AuditEnumerateSubCategories(null(), 1, &mut guids, &mut count) == 0 || guids.is_null() {
            return Err(format!("audit policy: {}", std::io::Error::last_os_error()));
        }
        let mut info: *mut AUDIT_POLICY_INFORMATION = null_mut();
        if AuditQuerySystemPolicy(guids, count, &mut info) == 0 || info.is_null() {
            let e = std::io::Error::last_os_error();
            AuditFree(guids as *const c_void);
            return Err(format!("audit policy: {e} (reading it needs administrator)"));
        }
        for i in std::slice::from_raw_parts(info, count as usize) {
            let mut name: *mut u16 = null_mut();
            let label = if AuditLookupSubCategoryNameW(&i.AuditSubCategoryGuid, &mut name) != 0 && !name.is_null() {
                let len = (0..).take_while(|&k| *name.add(k) != 0).count();
                let s = String::from_utf16_lossy(std::slice::from_raw_parts(name, len));
                AuditFree(name as *const c_void);
                s
            } else {
                String::new()
            };
            // 1 = successes are audited, 2 = failures.
            out.push(Audit { guid: guid_text(&i.AuditSubCategoryGuid), name: label, success: i.AuditingInformation & 1 != 0, failure: i.AuditingInformation & 2 != 0 });
        }
        AuditFree(info as *const c_void);
        AuditFree(guids as *const c_void);
    }
    out.sort_by(|a, b| a.guid.cmp(&b.guid));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine() {
        let g = GUID { data1: 0x0cce9226, data2: 0x69ae, data3: 0x11d9, data4: [0xbe, 0xd3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30] };
        assert_eq!(guid_text(&g), crate::harden::AUDIT_FILTERING_CONNECTION);
    }
}
