//! A small reader for Windows Management Instrumentation: one query, named properties back.
//! WMI is the only documented way to some facts (BitLocker's state, the TPM, what
//! virtualization-based security is actually running, installed updates). It is asked on this
//! machine only, with SELECT queries only: nothing is called and nothing is changed.
//!
//! windows-sys has no COM interfaces, so the four that are needed are called through their
//! tables by position. The positions are those of wbemcli.idl.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::core::{GUID, HRESULT, PCWSTR};
use windows_sys::Win32::Foundation::{SysAllocString, SysFreeString};
use windows_sys::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, SAFEARRAY};
use windows_sys::Win32::System::Ole::{SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound};
use windows_sys::Win32::System::Variant::{VariantClear, VARIANT};

use super::wide;

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Null,
    Int(i64),
    Str(String),
    Bool(bool),
    Ints(Vec<i64>),
}

impl Val {
    pub fn int(&self) -> Option<i64> {
        match self {
            Val::Int(n) => Some(*n),
            // WMI hands 64-bit numbers over as text.
            Val::Str(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<String> {
        match self {
            Val::Str(s) => Some(s.clone()),
            _ => None,
        }
    }

    pub fn flag(&self) -> Option<bool> {
        match self {
            Val::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn ints(&self) -> Option<Vec<i64>> {
        match self {
            Val::Ints(v) => Some(v.clone()),
            _ => None,
        }
    }
}

/// VARIANT as it is laid out in memory: a type number, then the value.
#[repr(C)]
struct Variant {
    vt: u16,
    reserved: [u16; 3],
    data: [usize; 2],
}

const CLSID_WBEM_LOCATOR: GUID = GUID { data1: 0x4590f811, data2: 0x1d3a, data3: 0x11d0, data4: [0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24] };
const IID_IWBEM_LOCATOR: GUID = GUID { data1: 0xdc12a687, data2: 0x737f, data3: 0x11cf, data4: [0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24] };

/// The function at `slot` of a COM object's table.
unsafe fn slot(obj: *mut c_void, slot: usize) -> *const c_void {
    *(*(obj as *const *const *const c_void)).add(slot)
}

unsafe fn release(obj: *mut c_void) {
    if !obj.is_null() {
        let f: unsafe extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(slot(obj, 2));
        f(obj);
    }
}

/// A BSTR that frees itself.
struct Bstr(*const u16);

impl Bstr {
    fn new(s: &str) -> Bstr {
        // SAFETY: a NUL-terminated string; the result is freed in drop.
        Bstr(unsafe { SysAllocString(wide(s).as_ptr()) })
    }
}

impl Drop for Bstr {
    fn drop(&mut self) {
        // SAFETY: allocated by SysAllocString; freeing null is allowed.
        unsafe { SysFreeString(self.0) }
    }
}

fn hr(what: &str, code: HRESULT) -> String {
    let meaning = match code as u32 {
        0x8004_1003 => "access denied (it needs administrator)",
        0x8004_100E => "this Windows does not have it",
        0x8004_1010 => "this Windows does not have that class",
        0x8004_1017 | 0x8004_1002 => "not found",
        0x8007_0005 => "access denied",
        _ => "failed",
    };
    format!("{what}: {meaning} ({:#010x})", code as u32)
}

unsafe fn read(v: &Variant) -> Val {
    const ARRAY: u16 = 0x2000;
    match v.vt {
        2 => Val::Int((v.data[0] as u16 as i16).into()),
        3 => Val::Int((v.data[0] as u32 as i32).into()),
        16 => Val::Int((v.data[0] as u8 as i8).into()),
        17 => Val::Int((v.data[0] as u8).into()),
        18 => Val::Int((v.data[0] as u16).into()),
        19 => Val::Int((v.data[0] as u32).into()),
        11 => Val::Bool(v.data[0] as u16 != 0),
        8 => {
            let p = v.data[0] as *const u16;
            if p.is_null() {
                Val::Str(String::new())
            } else {
                let len = (0..).take_while(|&i| *p.add(i) != 0).count();
                Val::Str(String::from_utf16_lossy(std::slice::from_raw_parts(p, len)))
            }
        }
        t if t == ARRAY | 3 || t == ARRAY | 19 || t == ARRAY | 2 || t == ARRAY | 18 => {
            let sa = v.data[0] as *const SAFEARRAY;
            let (mut lo, mut hi) = (0i32, -1i32);
            let mut out = Vec::new();
            if !sa.is_null() && SafeArrayGetLBound(sa, 1, &mut lo) >= 0 && SafeArrayGetUBound(sa, 1, &mut hi) >= 0 {
                for i in lo..=hi {
                    // Elements are at most four bytes; a zeroed eight-byte slot takes any of them.
                    let mut e = 0i64;
                    if SafeArrayGetElement(sa, &i, &mut e as *mut i64 as *mut c_void) >= 0 {
                        out.push(if t & 0xFF == 2 { (e as i16).into() } else if t & 0xFF == 18 { (e as u16).into() } else if t & 0xFF == 3 { (e as i32).into() } else { (e as u32).into() });
                    }
                }
            }
            Val::Ints(out)
        }
        _ => Val::Null,
    }
}

/// Runs `SELECT ... FROM ...` in a namespace such as `root\CIMV2` and returns, for every object
/// found, the named properties in the order asked. A property the object does not have is Null.
pub fn query(namespace: &str, wql: &str, props: &[&str]) -> Result<Vec<Vec<Val>>, String> {
    type Connect = unsafe extern "system" fn(*mut c_void, *const u16, *const u16, *const u16, *const u16, i32, *const u16, *mut c_void, *mut *mut c_void) -> HRESULT;
    type ExecQuery = unsafe extern "system" fn(*mut c_void, *const u16, *const u16, i32, *mut c_void, *mut *mut c_void) -> HRESULT;
    type Next = unsafe extern "system" fn(*mut c_void, i32, u32, *mut *mut c_void, *mut u32) -> HRESULT;
    type Get = unsafe extern "system" fn(*mut c_void, PCWSTR, i32, *mut Variant, *mut i32, *mut i32) -> HRESULT;

    let what = format!("WMI {namespace}");
    // SAFETY: every pointer handed to COM is valid for its call; every object that comes back is
    // released exactly once; the tables are called with the argument lists wbemcli.idl gives them.
    unsafe {
        // Already initialised in another mode is fine; the result is not needed.
        CoInitializeEx(null(), 0);
        let mut locator: *mut c_void = null_mut();
        let r = CoCreateInstance(&CLSID_WBEM_LOCATOR, null_mut(), 1, &IID_IWBEM_LOCATOR, &mut locator);
        if r < 0 || locator.is_null() {
            return Err(hr(&what, r));
        }
        let mut services: *mut c_void = null_mut();
        let connect: Connect = std::mem::transmute(slot(locator, 3));
        let r = connect(locator, Bstr::new(namespace).0, null(), null(), null(), 0, null(), null_mut(), &mut services);
        release(locator);
        if r < 0 || services.is_null() {
            return Err(hr(&what, r));
        }
        // Encrypted calls as the caller: the BitLocker namespace refuses anything less.
        CoSetProxyBlanket(services, 10, 0, null(), 6, 3, null(), 0);
        let mut found: *mut c_void = null_mut();
        let exec: ExecQuery = std::mem::transmute(slot(services, 20));
        let r = exec(services, Bstr::new("WQL").0, Bstr::new(wql).0, 0x20 | 0x10, null_mut(), &mut found);
        release(services);
        if r < 0 || found.is_null() {
            return Err(hr(&what, r));
        }
        CoSetProxyBlanket(found, 10, 0, null(), 6, 3, null(), 0);
        let next: Next = std::mem::transmute(slot(found, 4));
        let names: Vec<Vec<u16>> = props.iter().map(wide).collect();
        let mut out = Vec::new();
        let mut failure = None;
        loop {
            let (mut obj, mut got): (*mut c_void, u32) = (null_mut(), 0);
            let r = next(found, 30_000, 1, &mut obj, &mut got);
            if r < 0 {
                failure = Some(hr(&what, r));
                break;
            }
            if r != 0 || got == 0 || obj.is_null() {
                break; // no more, or it did not answer in time
            }
            let get: Get = std::mem::transmute(slot(obj, 4));
            let mut row = Vec::with_capacity(names.len());
            for n in &names {
                let mut v = Variant { vt: 0, reserved: [0; 3], data: [0; 2] };
                row.push(if get(obj, n.as_ptr(), 0, &mut v, null_mut(), null_mut()) >= 0 { read(&v) } else { Val::Null });
                VariantClear(&mut v as *mut Variant as *mut VARIANT);
            }
            out.push(row);
            release(obj);
        }
        release(found);
        match failure {
            Some(e) if out.is_empty() => Err(e),
            _ => Ok(out),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asks_this_machine() {
        // One operating system, whose build is the one the registry gives.
        let os = query(r"root\CIMV2", "SELECT BuildNumber, Caption, Primary FROM Win32_OperatingSystem", &["BuildNumber", "Caption", "Primary", "NoSuchProperty"]).unwrap();
        assert_eq!(os.len(), 1, "{os:?}");
        assert_eq!(os[0][0].text(), super::super::sys::os().unwrap().build);
        assert!(os[0][1].text().is_some_and(|c| c.contains("Windows")) && os[0][2] == Val::Bool(true) && os[0][3] == Val::Null, "{os:?}");
        assert!(query(r"root\NoSuchNamespace", "SELECT * FROM X", &[]).unwrap_err().contains("does not have it"));
        assert!(std::mem::size_of::<Variant>() == 24);
    }
}
