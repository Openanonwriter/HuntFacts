//! Windows services: is one installed, how does it start, is it running. Asks only; never starts,
//! stops or changes a service.

use std::ptr::null;

use windows_sys::Win32::System::Services::{CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_STATUS};

use super::reg::{Key, Root, View};
use super::wide;

/// How the service is set to start; None when there is no service of that name.
pub fn start(name: &str) -> Option<&'static str> {
    let k = Key::open(Root::Machine, &format!(r"SYSTEM\CurrentControlSet\Services\{name}"), View::Native64).ok().flatten()?;
    Some(match k.dword("Start") {
        Some(0) => "boot",
        Some(1) => "system",
        Some(2) => "automatic",
        Some(3) => "manual",
        Some(4) => "disabled",
        _ => "unknown",
    })
}

/// "running", "stopped", "starting", "stopping", "paused", or "unknown" when Windows will not say
/// (no such service, or no right to ask about it).
pub fn state(name: &str) -> &'static str {
    // SAFETY: valid strings and out pointer; both handles are closed before returning.
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return "unknown";
        }
        let svc = OpenServiceW(scm, wide(name).as_ptr(), SERVICE_QUERY_STATUS);
        let mut out = "unknown";
        if !svc.is_null() {
            let mut st: SERVICE_STATUS = std::mem::zeroed();
            if QueryServiceStatus(svc, &mut st) != 0 {
                out = match st.dwCurrentState {
                    1 => "stopped",
                    2 => "starting",
                    3 => "stopping",
                    4 => "running",
                    5 | 6 | 7 => "paused",
                    _ => "unknown",
                };
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
        out
    }
}

/// The running services by the process each lives in. Asks the service manager; opens no process.
pub fn by_pid() -> std::collections::HashMap<u32, Vec<String>> {
    use windows_sys::Win32::System::Services::{EnumServicesStatusExW, ENUM_SERVICE_STATUS_PROCESSW};
    let mut out: std::collections::HashMap<u32, Vec<String>> = std::collections::HashMap::new();
    // SAFETY: the buffer is as long as the size passed and 8-byte aligned (a Vec<u64>); the
    // entries read are within the count the call returned; the handle is closed once.
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT | 0x0004); // + enumerate
        if scm.is_null() {
            return out;
        }
        let mut buf: Vec<u64> = vec![0; 32 * 1024];
        let (mut needed, mut count, mut resume) = (0u32, 0u32, 0u32);
        // SC_ENUM_PROCESS_INFO = 0, SERVICE_WIN32 = 0x30, SERVICE_ACTIVE = 1.
        let mut ok = EnumServicesStatusExW(scm, 0, 0x30, 1, buf.as_mut_ptr() as *mut u8, (buf.len() * 8) as u32, &mut needed, &mut count, &mut resume, null());
        if ok == 0 && needed as usize > buf.len() * 8 {
            buf = vec![0; needed as usize / 8 + 16];
            resume = 0;
            ok = EnumServicesStatusExW(scm, 0, 0x30, 1, buf.as_mut_ptr() as *mut u8, (buf.len() * 8) as u32, &mut needed, &mut count, &mut resume, null());
        }
        if ok != 0 {
            let entries = std::slice::from_raw_parts(buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW, count as usize);
            for e in entries {
                if e.lpServiceName.is_null() || e.ServiceStatusProcess.dwProcessId == 0 {
                    continue;
                }
                let mut len = 0;
                while *e.lpServiceName.add(len) != 0 {
                    len += 1;
                }
                out.entry(e.ServiceStatusProcess.dwProcessId).or_default().push(String::from_utf16_lossy(std::slice::from_raw_parts(e.lpServiceName, len)));
            }
        }
        CloseServiceHandle(scm);
    }
    for v in out.values_mut() {
        v.sort();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_services() {
        // The event log service is on every Windows, starts by itself and is running.
        assert_eq!((start("EventLog"), state("EventLog")), (Some("automatic"), "running"));
        assert_eq!((start("HuntFacts no such service"), state("HuntFacts no such service")), (None, "unknown"));
        // The event log service is listed under the process it runs in.
        assert!(by_pid().values().any(|names| names.iter().any(|n| n.eq_ignore_ascii_case("EventLog"))));
    }
}
