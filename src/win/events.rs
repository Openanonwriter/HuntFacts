//! Read chosen events of the look-back window from the event logs, newest first. Reads only.

use std::ffi::c_void;

use super::{from_wide, wide};
use crate::events::{parse, Facts};

// Declared here so no further crate features are needed.
#[link(name = "wevtapi")]
extern "system" {
    fn EvtQuery(session: isize, path: *const u16, query: *const u16, flags: u32) -> isize;
    fn EvtNext(results: isize, size: u32, events: *mut isize, timeout: u32, flags: u32, returned: *mut u32) -> i32;
    fn EvtRender(context: isize, fragment: isize, flags: u32, size: u32, buffer: *mut c_void, used: *mut u32, properties: *mut u32) -> i32;
    fn EvtClose(handle: isize) -> i32;
}

/// Up to `max` events of these ids from one log, newest first, as the XML Windows renders.
/// The time of the oldest event a log still holds.
fn oldest(log: &str) -> Option<String> {
    let path = wide(log);
    let q = wide("*");
    // SAFETY: as in `query`: NUL-terminated strings, handles closed once, buffer as long as stated.
    unsafe {
        let h = EvtQuery(0, path.as_ptr(), q.as_ptr(), 0x1 | 0x100); // channel path, oldest first
        if h == 0 {
            return None;
        }
        let mut one = [0isize; 1];
        let mut got = 0u32;
        let mut out = None;
        if EvtNext(h, 1, one.as_mut_ptr(), 2000, 0, &mut got) != 0 && got == 1 {
            let mut buf = vec![0u16; 32 * 1024];
            let (mut used, mut props) = (0u32, 0u32);
            if EvtRender(0, one[0], 1, (buf.len() * 2) as u32, buf.as_mut_ptr() as *mut c_void, &mut used, &mut props) != 0 {
                let xml = from_wide(&buf);
                out = xml.split("SystemTime=").nth(1).and_then(|r| r.get(1..)).and_then(|r| r.split(['\'', '"']).next()).map(str::to_string);
            }
            EvtClose(one[0]);
        }
        EvtClose(h);
        out
    }
}

/// An event number means something only together with who wrote it: 104 is "log cleared" from
/// the event log service and a card reader's chatter from its driver (seen on a real PC).
fn query(log: &str, provider: &str, ids: &[u32], days: u32, max: usize) -> Result<Vec<String>, String> {
    query_where(log, provider, ids, "", days, max)
}

/// As `query`, with one more condition on the event's header (for example " and Level=3").
fn query_where(log: &str, provider: &str, ids: &[u32], more: &str, days: u32, max: usize) -> Result<Vec<String>, String> {
    let ids = ids.iter().map(|i| format!("EventID={i}")).collect::<Vec<_>>().join(" or ");
    let ms = u64::from(days) * 86_400_000;
    let q = wide(format!("*[System[Provider[@Name='{provider}'] and ({ids}){more} and TimeCreated[timediff(@SystemTime) <= {ms}]]]"));
    let path = wide(log);
    let mut out = Vec::new();
    // SAFETY: both strings are NUL-terminated; every handle returned is closed once; the render
    // buffer is as long as the size passed.
    unsafe {
        // EvtQueryChannelPath | EvtQueryReverseDirection
        let h = EvtQuery(0, path.as_ptr(), q.as_ptr(), 0x1 | 0x200);
        if h == 0 {
            return Err(format!("{log}: {}", std::io::Error::last_os_error()));
        }
        'all: loop {
            let mut batch = [0isize; 32];
            let mut got = 0u32;
            if EvtNext(h, batch.len() as u32, batch.as_mut_ptr(), 2000, 0, &mut got) == 0 || got == 0 {
                break;
            }
            for (i, &e) in batch[..got as usize].iter().enumerate() {
                if out.len() < max {
                    let mut buf = vec![0u16; 16 * 1024];
                    let (mut used, mut props) = (0u32, 0u32);
                    // EvtRenderEventXml = 1; sizes are in bytes.
                    let mut ok = EvtRender(0, e, 1, (buf.len() * 2) as u32, buf.as_mut_ptr() as *mut c_void, &mut used, &mut props);
                    if ok == 0 && used as usize > buf.len() * 2 {
                        buf = vec![0u16; used as usize / 2 + 2];
                        ok = EvtRender(0, e, 1, (buf.len() * 2) as u32, buf.as_mut_ptr() as *mut c_void, &mut used, &mut props);
                    }
                    if ok != 0 {
                        out.push(from_wide(&buf));
                    }
                }
                EvtClose(e);
                if out.len() >= max {
                    for &rest in &batch[i + 1..got as usize] {
                        EvtClose(rest);
                    }
                    break 'all;
                }
            }
        }
        EvtClose(h);
    }
    Ok(out)
}

/// For the selftest: can the System log be asked at all, and how far back does it reach?
pub fn probe() -> Result<String, String> {
    let n = query("System", "Service Control Manager", &[7036, 7040, 7045], 3650, 5)?.len();
    Ok(format!("System log answers ({n} of 5 sample events read); oldest event {}", oldest("System").unwrap_or_else(|| "not readable".into())))
}

#[link(name = "kernel32")]
extern "system" {
    fn QueryDosDeviceW(device: *const u16, target: *mut u16, max: u32) -> u32;
}

/// The kernel's name of each drive: ("\Device\HarddiskVolume2", "C:").
fn drives() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let name = wide(&drive);
        let mut buf = vec![0u16; 512];
        // SAFETY: a NUL-terminated name and a buffer as long as the length passed.
        if unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } != 0 {
            out.push((from_wide(&buf), drive));
        }
    }
    out
}

/// "\Device\HarddiskVolume2\Windows\x.dll" as "C:\Windows\x.dll"; anything else as it is.
fn drive_path(path: &str, drives: &[(String, String)]) -> String {
    for (device, drive) in drives {
        if path.len() > device.len() && path[..device.len()].eq_ignore_ascii_case(device) && path[device.len()..].starts_with('\\') {
            return format!("{drive}{}", &path[device.len()..]);
        }
    }
    path.to_string()
}

fn set(e: &mut crate::events::Event, name: &str, value: String) {
    match e.data.iter_mut().find(|(k, _)| k == name) {
        Some(d) => d.1 = value,
        None => e.data.push((name.to_string(), value)),
    }
}

pub fn collect(days: u32, errors: &mut Vec<String>) -> Facts {
    use crate::events::{fold_repeats, LOG_APPLOCKER_EXE, LOG_APPLOCKER_SCRIPT, LOG_BITS, LOG_CODE_INTEGRITY, LOG_DEFENDER, LOG_FIREWALL, LOG_POWERSHELL, LOG_RDP, LOG_TASKS, LOG_WMI};
    let mut f = Facts { days, ..Default::default() };
    const DEFENDER: &str = "Microsoft-Windows-Windows Defender";
    const AUDIT: &str = "Microsoft-Windows-Security-Auditing";
    const EVENTLOG: &str = "Microsoft-Windows-Eventlog";
    f.host = super::sys::netbios_name().or_else(super::sys::host_name).unwrap_or_default();
    // PowerShell blocks Windows flagged (level Warning). Each is looked at once to name what
    // it does; its text is then dropped, and Windows' own generated code is only counted.
    match query_where(LOG_POWERSHELL, "Microsoft-Windows-PowerShell", &[4104], " and Level=3", days, 3000) {
        Ok(xmls) => {
            if xmls.len() >= 3000 {
                f.capped.push(format!("{LOG_POWERSHELL} 4104"));
            }
            let (kept, stock) = crate::events::script_blocks(xmls.iter().filter_map(|x| parse(LOG_POWERSHELL, x)).collect());
            f.stock_scripts = stock;
            f.events.extend(kept);
        }
        Err(e) => errors.push(format!("event log {e}")),
    }
    let drives = drives();
    let host = f.host.clone();
    // (log, who writes the event, event ids, most to read)
    let asks: [(&'static str, &str, &[u32], usize); 22] = [
        ("Security", AUDIT, &[4648, 4724, 4722], 2000),
        ("Security", AUDIT, &[4719, 4698], 300),
        (LOG_DEFENDER, DEFENDER, &[5007], 2000),
        (LOG_TASKS, "Microsoft-Windows-TaskScheduler", &[106], 300),
        ("Security", EVENTLOG, &[1102], 100),
        ("Security", AUDIT, &[4720, 4732, 4726, 4740], 300),
        ("Security", AUDIT, &[4625], 2000),
        ("Security", AUDIT, &[4624], 3000),
        ("System", EVENTLOG, &[104], 100),
        ("System", "Service Control Manager", &[7045], 300),
        (LOG_DEFENDER, DEFENDER, &[1116, 1117, 5001, 5010, 5012, 5013], 300),
        (LOG_FIREWALL, "Microsoft-Windows-Windows Firewall With Advanced Security", &[2004, 2097], 3000),
        ("Application", "MsiInstaller", &[1033, 1034], 1000),
        (LOG_BITS, "Microsoft-Windows-Bits-Client", &[3], 2000),
        (LOG_BITS, "Microsoft-Windows-Bits-Client", &[59], 2000),
        (LOG_CODE_INTEGRITY, "Microsoft-Windows-CodeIntegrity", &[3033], 3000),
        (LOG_CODE_INTEGRITY, "Microsoft-Windows-CodeIntegrity", &[3077], 1000),
        (LOG_APPLOCKER_EXE, "Microsoft-Windows-AppLocker", &[8004], 1000),
        (LOG_APPLOCKER_SCRIPT, "Microsoft-Windows-AppLocker", &[8007], 1000),
        (LOG_WMI, "Microsoft-Windows-WMI-Activity", &[5861], 100),
        ("System", "Microsoft-Windows-Kernel-General", &[1], 3000),
        // Asked last, and only used when the Security log could not be read.
        (LOG_RDP, "Microsoft-Windows-TerminalServices-LocalSessionManager", &[21, 25], 1000),
    ];
    for (log, provider, ids, max) in asks {
        if log == LOG_RDP && !f.unread.iter().any(|u| u == "Security") {
            continue;
        }
        match query(log, provider, ids, days, max) {
            Ok(xmls) => {
                if xmls.len() >= max {
                    f.capped.push(format!("{log} {}", ids.iter().map(u32::to_string).collect::<Vec<_>>().join(",")));
                }
                // Of each kind only what the judgement uses is kept: of the sign-ins those over
                // Remote Desktop and those of people from other machines; of Defender's settings
                // changes (hundreds of its own housekeeping) exclusions and protection settings;
                // of firewall rules the inbound allow ones; of clock changes the jumps.
                let mut kept: Vec<crate::events::Event> = xmls
                    .iter()
                    .filter_map(|x| parse(log, x))
                    .filter(|e| match e.id {
                        4648 => crate::events::explicit_elsewhere(e, &host),
                        4624 => e.get("LogonType") == "10" || crate::events::from_another_machine(e),
                        5007 => crate::events::exclusion_added(e.get("New Value")).is_some() || crate::events::defender_setting(e.get("New Value")).is_some() || crate::events::defender_setting(e.get("Old Value")).is_some(),
                        2004 | 2097 => e.get("Direction") == "1" && e.get("Action") == "3",
                        1 => e.get("Reason") == "1" && crate::events::clock_moved(e).is_some_and(|s| s.abs() >= crate::events::CLOCK_JUMP_SECS),
                        21 | 25 => !matches!(e.get("Address"), "" | "LOCAL"),
                        _ => true,
                    })
                    .collect();
                for e in &mut kept {
                    match e.id {
                        4648 => {
                            let pair = format!("{} -> {}", e.get("SubjectUserName"), e.get("TargetUserName"));
                            e.data.push(("Pair".to_string(), pair));
                        }
                        2004 | 2097 => {
                            let sid = e.get("ModifyingUser").to_string();
                            if sid.starts_with("S-1-") {
                                set(e, "ModifyingUserName", super::acl::display(&sid));
                            }
                        }
                        // Only where from: the rest of an address can carry access tokens.
                        59 => {
                            let origin = crate::events::url_origin(e.get("url"));
                            set(e, "url", origin);
                        }
                        3033 => {
                            for name in ["FileNameBuffer", "ProcessNameBuffer"] {
                                let p = drive_path(e.get(name), &drives);
                                set(e, name, p);
                            }
                        }
                        3077 => {
                            for name in ["File Name", "Process Name"] {
                                let p = drive_path(e.get(name), &drives);
                                set(e, name, p);
                            }
                        }
                        1 => {
                            let p = drive_path(e.get("ProcessName"), &drives);
                            set(e, "ProcessName", p);
                        }
                        _ => {}
                    }
                }
                for (id, keys) in [(2004u32, &["RuleName", "ApplicationPath", "ModifyingApplication"][..]), (2097, &["RuleName", "ApplicationPath", "ModifyingApplication"]), (1033, &["#1", "#2", "#4"]), (1034, &["#1", "#2"]), (3, &["jobTitle", "processPath", "jobOwner"]), (59, &["name", "url"]), (3033, &["FileNameBuffer", "ProcessNameBuffer"]), (3077, &["File Name", "Process Name"]), (8004, &["FilePath"]), (8007, &["FilePath"])] {
                    if ids.contains(&id) {
                        kept = fold_repeats(kept, id, keys);
                    }
                }
                f.events.extend(kept);
            }
            Err(e) => {
                // A log this Windows does not have, or one that is switched off, is not a failure
                // to read: it is said once, by name.
                let missing = e.contains("os error 15007") || e.contains("os error 15001") || e.contains("os error 2)");
                if log == "Security" {
                    if !f.unread.iter().any(|u| u == log) {
                        f.unread.push(log.to_string());
                        errors.push(format!("event log {e} (the Security log needs administrator)"));
                    }
                } else if missing || log == LOG_TASKS {
                    if !f.absent.iter().any(|u| u == log) {
                        f.absent.push(log.to_string());
                    }
                } else if !f.unread.iter().any(|u| u == log) {
                    f.unread.push(log.to_string());
                    errors.push(format!("event log {e}"));
                }
            }
        }
    }
    for log in ["Security", "System", LOG_POWERSHELL, LOG_DEFENDER] {
        if let Some(t) = oldest(log) {
            f.oldest.push((log.to_string(), t));
        }
    }
    f.now = crate::clock::iso(crate::clock::unix_now());
    // A service path, task action or command in an event can carry a key or password: the
    // value is taken out before anything is judged or written.
    for e in f.events.iter_mut() {
        for (_, value) in e.data.iter_mut() {
            *value = crate::model::command_without_secrets(value);
        }
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine() {
        // The System log is readable by everybody and has a start-up event on every machine.
        let xmls = query("System", "EventLog", &[6005, 6009], 3650, 3).unwrap();
        assert!(!xmls.is_empty() && xmls[0].contains("<EventID"), "{xmls:?}");
        assert!(parse("System", &xmls[0]).is_some_and(|e| e.time.len() >= 19));
        assert!(query("No such log", "x", &[1], 1, 1).is_err());
        assert!(oldest("System").is_some_and(|t| t.len() >= 19) && oldest("No such log").is_none());
        // The same number from another writer is not returned.
        assert!(query("System", "No such provider", &[6005, 6009], 3650, 3).unwrap().is_empty());
    }
}
