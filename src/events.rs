//! What the event logs say happened in the look-back window that an intruder would cause: a log
//! wiped, an account made or made administrator, a service installed, Defender finding
//! something or being switched off, sign-ins failing in bulk or arriving over Remote Desktop.
//! The judgement is here and is tested on any machine. Command lines are not read.

use crate::model::{Finding, Severity};

pub const LOG_DEFENDER: &str = "Microsoft-Windows-Windows Defender/Operational";
pub const LOG_POWERSHELL: &str = "Microsoft-Windows-PowerShell/Operational";
pub const LOG_TASKS: &str = "Microsoft-Windows-TaskScheduler/Operational";
pub const LOG_FIREWALL: &str = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall";
pub const LOG_BITS: &str = "Microsoft-Windows-Bits-Client/Operational";
pub const LOG_CODE_INTEGRITY: &str = "Microsoft-Windows-CodeIntegrity/Operational";
pub const LOG_APPLOCKER_EXE: &str = "Microsoft-Windows-AppLocker/EXE and DLL";
pub const LOG_APPLOCKER_SCRIPT: &str = "Microsoft-Windows-AppLocker/MSI and Script";
pub const LOG_WMI: &str = "Microsoft-Windows-WMI-Activity/Operational";
pub const LOG_RDP: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";
/// A clock change smaller than this is the time service keeping time, not somebody moving it.
pub const CLOCK_JUMP_SECS: i64 = 300;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Event {
    pub log: &'static str,
    pub id: u32,
    /// As the log gives it: "2026-12-08T20:12:13.123Z".
    pub time: String,
    /// Named values of the event.
    pub data: Vec<(String, String)>,
}

impl Event {
    pub fn get(&self, name: &str) -> &str {
        self.data.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map_or("", |(_, v)| v.as_str())
    }
}

#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub days: u32,
    pub events: Vec<Event>,
    /// Logs that could not be read (the Security log needs administrator), by name.
    pub unread: Vec<String>,
    /// Logs this Windows does not have or has switched off: nothing to read, and not an error.
    pub absent: Vec<String>,
    /// A query returned as many events as were asked for: there may be more.
    pub capped: Vec<String>,
    /// The time of the oldest event each log still holds: (log, time as the log gives it).
    pub oldest: Vec<(String, String)>,
    /// PowerShell blocks Windows flagged that were set aside as its own generated code or
    /// files under Windows' and Program Files' folders.
    pub stock_scripts: u32,
    /// This machine's name, to tell "toward another machine" from "toward itself".
    pub host: String,
    /// When the run looked, in the same form.
    pub now: String,
}

/// Days from 1970-01-01 to the date at the start of an ISO time ("2026-12-03T06:16:23Z").
fn day_number(iso: &str) -> Option<i64> {
    let (y, m, d): (i64, i64, i64) = (iso.get(0..4)?.parse().ok()?, iso.get(5..7)?.parse().ok()?, iso.get(8..10)?.parse().ok()?);
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    Some(era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468)
}

/// Whole days between two ISO times; None when either cannot be read.
pub fn days_between(earlier: &str, later: &str) -> Option<i64> {
    Some(day_number(later)? - day_number(earlier)?)
}

/// What changed in an audit setting, from Windows' code for it.
fn audit_change(code: &str) -> (&'static str, bool) {
    match code.trim() {
        "%%8448" => ("success auditing removed", true),
        "%%8450" => ("failure auditing removed", true),
        "%%8449" => ("success auditing added", false),
        "%%8451" => ("failure auditing added", false),
        _ => ("changed", false),
    }
}

/// The name of an audit subcategory from its id, for the ones worth naming.
pub fn audit_name(guid: &str) -> &'static str {
    match guid.trim_matches(['{', '}']).to_lowercase().get(..8).unwrap_or("") {
        "0cce9210" => "Security State Change",
        "0cce9211" => "Security System Extension",
        "0cce9212" => "System Integrity",
        "0cce9215" => "Logon",
        "0cce9216" => "Logoff",
        "0cce9217" => "Account Lockout",
        "0cce9224" => "File Share",
        "0cce9225" => "Filtering Platform Packet Drop",
        "0cce9226" => "Filtering Platform Connection",
        "0cce922b" => "Process Creation",
        "0cce922f" => "Audit Policy Change",
        "0cce9235" => "User Account Management",
        "0cce9237" => "Security Group Management",
        "0cce923f" => "Credential Validation",
        _ => "",
    }
}

/// From a Defender settings-change event: the exclusion that was added, as "Paths: C:\x".
pub fn exclusion_added(new_value: &str) -> Option<String> {
    let rest = new_value.split("\\Exclusions\\").nth(1)?;
    let (kind, what) = rest.split_once('\\')?;
    let what = what.rsplit_once(" = ").map_or(what, |x| x.0);
    // Defender writes some paths in the long form; the prefix is noise to a reader.
    let what = what.strip_prefix(r"\\?\").unwrap_or(what);
    (!what.trim().is_empty()).then(|| format!("{kind}: {what}"))
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

/// The text of the first element called `name`: `<name ...>text</name>`.
fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}");
    let mut from = 0;
    while let Some(i) = xml[from..].find(&open) {
        let at = from + i + open.len();
        let next = xml[at..].chars().next()?;
        if next == '>' || next == ' ' {
            let start = at + xml[at..].find('>')? + 1;
            if xml[..start].ends_with("/>") {
                return Some("");
            }
            return xml[start..].find(&format!("</{name}>")).map(|end| &xml[start..start + end]);
        }
        from = at;
    }
    None
}

/// One event from the XML Windows renders for it.
pub fn parse(log: &'static str, xml: &str) -> Option<Event> {
    let id = element(xml, "EventID")?.trim().parse().ok()?;
    let time = xml.split("SystemTime=").nth(1).and_then(|r| r.get(1..)).and_then(|r| r.split(['\'', '"']).next()).unwrap_or("").to_string();
    let mut data = Vec::new();
    // <Data Name='X'>value</Data>
    for part in xml.split("<Data Name=").skip(1) {
        let quote = part.chars().next().unwrap_or('\'');
        let Some(name) = part.get(1..).and_then(|r| r.split(quote).next()) else { continue };
        let after = &part[1 + name.len() + 1..];
        let value = if after.starts_with("/>") { "" } else { after.strip_prefix('>').and_then(|r| r.split("</Data>").next()).unwrap_or("") };
        data.push((name.to_string(), unescape(value)));
    }
    // <Data>value</Data> with no name (the Application log's older writers): "#1", "#2", ...
    for (i, part) in xml.split("<Data>").skip(1).enumerate() {
        data.push((format!("#{}", i + 1), unescape(part.split("</Data>").next().unwrap_or(""))));
    }
    // Events that keep their values in elements of their own (a cleared log, Defender's).
    for name in ["SubjectUserName", "SubjectDomainName", "Channel", "BackupPath", "User", "SessionID", "Address"] {
        if !data.iter().any(|(k, _)| k == name) {
            if let Some(v) = xml.split("<UserData>").nth(1).and_then(|u| element(u, name)) {
                data.push((name.to_string(), unescape(v)));
            }
        }
    }
    Some(Event { log, id, time, data })
}

/// An address outside the private ranges: a sign-in from the internet.
pub fn public_address(ip: &str) -> bool {
    let ip = ip.trim().trim_start_matches("::ffff:");
    let v4: Vec<u8> = ip.split('.').filter_map(|p| p.parse().ok()).collect();
    if v4.len() == 4 && ip.split('.').count() == 4 {
        return !(v4[0] == 10 || v4[0] == 127 || (v4[0] == 172 && (16..32).contains(&v4[1])) || (v4[0] == 192 && v4[1] == 168) || (v4[0] == 169 && v4[1] == 254) || (v4[0] == 100 && (64..128).contains(&v4[1])) || v4[0] == 0);
    }
    let l = ip.to_lowercase();
    l.contains(':') && !(l == "::1" || l.starts_with("fe80") || l.starts_with("fc") || l.starts_with("fd") || l == "::")
}

/// What a PowerShell script block that Windows flagged holds, by the kinds of thing an
/// intruder's script does. Only these names are kept; the script's text is not.
pub fn script_indicators(text: &str) -> Vec<&'static str> {
    let t = text.to_lowercase();
    let has = |w: &str| t.contains(w);
    let mut out = Vec::new();
    if has("amsiutils") || has("amsiinitfailed") || has("amsiscanbuffer") {
        out.push("switches off script scanning (AMSI)");
    }
    if has("virtualalloc") || has("createthread") || has("writeprocessmemory") || has("virtualprotect") {
        out.push("writes code into memory");
    }
    if has("mimikatz") || has("sekurlsa") || has("lsadump") || has("invoke-kerberoast") || has("rubeus") {
        out.push("names a credential-theft tool");
    }
    if has("downloadstring") || has("downloadfile") || has("invoke-webrequest") || has("net.webclient") || has("start-bitstransfer") {
        out.push("downloads from the network");
    }
    if (has("frombase64string") || has("-encodedcommand") || has(" -enc ")) && (has("invoke-expression") || has("iex ") || has("iex(")) {
        out.push("decodes hidden text and runs it");
    }
    if has("add-mppreference") || has("set-mppreference") || has("disablerealtimemonitoring") {
        out.push("changes Defender's settings");
    }
    if has("new-localuser") || has("net user ") || has("add-localgroupmember") || has("net localgroup ") {
        out.push("creates accounts or changes groups");
    }
    out
}

/// A flagged script block that is Windows' own generated module code, or a file under Windows'
/// or Program Files' folders: seen by the hundred on a real PC, and nobody's script.
pub fn script_is_stock(path: &str, text: &str) -> bool {
    let p = path.to_lowercase();
    let rest = p.get(2..).unwrap_or("");
    text.contains("__cmdletization_") || rest.starts_with("\\windows\\") || rest.starts_with("\\program files\\") || rest.starts_with("\\program files (x86)\\")
}

/// One account using another account's password toward another machine (runas /netonly, a
/// mapped drive with other credentials, remote tools): not Windows signing a user in.
pub fn explicit_elsewhere(e: &Event, this_host: &str) -> bool {
    let (subject, target, server) = (e.get("SubjectUserName"), e.get("TargetUserName"), e.get("TargetServerName"));
    e.id == 4648 && !subject.is_empty() && !subject.ends_with('$') && e.get("SubjectUserSid") != "S-1-5-18" && !target.is_empty() && !target.eq_ignore_ascii_case(subject) && !server.is_empty() && !server.eq_ignore_ascii_case("localhost") && !server.eq_ignore_ascii_case(this_host)
}

/// A network sign-in (file sharing, remote management, remote tools) by a person's account from
/// another machine: not the machine's own accounts, not anonymous, not from itself.
pub fn from_another_machine(e: &Event) -> bool {
    let (user, ip) = (e.get("TargetUserName"), e.get("IpAddress").trim());
    e.id == 4624
        && e.get("LogonType") == "3"
        && !user.is_empty()
        && !user.ends_with('$')
        && !user.eq_ignore_ascii_case("ANONYMOUS LOGON")
        && !matches!(e.get("TargetDomainName").to_uppercase().as_str(), "NT AUTHORITY" | "FONT DRIVER HOST" | "WINDOW MANAGER")
        && !matches!(ip, "" | "-" | "::1" | "127.0.0.1")
        && !ip.starts_with("fe80")
}

/// A service or driver installed from a place installers do not use, or as a command.
pub fn odd_service_path(path: &str) -> bool {
    let p = path.to_lowercase();
    [r"\users\", r"\temp\", r"\programdata\", r"\perflogs\", r"\public\", "cmd.exe", "cmd /c", "powershell", "rundll32", "mshta", "regsvr32", "%comspec%", r"\\"].iter().any(|w| p.contains(w)) && !p.contains(r"\programdata\microsoft\windows defender\")
}

/// A Defender setting that matters when it changes, from the value line of a settings event:
/// `HKLM\SOFTWARE\Microsoft\Windows Defender\SpyNet\SubmitSamplesConsent = 0x1`. Gives the
/// setting in words and what follows the `=`. Defender's own housekeeping values give None.
pub fn defender_setting(line: &str) -> Option<(&'static str, &str)> {
    let (key, value) = line.split_once(" = ").unwrap_or((line, ""));
    let k = key.to_lowercase();
    let name = if k.ends_with(r"\real-time protection\disablerealtimemonitoring") {
        "real-time protection (DisableRealtimeMonitoring)"
    } else if k.ends_with(r"\real-time protection\disablebehaviormonitoring") {
        "behaviour monitoring (DisableBehaviorMonitoring)"
    } else if k.ends_with(r"\real-time protection\disableioavprotection") {
        "scanning of downloaded files (DisableIOAVProtection)"
    } else if k.ends_with(r"\real-time protection\disablescriptscanning") {
        "script scanning (DisableScriptScanning)"
    } else if k.ends_with(r"\real-time protection\disableonaccessprotection") {
        "scanning of files as they are opened (DisableOnAccessProtection)"
    } else if k.ends_with(r"\disableantispyware") || k.ends_with(r"\disableantivirus") {
        "Defender as a whole (DisableAntiSpyware / DisableAntiVirus)"
    } else if k.ends_with(r"\spynet\spynetreporting") {
        "cloud-delivered protection (SpynetReporting)"
    } else if k.ends_with(r"\spynet\submitsamplesconsent") {
        "automatic sample submission (SubmitSamplesConsent)"
    } else if k.ends_with(r"\features\tamperprotection") {
        "tamper protection (TamperProtection)"
    } else if k.contains(r"\windows defender exploit guard\") {
        "exploit guard and attack surface reduction"
    } else if k.contains(r"\threats\threatseveritydefaultaction") || k.contains(r"\threats\threatiddefaultaction") {
        "what Defender does with a threat it finds"
    } else {
        return None;
    };
    Some((name, value.trim()))
}

fn number(text: &str) -> Option<u64> {
    let t = text.trim();
    match t.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => t.parse().ok(),
    }
}

/// Does a Defender settings change switch something off? `key` as in the event, `new` its new value.
pub fn defender_lowered(line: &str) -> bool {
    let (key, value) = line.split_once(" = ").unwrap_or((line, ""));
    let k = key.to_lowercase();
    let leaf = k.rsplit('\\').next().unwrap_or("");
    match number(value) {
        Some(v) if leaf.starts_with("disable") => v != 0,
        Some(v) if leaf == "spynetreporting" => v == 0,
        // 5 is on (4 off, and other numbers on managed machines): anything but 5 is not plainly on.
        Some(v) if leaf == "tamperprotection" => v != 5,
        _ => false,
    }
}

/// The network profiles of a firewall rule event, from its bit mask.
pub fn profiles_text(mask: &str) -> String {
    let Some(m) = number(mask) else { return String::new() };
    if m & 7 == 7 || m >= 0x7fff_ffff {
        return "every profile".into();
    }
    let v: Vec<&str> = [(1, "Domain"), (2, "Private"), (4, "Public")].iter().filter(|(bit, _)| m & bit != 0).map(|(_, n)| *n).collect();
    v.join(", ")
}

/// A firewall rule put in by a person or a script, not by an installer or by Windows: the tools
/// that do it by hand.
pub fn rule_by_hand(modifying_application: &str) -> bool {
    matches!(crate::exes::file_name(modifying_application).to_lowercase().as_str(), "mmc.exe" | "netsh.exe" | "powershell.exe" | "pwsh.exe" | "cmd.exe" | "reg.exe" | "regedit.exe" | "wscript.exe" | "cscript.exe" | "rundll32.exe" | "mshta.exe" | "wmic.exe")
}

/// The host of a URL, with its scheme: "http://example.test".
pub fn url_origin(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if scheme.is_empty() { host.to_string() } else { format!("{scheme}://{host}") }
}

/// A BITS download that is not what updaters do: made by a script host or the BITS command
/// line, by a program outside Windows' and Program Files' folders, or from a bare address.
pub fn bits_odd(program: &str, url: &str) -> bool {
    let p = program.to_lowercase();
    let rest = p.get(2..).unwrap_or("");
    let name = crate::exes::file_name(&p).to_string();
    let host = url_origin(url);
    let host = host.rsplit("://").next().unwrap_or("").split(':').next().unwrap_or("");
    let bare_address = !host.is_empty() && host.split('.').count() == 4 && host.split('.').all(|x| x.parse::<u8>().is_ok());
    let tool = matches!(name.as_str(), "powershell.exe" | "pwsh.exe" | "bitsadmin.exe" | "cmd.exe" | "wscript.exe" | "cscript.exe" | "mshta.exe" | "rundll32.exe");
    let outside = !p.is_empty() && !(rest.starts_with(r"\windows\") || rest.starts_with(r"\program files\") || rest.starts_with(r"\program files (x86)\") || rest.starts_with(r"\programdata\microsoft\"));
    bare_address || tool || outside
}

/// Seconds the clock was moved by, from a time-change event; None when it cannot be read.
pub fn clock_moved(e: &Event) -> Option<i64> {
    let (new, old) = (crate::clock::parse_iso(e.get("NewTime"))?, crate::clock::parse_iso(e.get("OldTime"))?);
    Some(new as i64 - old as i64)
}

/// What an event is, in words, for the timeline and the EVENT lines. `log` matters: the same
/// number means different things from different writers.
pub fn what(log: &str, id: u32, e: &Event) -> String {
    let defender = log.contains("Windows Defender");
    match (id, log) {
        (1116, _) if defender => "Defender found a threat".into(),
        (1117, _) if defender => "Defender acted on a threat".into(),
        (5001, _) if defender => "Defender's real-time protection was switched OFF".into(),
        (5010, _) if defender => "Defender's scanning for spyware and unwanted software was switched OFF".into(),
        (5012, _) if defender => "Defender's scanning for viruses was switched OFF".into(),
        (5013, _) if defender => "Defender put back a setting something tried to change (tamper protection)".into(),
        // Defender sets a file aside under "TemporaryPaths" by itself while it cleans up.
        (5007, _) if e.get("New Value").contains(r"\Exclusions\TemporaryPaths\") => "Defender set a file aside while cleaning up (its own temporary exclusion)".into(),
        (5007, _) if e.get("New Value").contains(r"\Exclusions\") => "A Defender exclusion was ADDED or changed".into(),
        (5007, _) => "A Defender protection setting was changed".into(),
        (7045, "System") => "A service was installed".into(),
        (4698, "Security") => "A scheduled task was created".into(),
        (106, _) => "A scheduled task was registered".into(),
        (1102, "Security") => "The Security log was CLEARED".into(),
        (104, "System") => "An event log was CLEARED".into(),
        (4720, "Security") => "A user account was created".into(),
        (4726, "Security") => "A user account was deleted".into(),
        (4722, "Security") => "A user account was enabled".into(),
        (4724, "Security") => "A password reset was attempted".into(),
        (4732, "Security") => "A member was added to a local group".into(),
        (4740, "Security") => "An account was locked out after wrong passwords".into(),
        (4719, "Security") => "The audit policy was changed".into(),
        (4648, "Security") => "A sign-in used another account's password toward another machine".into(),
        (4624, "Security") if e.get("LogonType") == "10" => "A sign-in over Remote Desktop".into(),
        (4624, "Security") => "A sign-in over the network from another machine".into(),
        (4104, _) => "PowerShell ran a script block that Windows itself marked as suspicious".into(),
        (21, _) => "A Remote Desktop session was opened".into(),
        (25, _) => "A Remote Desktop session was reconnected".into(),
        (1033, "Application") if e.get("#4") == "0" => "A program was installed (Windows Installer)".into(),
        (1033, "Application") => "A program's installation failed (Windows Installer)".into(),
        (1034, "Application") => "A program was removed (Windows Installer)".into(),
        (2004 | 2097, _) => "An inbound allow rule was added to the firewall".into(),
        (3, _) => "A background download (BITS) job was created".into(),
        (59, _) => "A background download (BITS) started".into(),
        (1, "System") => "The clock was changed".into(),
        (3033, _) => "Windows refused to load a file into a protected process".into(),
        (3077, _) => "Application control (WDAC) blocked a file".into(),
        (8004 | 8007, _) => "AppLocker blocked a file".into(),
        (5861, _) => "A permanent WMI event subscription was registered".into(),
        (n, _) => format!("Event {n}"),
    }
}

/// The event's facts as a sentence part, for a person: who, what, from where. Empty when the
/// named values (the EVENT line's `detail`) already read well.
pub fn summary(e: &Event) -> String {
    let named = |name: &str| Some(e.get(name)).filter(|v| !v.is_empty() && *v != "-" && *v != "(NULL)");
    let who = |user: &str, domain: &str| match (named(domain), named(user)) {
        (Some(d), Some(u)) => format!("{d}\\{u}"),
        (None, Some(u)) => u.to_string(),
        _ => "(not named)".to_string(),
    };
    match (e.id, e.log) {
        (4624, "Security") => format!("{} from {}{}", who("TargetUserName", "TargetDomainName"), named("IpAddress").unwrap_or("(no address)"), named("WorkstationName").map(|w| format!(" (machine {w})")).unwrap_or_default()),
        (21 | 25, _) => format!("{} from {}", named("User").unwrap_or("(not named)"), named("Address").unwrap_or("(no address)")),
        (4648, "Security") => format!("{} used the account {} toward {} with {}", who("SubjectUserName", "SubjectDomainName"), who("TargetUserName", "TargetDomainName"), named("TargetServerName").unwrap_or("(not named)"), named("ProcessName").unwrap_or("(program not named)")),
        (4720 | 4722 | 4724 | 4726 | 4740, "Security") => format!("{} by {}", who("TargetUserName", if e.id == 4740 { "" } else { "TargetDomainName" }), who("SubjectUserName", "SubjectDomainName")),
        (4732, "Security") => format!("{} added to {} by {}", named("MemberName").or(named("MemberSid")).unwrap_or("(not named)"), named("TargetUserName").unwrap_or("a group"), who("SubjectUserName", "SubjectDomainName")),
        (1116 | 1117, _) => format!("{} in {}", named("Threat Name").unwrap_or("a threat"), threat_path(e.get("Path"))),
        (5013, _) => format!("{}: {}", named("Changed Type").unwrap_or("changed"), defender_setting(e.get("Value")).map_or_else(|| e.get("Value").to_string(), |(n, v)| format!("{n} {v}"))),
        (5007, _) if exclusion_added(e.get("New Value")).is_some() => exclusion_added(e.get("New Value")).unwrap_or_default(),
        (5007, _) => match (defender_setting(e.get("Old Value")), defender_setting(e.get("New Value"))) {
            (old, Some((n, new))) => format!("{n}: {} -> {new}", old.map_or("(not set)", |o| o.1)),
            (Some((n, old)), None) => format!("{n}: {old} -> (removed)"),
            _ => String::new(),
        },
        (1033 | 1034, "Application") => format!("{} {}{}{}", e.get("#1"), e.get("#2"), named("#5").map(|m| format!(" ({m})")).unwrap_or_default(), if e.id == 1033 && e.get("#4") != "0" { format!(", Windows Installer status {}", e.get("#4")) } else { String::new() }),
        (2004 | 2097, _) => format!("\"{}\"{}{}{}, added with {} by {}", e.get("RuleName"), named("ApplicationPath").map(|a| format!(" for {a}")).unwrap_or_else(|| " for any program".into()), named("LocalPorts").filter(|p| *p != "*").map(|p| format!(", port(s) {p}")).unwrap_or_else(|| ", any port".into()), Some(profiles_text(e.get("Profiles"))).filter(|p| !p.is_empty()).map(|p| format!(", on {p}")).unwrap_or_default(), named("ModifyingApplication").unwrap_or("(program not named)"), named("ModifyingUserName").or(named("ModifyingUser")).unwrap_or("(not named)")),
        (3, _) => format!("\"{}\" by {} as {}", e.get("jobTitle"), named("processPath").unwrap_or("(program not named)"), named("jobOwner").unwrap_or("(not named)")),
        (59, _) => format!("\"{}\" from {}", e.get("name"), url_origin(e.get("url"))),
        (1, "System") => format!("moved by {} s, from {} to {}, by {}", clock_moved(e).unwrap_or(0), e.get("OldTime").get(..19).unwrap_or(""), e.get("NewTime").get(..19).unwrap_or(""), named("ProcessName").unwrap_or("(program not named)")),
        (3033, _) => format!("{} into {}", named("FileNameBuffer").unwrap_or("(file not named)"), named("ProcessNameBuffer").unwrap_or("(process not named)")),
        (3077, _) => format!("{} (started by {})", named("File Name").unwrap_or("(file not named)"), named("Process Name").unwrap_or("(process not named)")),
        (8004 | 8007, _) => format!("{}{}", named("FilePath").or(named("FullFilePath")).unwrap_or("(file not named)"), named("TargetUser").map(|u| format!(" for {u}")).unwrap_or_default()),
        (5861, _) => named("CONSUMER").or(named("ESS")).unwrap_or("").chars().take(300).collect(),
        (4104, _) => format!("{}{}", named("Path").unwrap_or("typed or passed on the command line, no file"), named("Indicators").map(|i| format!(", by the words in it, it {}", i.replace("; ", ", "))).unwrap_or_default()),
        _ => String::new(),
    }
}

/// Defender's path for a threat, less its prefixes and the part naming a process.
pub fn threat_path(path: &str) -> &str {
    let p = path.split("; ").next().unwrap_or("").split(" process:_").next().unwrap_or("");
    p.trim_start_matches("file:_").trim_start_matches("containerfile:_").trim_start_matches("behavior:_").trim()
}

/// The same thing logged many times is one event that says how often: the newest is kept
/// (events arrive newest first), with `Times` and, when more than one, `First` (the oldest time).
pub fn fold_repeats(events: Vec<Event>, id: u32, keys: &[&str]) -> Vec<Event> {
    let mut out: Vec<Event> = Vec::new();
    let mut seen: Vec<(Vec<String>, usize, usize)> = Vec::new();
    for e in events {
        if e.id != id {
            out.push(e);
            continue;
        }
        let key: Vec<String> = keys.iter().map(|k| e.get(k).to_lowercase()).collect();
        match seen.iter_mut().find(|s| s.0 == key) {
            Some(s) => {
                s.2 += 1;
                let (at, n, first) = (s.1, s.2, e.time.clone());
                let d = &mut out[at].data;
                d.retain(|(k, _)| k != "Times" && k != "First");
                d.push(("Times".into(), n.to_string()));
                d.push(("First".into(), first));
            }
            None => {
                seen.push((key, out.len(), 1));
                out.push(e);
            }
        }
    }
    out
}

/// " x12" for an event that stands for several, else nothing.
fn times(e: &Event) -> String {
    match e.get("Times") {
        "" | "1" => String::new(),
        n => format!(" x{n}, first {}", e.get("First").get(..19).unwrap_or("")),
    }
}

/// PowerShell logs a long script block in parts. The parts of one block are one script: it is
/// Windows' own generated code when any part says so, and what it does is what any part does.
/// Gives the blocks that are somebody's script (text dropped, `Path`, `Indicators` and `Parts`
/// kept) and how many blocks were set aside as stock.
pub fn script_blocks(parts: Vec<Event>) -> (Vec<Event>, u32) {
    struct Block {
        id: String,
        newest: Event,
        path: String,
        stock: bool,
        indicators: Vec<&'static str>,
        parts: usize,
    }
    let mut blocks: Vec<Block> = Vec::new();
    for e in parts {
        let (path, text) = (e.get("Path").to_string(), e.get("ScriptBlockText").to_string());
        let (stock, inds) = (script_is_stock(&path, &text), script_indicators(&text));
        let id = e.get("ScriptBlockId").to_string();
        match blocks.iter_mut().find(|b| !id.is_empty() && b.id == id) {
            Some(b) => {
                b.stock |= stock;
                b.parts += 1;
                for i in inds {
                    if !b.indicators.contains(&i) {
                        b.indicators.push(i);
                    }
                }
            }
            None => blocks.push(Block { id, newest: e, path, stock, indicators: inds, parts: 1 }),
        }
    }
    let stock = blocks.iter().filter(|b| b.stock).count() as u32;
    let kept = blocks
        .into_iter()
        .filter(|b| !b.stock)
        .map(|b| {
            let mut e = b.newest;
            e.data = vec![("Path".to_string(), b.path), ("Indicators".to_string(), b.indicators.join("; ")), ("Parts".to_string(), b.parts.to_string())];
            e
        })
        .collect();
    (kept, stock)
}

fn finding(id: &'static str, severity: Severity, title: &str, evidence: String, why: &'static str, fix: &'static str, attack: &'static str) -> Finding {
    Finding { id, severity, title: title.into(), evidence, why, fix, attack, section: "events", shared: "" }
}

fn joined(mut v: Vec<String>, max: usize) -> String {
    let more = v.len().saturating_sub(max);
    v.truncate(max);
    if more > 0 {
        v.push(format!("and {more} more (EVENT lines in the report)"));
    }
    v.join(" | ")
}

fn when(e: &Event) -> &str {
    e.time.get(..19).unwrap_or(&e.time)
}

fn account(e: &Event, user: &str, domain: &str) -> String {
    match (e.get(domain), e.get(user)) {
        (_, "") => "(not named)".into(),
        ("", u) => u.to_string(),
        (d, u) => format!("{d}\\{u}"),
    }
}

/// Counts of a value, most frequent first: "bob x12, ann x3".
fn tally<'a>(values: impl Iterator<Item = &'a str>, max: usize) -> String {
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for v in values.filter(|v| !v.is_empty() && *v != "-") {
        match counts.iter_mut().find(|c| c.0 == v) {
            Some(c) => c.1 += 1,
            None => counts.push((v, 1)),
        }
    }
    counts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    counts.iter().take(max).map(|(v, n)| format!("{v} x{n}")).collect::<Vec<_>>().join(", ")
}

pub fn judge(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    let of = |log: &str, ids: &[u32]| -> Vec<&Event> { f.events.iter().filter(|e| e.log == log && ids.contains(&e.id)).collect() };

    let mut cleared: Vec<String> = of("Security", &[1102]).iter().map(|e| format!("Security log cleared {} by {}", when(e), account(e, "SubjectUserName", "SubjectDomainName"))).collect();
    cleared.extend(of("System", &[104]).iter().map(|e| format!("{} log cleared {} by {}", if e.get("Channel").is_empty() { "a" } else { e.get("Channel") }, when(e), account(e, "SubjectUserName", "SubjectDomainName"))));
    if !cleared.is_empty() {
        out.push(finding(
            "HF-EVT-LOG-CLEARED",
            Severity::High,
            "An event log was wiped",
            joined(cleared, 10),
            "Wiping a log removes the record of what happened before it. Administrators rarely have a reason to; intruders do it to cover what they did.",
            "Ask the named account's owner. If nobody did it on purpose, treat the machine as broken into and look at what the other sections show from before that time.",
            "T1070.001",
        ));
    }
    let admins: Vec<String> = of("Security", &[4732]).iter().filter(|e| e.get("TargetSid") == "S-1-5-32-544").map(|e| format!("{} added to Administrators {} by {}", if e.get("MemberName").is_empty() || e.get("MemberName") == "-" { e.get("MemberSid") } else { e.get("MemberName") }, when(e), account(e, "SubjectUserName", "SubjectDomainName"))).collect();
    if !admins.is_empty() {
        out.push(finding(
            "HF-EVT-ADMIN-ADDED",
            Severity::Medium,
            "An account was made a local administrator",
            joined(admins, 10),
            "A new administrator is the simplest way to keep hold of a machine. It is also what setting up a new user looks like.",
            "Check that each was meant: who asked for it and whether the account is still needed (net localgroup Administrators).",
            "T1098",
        ));
    }
    let created: Vec<String> = of("Security", &[4720]).iter().map(|e| format!("{} created {} by {}", account(e, "TargetUserName", "TargetDomainName"), when(e), account(e, "SubjectUserName", "SubjectDomainName"))).collect();
    if !created.is_empty() {
        out.push(finding("HF-EVT-ACCOUNT-CREATED", Severity::Low, "Local account(s) were created", joined(created, 10), "A new local account that nobody asked for is a way back in.", "Check that each was meant; disable or delete what is not needed.", "T1136.001"));
    }
    // The same service installed again and again (a tool loading its driver at every start) is one line.
    let services = of("System", &[7045]);
    let grouped = |odd: bool| -> Vec<String> {
        let mut groups: Vec<(&str, Vec<&&Event>)> = Vec::new();
        for e in services.iter().filter(|e| odd_service_path(e.get("ImagePath")) == odd) {
            match groups.iter_mut().find(|g| g.0 == e.get("ServiceName")) {
                Some(g) => g.1.push(e),
                None => groups.push((e.get("ServiceName"), vec![e])),
            }
        }
        groups
            .iter()
            .map(|(name, es)| {
                // Newest first, as read.
                let (last, first) = (es[0], es[es.len() - 1]);
                let account = if last.get("AccountName").is_empty() { "a driver" } else { last.get("AccountName") };
                let paths = { let mut p: Vec<&str> = es.iter().map(|e| e.get("ImagePath")).collect(); p.sort(); p.dedup(); p.len() };
                if es.len() == 1 {
                    format!("{name} -> {} (as {account}; {})", last.get("ImagePath"), when(last))
                } else {
                    format!("{name} x{}, {} to {} -> {}{} (as {account})", es.len(), when(first).get(..10).unwrap_or(""), when(last).get(..10).unwrap_or(""), last.get("ImagePath"), if paths > 1 { format!(" and {} other file names", paths - 1) } else { String::new() })
                }
            })
            .collect()
    };
    let odd = grouped(true);
    if !odd.is_empty() {
        out.push(finding(
            "HF-EVT-SERVICE-ODD-INSTALL",
            Severity::Medium,
            "Service(s) or driver(s) were installed from a temporary, user or data folder, or as a command",
            joined(odd, 12),
            "Installers put services under Program Files or Windows. One that runs from a temporary or user folder, or that is a command line, is how remote-execution tools and intruders start code as SYSTEM. Hardware tools that load a driver on the fly look the same.",
            "Match each to a program somebody ran at that time. One nobody can explain needs looking into: the file's signer and SHA-256 (HuntFacts.exe probe sig / hash).",
            "T1543.003",
        ));
    }
    let plain = grouped(false);
    if !plain.is_empty() {
        out.push(finding("HF-EVT-SERVICE-INSTALLED", Severity::Info, "Service(s) and driver(s) installed in the look-back window", joined(plain, 20), "What was added to the machine lately that starts by itself or runs in the kernel.", "Nothing to fix by itself: check that each belongs to something that was installed on purpose.", "T1543.003"));
    }
    let defender = "Microsoft-Windows-Windows Defender/Operational";
    // One line per threat and file: Defender writes several events for each, and its path
    // carries prefixes ("file:_") and a second part naming a process.
    let mut threats: Vec<(String, String, Vec<&str>)> = Vec::new();
    for e in of(defender, &[1116, 1117]) {
        let name = if e.get("Threat Name").is_empty() { "a threat".to_string() } else { e.get("Threat Name").to_string() };
        let path = e.get("Path").split("; ").next().unwrap_or("").split(" process:_").next().unwrap_or("").trim_start_matches("file:_").trim_start_matches("containerfile:_").trim().to_string();
        match threats.iter_mut().find(|t| t.0 == name && t.1 == path) {
            Some(t) => t.2.push(when(e)),
            None => threats.push((name, path, vec![when(e)])),
        }
    }
    if !threats.is_empty() {
        let t: Vec<String> = threats.iter().map(|(name, path, times)| format!("{name} in {} ({} event(s), last {})", if path.is_empty() { "(no path)" } else { path }, times.len(), times[0])).collect();
        out.push(finding(
            "HF-EVT-DEFENDER-DETECTION",
            Severity::Medium,
            "Microsoft Defender found something",
            joined(t, 10),
            "Something Defender calls malware or an unwanted program reached this machine. That it was caught does not say what else came with it or how it got here. Names ending in !ml are a guess by Defender's machine learning and are often wrong about new, unsigned programs.",
            "Look at where it was found and when, what was downloaded or opened just before, and whether the same thing keeps coming back.",
            "T1204",
        ));
    }
    let off: Vec<String> = of(defender, &[5001, 5010, 5012]).iter().map(|e| format!("{} {}", match e.id { 5001 => "real-time protection was turned off", 5010 => "scanning for malware was turned off", _ => "scanning for viruses was turned off" }, when(e))).collect();
    if !off.is_empty() {
        out.push(finding("HF-EVT-DEFENDER-OFF", Severity::Medium, "Microsoft Defender's protection was switched off", joined(off, 10), "Switching protection off, even for a minute, is what is done just before running something it would stop.", "Find out who did it and what ran in the minutes after.", "T1562.001"));
    }
    let excluded: Vec<String> = of(defender, &[5007]).iter().filter_map(|e| exclusion_added(e.get("New Value")).map(|x| format!("{x} ({})", when(e)))).collect();
    if !excluded.is_empty() {
        // "TemporaryPaths" entries were seen on a real PC seconds before Defender acted on that
        // same file: short-lived and, as far as could be told, not typed by anybody. What sets
        // them is not established, so they are reported, one step lower.
        let lasting = excluded.iter().any(|x| !x.starts_with("Temporary"));
        out.push(finding(
            "HF-EVT-DEFENDER-EXCLUSION-ADDED",
            if lasting { Severity::Medium } else { Severity::Low },
            "Something was added to the list Defender does not scan",
            joined(excluded, 12),
            "What is excluded is never scanned. Installers of some products add exclusions; so does malware, as its first step, to make room for the rest. Entries marked Temporary are short-lived ones kept under Defender's own key; what creates them was not established, so compare their time with what was started then.",
            "Check each against a product that was installed then. Remove what nobody can explain: Remove-MpPreference -ExclusionPath <path> (or -ExclusionProcess / -ExclusionExtension).",
            "T1562.001",
        ));
    }
    let audit: Vec<String> = of("Security", &[4719]).iter().map(|e| { let (what, _) = audit_change(e.get("AuditPolicyChanges")); format!("{what} for audit subcategory {} by {} ({})", match audit_name(e.get("SubcategoryGuid")) { "" => e.get("SubcategoryGuid").to_string(), name => format!("\"{name}\"") }, account(e, "SubjectUserName", "SubjectDomainName"), when(e)) }).collect();
    if !audit.is_empty() {
        let removed = of("Security", &[4719]).iter().any(|e| audit_change(e.get("AuditPolicyChanges")).1);
        out.push(finding(
            "HF-EVT-AUDIT-CHANGED",
            if removed { Severity::Low } else { Severity::Info },
            "What Windows records in the Security log was changed",
            joined(audit, 10),
            "Turning recording off for a kind of event hides what happens next. It is also how a noisy setting gets tidied up, so who did it and which setting matter.",
            "Check that each change was meant: auditpol /get /category:* shows the settings now, and the subcategory id names which one.",
            "T1562.002",
        ));
    }
    let tasks: Vec<String> = of("Security", &[4698]).iter().map(|e| format!("{} created by {} ({})", e.get("TaskName"), account(e, "SubjectUserName", "SubjectDomainName"), when(e))).chain(of("Microsoft-Windows-TaskScheduler/Operational", &[106]).iter().map(|e| format!("{} registered by {} ({})", e.get("TaskName"), if e.get("UserContext").is_empty() { "(not named)" } else { e.get("UserContext") }, when(e)))).collect();
    if !tasks.is_empty() {
        out.push(finding("HF-EVT-TASK-CREATED", Severity::Info, "Scheduled task(s) were created in the look-back window", joined(tasks, 15), "A scheduled task is a common way to come back after a restart or to run something as SYSTEM. Installers and updaters create them too.", "Match each to something that was installed then; the persistence section shows what each task runs now.", "T1053.005"));
    }
    // A log that does not reach back as far as was asked hides whatever happened before.
    let short: Vec<(&str, &str, i64)> = f.oldest.iter().filter_map(|(log, oldest)| Some((log.as_str(), oldest.as_str(), days_between(oldest, &f.now)?))).filter(|x| x.2 < i64::from(f.days)).collect();
    if !short.is_empty() {
        let name = |log: &str| match log {
            LOG_POWERSHELL => "PowerShell log".to_string(),
            LOG_DEFENDER => "Defender log".to_string(),
            other => format!("{other} log"),
        };
        let mut lines: Vec<String> = short.iter().map(|(log, oldest, reach)| format!("{}: oldest event {}, {}", name(log), oldest.get(..19).unwrap_or(oldest), if *reach < 1 { "less than a day back".to_string() } else { format!("{reach} day(s) back") })).collect();
        lines.push(format!("asked for {} days", f.days));
        out.push(finding(
            "HF-EVT-LOG-SHORT",
            if short.iter().any(|x| x.0 == "Security" && x.2 < 3) { Severity::Medium } else { Severity::Low },
            "Event log(s) do not reach back as far as this report looked",
            lines.join(" | "),
            "What happened before a log's oldest event is gone from it, so nothing found there for the earlier days proves nothing happened. A log this short is one that is too small for what is written to it (the Security log flooded by a noisy audit setting; the PowerShell log filled in minutes by a script-heavy tool), one that was cleared, or a machine installed that recently.",
            "Make the log larger (wevtutil sl <log name> /ms:<bytes>; for 1 GB of Security log: wevtutil sl Security /ms:1073741824) and turn off audit settings that flood it; the hardening section names one if it is on.",
            "T1562.002",
        ));
    }
    // PowerShell blocks Windows itself flagged, less its own code: (where from, what they do).
    let ps = of("Microsoft-Windows-PowerShell/Operational", &[4104]);
    if !ps.is_empty() {
        let mut groups: Vec<(&str, Vec<&str>, usize, &str)> = Vec::new();
        for e in &ps {
            let path = if e.get("Path").is_empty() { "(typed or passed on the command line, no file)" } else { e.get("Path") };
            let inds: Vec<&str> = e.get("Indicators").split("; ").filter(|x| !x.is_empty()).collect();
            match groups.iter_mut().find(|g| g.0 == path) {
                Some(g) => {
                    g.2 += 1;
                    for i in inds {
                        if !g.1.contains(&i) {
                            g.1.push(i);
                        }
                    }
                }
                None => groups.push((path, inds, 1, when(e))),
            }
        }
        let strong = groups.iter().any(|g| g.1.iter().any(|i| matches!(*i, "switches off script scanning (AMSI)" | "writes code into memory" | "names a credential-theft tool" | "decodes hidden text and runs it")));
        let any = groups.iter().any(|g| !g.1.is_empty());
        out.push(finding(
            "HF-EVT-PS-FLAGGED",
            if strong { Severity::High } else if any { Severity::Medium } else { Severity::Info },
            "PowerShell ran script that Windows flagged as suspicious",
            joined(groups.iter().map(|(path, inds, n, last)| format!("{path} ({n} block(s), last {last}{})", if inds.is_empty() { "; none of the kinds this tool names".to_string() } else { format!("; by the words in it, it {}", inds.join(", ")) })).collect(), 12),
            "PowerShell records a script block when it holds calls that attack tools use, whether or not script logging is on. Windows' own generated module code is flagged by the hundred and is left out here. What remains is listed by where it ran from and by what kind of thing it does; the script's text is not copied into this report (it can hold passwords). Administrators' scripts are flagged too: the kinds named are what to judge by. The kinds are told from words in the script, so a script that only mentions a command is named as if it used it; a long script logged in several parts is counted once.",
            "Read the script itself: Event Viewer > Applications and Services Logs > Microsoft > Windows > PowerShell > Operational, event 4104, level Warning, at the time given. A block nobody wrote that downloads, decodes or touches memory or Defender is an intrusion until shown otherwise.",
            "T1059.001",
        ));
    }
    let explicit: Vec<&Event> = of("Security", &[4648]).into_iter().filter(|e| explicit_elsewhere(e, &f.host)).collect();
    if !explicit.is_empty() {
        out.push(finding(
            "HF-EVT-EXPLICIT-CREDENTIALS",
            Severity::Info,
            "Accounts used another account's password toward other machines",
            format!("{} time(s); who -> as whom: {}; toward: {}; by: {}", explicit.len(), tally(explicit.iter().map(|e| e.get("Pair")), 6), tally(explicit.iter().map(|e| e.get("TargetServerName")), 6), tally(explicit.iter().map(|e| crate::exes::file_name(e.get("ProcessName"))), 6)),
            "This is what mapping a drive with other credentials or \"run as\" toward a server looks like, and also what moving through a network with a stolen password looks like. The accounts, the target machines and the program used say which.",
            "Check that each pair of accounts and each target is expected.",
            "T1078",
        ));
    }
    let resets: Vec<String> = of("Security", &[4724]).iter().map(|e| format!("password of {} reset by {} ({})", account(e, "TargetUserName", "TargetDomainName"), account(e, "SubjectUserName", "SubjectDomainName"), when(e))).chain(of("Security", &[4722]).iter().map(|e| format!("account {} enabled by {} ({})", account(e, "TargetUserName", "TargetDomainName"), account(e, "SubjectUserName", "SubjectDomainName"), when(e)))).collect();
    if !resets.is_empty() {
        out.push(finding(
            "HF-EVT-ACCOUNT-TAKEN-OVER",
            Severity::Low,
            "An account's password was reset by somebody else, or a disabled account was switched on",
            joined(resets, 10),
            "Resetting another account's password, or enabling the built-in Administrator or Guest, is how an existing account is taken over without creating a new one that would stand out.",
            "Check that each was asked for by the account's owner or by whoever runs the machine.",
            "T1098",
        ));
    }
    let failed = of("Security", &[4625]);
    if failed.len() >= 20 {
        let sev = if failed.len() >= 200 { Severity::Medium } else { Severity::Low };
        out.push(finding(
            "HF-EVT-FAILED-SIGNINS",
            sev,
            "Many failed sign-ins",
            format!("{}{} failed; accounts: {}; from: {}", failed.len(), if f.capped.iter().any(|c| c.contains("4625")) { " or more" } else { "" }, tally(failed.iter().map(|e| e.get("TargetUserName")), 6), { let t = tally(failed.iter().map(|e| e.get("IpAddress")), 6); if t.is_empty() { "this machine itself".into() } else { t } }),
            "Somebody or something is guessing passwords. From many addresses against many names it is an attack from outside; one name from this machine is usually a stale saved password.",
            "If the addresses are outside your network, take the service (Remote Desktop, file sharing) off the internet and set an account lockout threshold.",
            "T1110",
        ));
    }
    let net: Vec<&Event> = of("Security", &[4624]).into_iter().filter(|e| from_another_machine(e)).collect();
    if !net.is_empty() {
        let outside = net.iter().filter(|e| public_address(e.get("IpAddress"))).count();
        out.push(finding(
            "HF-EVT-NETWORK-SIGNINS",
            if outside > 0 { Severity::Medium } else { Severity::Info },
            "Accounts signed in to this machine over the network from other machines",
            format!("{} sign-in(s){}; accounts: {}; from: {}", net.len(), if outside > 0 { format!(", {outside} from internet addresses") } else { String::new() }, tally(net.iter().map(|e| e.get("TargetUserName")), 8), tally(net.iter().map(|e| e.get("IpAddress")), 8)),
            "This is how file shares are used, and also how an intruder moves from one machine to the next with a password or hash taken elsewhere (remote service creation, remote management). An administrator's account arriving from a machine that has no reason to connect is the thing to look for.",
            "Check that each account and source machine is expected. If local administrators share one password across machines, change that (Windows LAPS) and leave remote use of local accounts filtered (LocalAccountTokenFilterPolicy not set).",
            "T1021.002",
        ));
    }
    // Remote Desktop: from the Security log when it could be read, else from Remote Desktop's
    // own session log, which needs no administrator: (account, address) of each.
    let from_security = !f.unread.iter().any(|u| u == "Security");
    let rdp: Vec<(&str, &str)> = if from_security {
        of("Security", &[4624]).into_iter().filter(|e| e.get("LogonType") == "10").map(|e| (e.get("TargetUserName"), e.get("IpAddress"))).collect()
    } else {
        of(LOG_RDP, &[21, 25]).into_iter().map(|e| (e.get("User"), e.get("Address"))).collect()
    };
    let source = if from_security { "sign-in(s)" } else { "session(s) opened or reconnected, from Remote Desktop's own log (the Security log could not be read)" };
    let outside: Vec<&(&str, &str)> = rdp.iter().filter(|x| public_address(x.1)).collect();
    if !outside.is_empty() {
        out.push(finding(
            "HF-EVT-RDP-FROM-INTERNET",
            Severity::Medium,
            "Remote Desktop sign-ins from addresses on the internet",
            format!("{} {source}; accounts: {}; from: {}", outside.len(), tally(outside.iter().map(|x| x.0), 6), tally(outside.iter().map(|x| x.1), 8)),
            "Remote Desktop reachable from the internet is among the most common ways into a network: these sign-ins succeeded.",
            "Check that each address is one of yours. Put Remote Desktop behind a VPN or gateway instead of facing the internet.",
            "T1021.001",
        ));
    } else if !rdp.is_empty() {
        out.push(finding("HF-EVT-RDP-SIGNINS", Severity::Info, "Remote Desktop sign-ins in the look-back window", format!("{} {source}; accounts: {}; from: {}", rdp.len(), tally(rdp.iter().map(|x| x.0), 6), tally(rdp.iter().map(|x| x.1), 8)), "Who came in over Remote Desktop, and from which machines on the network.", "Nothing to fix by itself: check that each was expected.", "T1021.001"));
    }
    let tamper: Vec<String> = of(LOG_DEFENDER, &[5013]).iter().map(|e| format!("{} ({})", summary(e), when(e))).collect();
    if !tamper.is_empty() {
        out.push(finding(
            "HF-EVT-DEFENDER-TAMPER-BLOCKED",
            Severity::Medium,
            "Defender put back a protection setting that something tried to change",
            joined(tamper, 10),
            "Tamper protection undid a change to one of Defender's settings that was made outside the Windows Security app: in the registry, by a script or by a tool. Programs that switch Defender off do exactly this; so do some tuning tools and test scripts. The line shows the setting and the values (for a Disable... setting, 1 means off).",
            "Find what ran at that time (the TIMELINE part of this report). If nobody meant to change Defender, treat the program that did as hostile.",
            "T1562.001",
        ));
    }
    let settings: Vec<&Event> = of(LOG_DEFENDER, &[5007]).into_iter().filter(|e| exclusion_added(e.get("New Value")).is_none() && (defender_setting(e.get("New Value")).is_some() || defender_setting(e.get("Old Value")).is_some())).collect();
    if !settings.is_empty() {
        let lowered = settings.iter().any(|e| defender_lowered(e.get("New Value")));
        out.push(finding(
            "HF-EVT-DEFENDER-SETTING-CHANGED",
            if lowered { Severity::Medium } else { Severity::Low },
            "Microsoft Defender's protection settings were changed",
            joined(settings.iter().map(|e| format!("{} ({})", summary(e), when(e))).collect(), 12),
            "These are the settings that decide what Defender watches and what it sends for analysis. They change when somebody uses the Windows Security app, when policy is applied, and when something that wants less watching switches a part off. Each line gives the old and the new value as Windows stores them.",
            "Check that each change was made on purpose, and by whom: compare the time with the TIMELINE part of this report. Windows Security > Virus & threat protection > Manage settings shows the state now.",
            "T1562.001",
        ));
    }
    let rules = of(LOG_FIREWALL, &[2004, 2097]);
    let by_hand: Vec<String> = rules.iter().filter(|e| rule_by_hand(e.get("ModifyingApplication"))).map(|e| format!("{} ({}{})", summary(e), when(e), times(e))).collect();
    if !by_hand.is_empty() {
        out.push(finding(
            "HF-EVT-FIREWALL-RULE-BY-HAND",
            Severity::Low,
            "Inbound allow rule(s) were added to the firewall by hand or by a script",
            joined(by_hand, 12),
            "Installers and Windows add firewall rules through their own services. A rule added with the firewall console, netsh, PowerShell or a script host is somebody opening a way in on purpose: an administrator setting up a service, or an intruder making room for a listener. A rule for any program, on every profile, lets in whatever listens on that port later.",
            "Check that each rule is still wanted and is as narrow as it can be (one program, the Private or Domain profile, the addresses that need it): Windows Defender Firewall with Advanced Security > Inbound Rules. Delete what nobody asked for.",
            "T1562.004",
        ));
    }
    let mut makers: Vec<(&str, usize, Vec<&str>)> = Vec::new();
    for e in rules.iter().filter(|e| !rule_by_hand(e.get("ModifyingApplication"))) {
        let (maker, n) = (e.get("ModifyingApplication"), e.get("Times").parse().unwrap_or(1));
        match makers.iter_mut().find(|m| m.0.eq_ignore_ascii_case(maker)) {
            Some(m) => {
                m.1 += n;
                if !m.2.contains(&e.get("RuleName")) {
                    m.2.push(e.get("RuleName"));
                }
            }
            None => makers.push((maker, n, vec![e.get("RuleName")])),
        }
    }
    if !makers.is_empty() {
        makers.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        out.push(finding(
            "HF-EVT-FIREWALL-RULES-ADDED",
            Severity::Info,
            "Inbound allow rules were added to the firewall by programs",
            joined(makers.iter().map(|(maker, n, names)| format!("{} added {n}: {}{}", if maker.is_empty() { "(program not named)" } else { maker }, names.iter().take(6).copied().collect::<Vec<_>>().join(", "), if names.len() > 6 { format!(" and {} more", names.len() - 6) } else { String::new() })).collect(), 12),
            "Which programs opened ways in during the look-back window. svchost.exe is Windows itself, adding rules for apps and features as they are installed or switched on; an installer adds the rule for its product.",
            "Nothing to fix by itself: check that each program is one that was installed on purpose. The lateral section shows what is reachable now.",
            "T1562.004",
        ));
    }
    let installs = of("Application", &[1033, 1034]);
    if !installs.is_empty() {
        out.push(finding(
            "HF-EVT-PROGRAMS-INSTALLED",
            Severity::Info,
            "Programs were installed or removed with Windows Installer",
            joined(installs.iter().map(|e| format!("{}: {} ({}{})", if e.id == 1034 { "removed" } else if e.get("#4") == "0" { "installed" } else { "failed to install" }, summary(e), when(e), times(e))).collect(), 20),
            "What was put on the machine or taken off it lately through Windows Installer (.msi packages), from the Application log. Programs with their own installers do not show here; the software section lists what is installed now.",
            "Nothing to fix by itself: check that each was meant. An installation that fails over and over is a product worth repairing or removing.",
            "",
        ));
    }
    // Background downloads: who made the job (event 3) and where it fetched from (event 59), by job title.
    let mut jobs: Vec<(&str, Vec<&str>, Vec<String>, usize, &str, bool)> = Vec::new();
    for e in of(LOG_BITS, &[3, 59]) {
        let title = if e.id == 3 { e.get("jobTitle") } else { e.get("name") };
        let at = match jobs.iter().position(|j| j.0 == title) {
            Some(i) => i,
            None => {
                jobs.push((title, Vec::new(), Vec::new(), 0, when(e), false));
                jobs.len() - 1
            }
        };
        let j = &mut jobs[at];
        if e.id == 3 {
            let p = e.get("processPath");
            if !p.is_empty() && !j.1.iter().any(|x| x.eq_ignore_ascii_case(p)) {
                j.1.push(p);
            }
            j.5 |= bits_odd(p, "");
        } else {
            let origin = url_origin(e.get("url"));
            j.5 |= bits_odd("", &origin);
            if !origin.is_empty() && !j.2.contains(&origin) {
                j.2.push(origin);
            }
            j.3 += e.get("Times").parse().unwrap_or(1);
        }
    }
    let job_line = |j: &(&str, Vec<&str>, Vec<String>, usize, &str, bool)| format!("\"{}\" by {}: {} transfer(s){} (last {})", j.0, if j.1.is_empty() { "(program not recorded)".to_string() } else { j.1.join(", ") }, j.3, if j.2.is_empty() { String::new() } else { format!(" from {}", j.2.join(", ")) }, j.4);
    let odd_jobs: Vec<String> = jobs.iter().filter(|j| j.5).map(job_line).collect();
    if !odd_jobs.is_empty() {
        out.push(finding(
            "HF-EVT-BITS-ODD",
            Severity::Low,
            "Background downloads (BITS) made by a script or command-line tool, by a program outside the usual folders, or from a bare address",
            joined(odd_jobs, 12),
            "The Background Intelligent Transfer Service downloads files for Windows Update and for updaters. It is also used to fetch tools quietly: the download is done by a Windows service, survives a restart, and does not show as the program's own traffic. A job made by PowerShell, bitsadmin or a script host, by a program in a user or temporary folder, or one that fetches from a numeric address, is not what an updater does.",
            "Find out who ran it and what was fetched (the job's file names are in the BITS log, Microsoft-Windows-Bits-Client/Operational, events 3, 59 and 60). Get-BitsTransfer -AllUsers lists jobs that still exist.",
            "T1197",
        ));
    }
    let plain_jobs: Vec<String> = jobs.iter().filter(|j| !j.5).map(job_line).collect();
    if !plain_jobs.is_empty() {
        out.push(finding("HF-EVT-BITS-TRANSFERS", Severity::Info, "Background downloads (BITS) by installed programs", joined(plain_jobs, 15), "Which programs fetched files through the Background Intelligent Transfer Service, and from which hosts: updaters, mostly. Only the host is kept, not the full address (addresses can carry access tokens).", "Nothing to fix by itself: check that each program and host is one you expect.", "T1197"));
    }
    let refused = of(LOG_CODE_INTEGRITY, &[3033]);
    if !refused.is_empty() {
        let user_place = refused.iter().any(|e| { let p = e.get("FileNameBuffer").to_lowercase(); [r"\users\", r"\temp\", r"\programdata\", r"\perflogs\"].iter().any(|w| p.contains(w)) });
        out.push(finding(
            "HF-EVT-LOAD-REFUSED",
            if user_place { Severity::Low } else { Severity::Info },
            "Windows refused to load file(s) into protected processes",
            joined(refused.iter().map(|e| format!("{} ({}{})", summary(e), when(e), times(e))).collect(), 12),
            "A process that accepts only code signed to a set level (by Microsoft, or as antimalware) was asked to load a file that is not, and Windows refused. Usually it is an old add-on that hooks into every program (a network name provider, an overlay, a shell extension). It is also what an attempt to put code into a protected process looks like. Nothing was loaded.",
            "Check that each file belongs to a product you know, and update or remove the product if the refusals bother it. A file nobody knows, or one in a user or temporary folder, needs looking into: its signer and SHA-256 (HuntFacts.exe probe sig / hash).",
            "T1055",
        ));
    }
    let blocked: Vec<String> = of(LOG_CODE_INTEGRITY, &[3077]).iter().chain(of(LOG_APPLOCKER_EXE, &[8004]).iter()).chain(of(LOG_APPLOCKER_SCRIPT, &[8007]).iter()).map(|e| format!("{}: {} ({}{})", if e.id == 3077 { "WDAC" } else { "AppLocker" }, summary(e), when(e), times(e))).collect();
    if !blocked.is_empty() {
        out.push(finding(
            "HF-EVT-APP-CONTROL-BLOCKED",
            Severity::Low,
            "Application control blocked program(s) or script(s)",
            joined(blocked, 15),
            "This machine has a policy for what may run (AppLocker or Windows Defender Application Control), and something outside it was started and stopped. It is a user trying a program that is not allowed, or somebody trying what they brought with them.",
            "Check each file and who started it. What should run needs a rule; what should not is a lead worth following (where the file came from: the downloads section).",
            "T1204.002",
        ));
    }
    let wmi: Vec<String> = of(LOG_WMI, &[5861]).iter().map(|e| format!("{} ({})", summary(e), when(e))).collect();
    if !wmi.is_empty() {
        out.push(finding(
            "HF-EVT-WMI-SUBSCRIPTION",
            Severity::Medium,
            "A permanent WMI event subscription was registered",
            joined(wmi, 8),
            "A permanent subscription makes Windows run a command or script whenever an event happens (a start-up, a sign-in, a time of day), as SYSTEM, with no file in the usual start-up places. A few management products use it; it is a well-known way for an intruder to stay.",
            "The persistence section lists the subscriptions that exist now and what each runs. Remove one nobody can explain (Get-WmiObject -Namespace root\\subscription -Class __FilterToConsumerBinding).",
            "T1546.003",
        ));
    }
    let clock: Vec<String> = of("System", &[1]).iter().filter(|e| e.get("Reason") == "1" && clock_moved(e).is_some_and(|s| s.abs() >= CLOCK_JUMP_SECS)).map(|e| format!("{} ({})", summary(e), when(e))).collect();
    if !clock.is_empty() {
        out.push(finding(
            "HF-EVT-CLOCK-CHANGED",
            Severity::Low,
            "The machine's clock was moved by a program or a person",
            joined(clock, 10),
            "Every time in every log and on every file depends on the clock. Setting it back or forward makes new things look old, breaks the order of events, and can keep a licence or a certificate alive. Windows' own time service corrects the clock by fractions of a second; the jumps listed here are larger, and were not the clock catching up after sleep.",
            "Find out who did it (with the Security log readable, event 4616 names the account). Treat the order of events around those times with care.",
            "T1070",
        ));
    }
    let deleted: Vec<String> = of("Security", &[4726]).iter().map(|e| format!("{} deleted {} by {}", account(e, "TargetUserName", "TargetDomainName"), when(e), account(e, "SubjectUserName", "SubjectDomainName"))).collect();
    if !deleted.is_empty() {
        out.push(finding("HF-EVT-ACCOUNT-DELETED", Severity::Info, "Local account(s) were deleted", joined(deleted, 10), "An account made and deleted again within days is a way to act under a name that no longer exists when somebody looks. It is also ordinary tidying.", "Check that each was meant, and whether the same name appears under accounts created.", "T1531"));
    }
    let locked: Vec<String> = of("Security", &[4740]).iter().map(|e| format!("{} locked out {}{}", if e.get("TargetUserName").is_empty() { "(not named)" } else { e.get("TargetUserName") }, when(e), if e.get("TargetDomainName").is_empty() { String::new() } else { format!(", the wrong passwords came from {}", e.get("TargetDomainName")) })).collect();
    if !locked.is_empty() {
        out.push(finding("HF-EVT-LOCKOUT", Severity::Low, "Account(s) were locked out after wrong passwords", joined(locked, 10), "A lockout means the wrong password was tried as often as the policy allows: somebody guessing, or a device or saved connection still using an old password.", "Find the machine the attempts came from (named where Windows recorded it) and what on it uses that account.", "T1110"));
    }
    let groups: Vec<String> = of("Security", &[4732]).iter().filter(|e| !matches!(e.get("TargetSid"), "S-1-5-32-544" | "S-1-5-32-545")).map(|e| format!("{} added to {} {} by {}", if e.get("MemberName").is_empty() || e.get("MemberName") == "-" { e.get("MemberSid") } else { e.get("MemberName") }, if e.get("TargetUserName").is_empty() { e.get("TargetSid") } else { e.get("TargetUserName") }, when(e), account(e, "SubjectUserName", "SubjectDomainName"))).collect();
    if !groups.is_empty() {
        out.push(finding("HF-EVT-GROUP-MEMBER-ADDED", Severity::Low, "Account(s) were added to local groups other than Administrators", joined(groups, 10), "Some groups give nearly an administrator's power without the name: Remote Desktop Users may sign in from the network, Backup Operators may read every file, Hyper-V Administrators and Remote Management Users reach the machine's insides. A quiet way to keep access.", "Check that each was meant (net localgroup \"<group>\").", "T1098"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(log: &'static str, id: u32, data: &[(&str, &str)]) -> Event {
        Event { log, id, time: "2026-12-08T20:12:13.1234567Z".into(), data: data.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() }
    }

    #[test]
    fn reading_an_event() {
        let xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager'/><EventID Qualifiers='16384'>7045</EventID><TimeCreated SystemTime='2026-12-08T20:12:13.1234567Z'/><Channel>System</Channel></System><EventData><Data Name='ServiceName'>cpuz160</Data><Data Name='ImagePath'>C:\\Users\\ann\\AppData\\Local\\Temp\\cpuz160\\cpuz160_x64.sys</Data><Data Name='AccountName'/><Data Name='Note'>a &amp; b</Data></EventData></Event>";
        let e = parse("System", xml).unwrap();
        assert_eq!((e.id, e.time.as_str(), e.get("ServiceName"), e.get("AccountName"), e.get("Note")), (7045, "2026-12-08T20:12:13.1234567Z", "cpuz160", "", "a & b"));
        assert!(e.get("ImagePath").ends_with("cpuz160_x64.sys"));
        let cleared = "<Event><System><EventID>1102</EventID><TimeCreated SystemTime=\"2026-12-01T01:02:03.0Z\"/></System><UserData><LogFileCleared><SubjectUserSid>S-1-5-21-1-2-3-1001</SubjectUserSid><SubjectUserName>ann</SubjectUserName><SubjectDomainName>PC</SubjectDomainName></LogFileCleared></UserData></Event>";
        let c = parse("Security", cleared).unwrap();
        assert_eq!((c.id, c.get("SubjectUserName"), c.get("SubjectDomainName")), (1102, "ann", "PC"));
        assert!(parse("System", "<Event><System></System></Event>").is_none());
        assert!(public_address("8.8.8.8") && public_address("::ffff:203.0.113.9") && public_address("2001:db8::1"));
        assert!(!public_address("192.168.1.5") && !public_address("10.0.0.1") && !public_address("172.20.1.1") && !public_address("127.0.0.1") && !public_address("-") && !public_address("fe80::1") && !public_address("100.101.1.1"));
        assert!(odd_service_path(r"C:\Users\ann\AppData\Local\Temp\x.sys") && odd_service_path(r"%COMSPEC% /c echo x > \\.\pipe\y") && !odd_service_path(r"C:\Program Files\Vendor\svc.exe") && !odd_service_path(r"C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{x}\MpKslDrv.sys"));
    }

    /// Events as a real PC rendered them (2026-12-09), with only the machine name changed.
    #[test]
    fn real_events() {
        let audit = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>4719</EventID><Version>1</Version><TimeCreated SystemTime='2026-12-03T08:08:22.1837039Z'/><Channel>Security</Channel><Computer>PC</Computer><Security/></System><EventData><Data Name='SubjectUserSid'>S-1-5-21-1-2-3-1001</Data><Data Name='SubjectUserName'>ann</Data><Data Name='SubjectDomainName'>PC</Data><Data Name='SubjectLogonId'>0x57b8c</Data><Data Name='CategoryId'>%%8274</Data><Data Name='SubcategoryId'>%%12810</Data><Data Name='SubcategoryGuid'>{0cce9226-69ae-11d9-bed3-505054503030}</Data><Data Name='AuditPolicyChanges'>%%8448</Data><Data Name='ClientProcessId'>9644</Data></EventData></Event>";
        let internal = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Windows Defender' Guid='{11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78}'/><EventID>5007</EventID><TimeCreated SystemTime='2026-12-09T03:21:10.3857452Z'/></System><EventData><Data Name='Product Name'>Microsoft Defender Antivirus</Data><Data Name='Old Value'></Data><Data Name='New Value'>HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Features\\Controls\\418 = 0x1</Data></EventData></Event>";
        let excl = internal.replace("Features\\Controls\\418 = 0x1", "Exclusions\\Paths\\C:\\Tools\\x = 0x0");
        let events: Vec<Event> = [parse("Security", audit), parse("Microsoft-Windows-Windows Defender/Operational", internal), parse("Microsoft-Windows-Windows Defender/Operational", &excl)].into_iter().flatten().collect();
        assert_eq!(events.len(), 3);
        let f = Facts { days: 30, events, oldest: vec![("Security".into(), "2026-12-03T06:16:23.6102889Z".into())], now: "2026-12-09T05:00:00Z".into(), ..Default::default() };
        let got = judge(&f);
        // Seen on the same PC: a temporary entry for a file Defender acted on seconds later.
        let temp = internal.replace("Features\\Controls\\418 = 0x1", "Exclusions\\TemporaryPaths\\\\\\?\\C:\\Users\\ann\\Downloads\\agent.exe = 0x0");
        let only_temp = judge(&Facts { events: parse("Microsoft-Windows-Windows Defender/Operational", &temp).into_iter().collect(), ..Default::default() });
        assert_eq!((only_temp[0].id, only_temp[0].severity, only_temp[0].evidence.as_str()), ("HF-EVT-DEFENDER-EXCLUSION-ADDED", Severity::Low, r"TemporaryPaths: C:\Users\ann\Downloads\agent.exe (2026-12-09T03:21:10)"));
        assert_eq!(got.iter().map(|x| (x.id, x.severity)).collect::<Vec<_>>(), [("HF-EVT-DEFENDER-EXCLUSION-ADDED", Severity::Medium), ("HF-EVT-AUDIT-CHANGED", Severity::Low), ("HF-EVT-LOG-SHORT", Severity::Low)]);
        assert_eq!(got[0].evidence, r"Paths: C:\Tools\x (2026-12-09T03:21:10)");
        assert_eq!(got[1].evidence, "success auditing removed for audit subcategory \"Filtering Platform Connection\" by PC\\ann (2026-12-03T08:08:22)");
        assert_eq!(got[2].evidence, "Security log: oldest event 2026-12-03T06:16:23, 6 day(s) back | asked for 30 days");
        // A PowerShell log that holds only today, as seen on that PC after a script-heavy tool ran: said, one step lower than a Security log that short.
        let today = judge(&Facts { days: 30, oldest: vec![("System".into(), "2026-09-01T00:00:00Z".into()), (LOG_POWERSHELL.into(), "2026-12-08T22:31:03.5Z".into())], now: "2026-12-09T05:00:00Z".into(), ..Default::default() });
        assert_eq!(today.iter().map(|x| (x.id, x.severity, x.evidence.as_str())).collect::<Vec<_>>(), [("HF-EVT-LOG-SHORT", Severity::Low, "PowerShell log: oldest event 2026-12-08T22:31:03, 1 day(s) back | asked for 30 days")]);
        assert_eq!(judge(&Facts { days: 30, oldest: vec![("Security".into(), "2026-12-08T00:00:00Z".into())], now: "2026-12-09T05:00:00Z".into(), ..Default::default() })[0].severity, Severity::Medium);
        assert_eq!((days_between("2026-02-28T00:00:00Z", "2026-03-01T00:00:00Z"), days_between("2024-02-28T00:00:00Z", "2024-03-01T00:00:00Z"), days_between("x", "y")), (Some(1), Some(2), None));
        // A log that reaches back far enough says nothing.
        assert!(judge(&Facts { days: 5, oldest: f.oldest.clone(), now: f.now.clone(), ..Default::default() }).is_empty());
    }

    #[test]
    fn scripts_credentials_and_resets() {
        // As seen by the hundred on a real PC: Windows' own generated module code, flagged.
        let stock = "$__cmdletization_methodParameter = [Microsoft.PowerShell.Cmdletization.MethodParameter]@{Name = 'Server'}";
        assert!(script_is_stock("", stock) && script_is_stock(r"C:\Windows\System32\x.psm1", "x") && !script_is_stock(r"C:\Users\ann\a.ps1", "Write-Host hi") && !script_is_stock("", "iex $x"));
        assert_eq!(script_indicators("[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')"), ["switches off script scanning (AMSI)"]);
        assert_eq!(script_indicators("IEX ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($a))); (New-Object Net.WebClient).DownloadString($u)"), ["downloads from the network", "decodes hidden text and runs it"]);
        assert!(script_indicators("Get-ChildItem C:\\").is_empty());
        let ps = |path: &str, inds: &str| ev("Microsoft-Windows-PowerShell/Operational", 4104, &[("Path", path), ("Indicators", inds)]);
        let plain = judge(&Facts { events: vec![ps(r"C:\Users\ann\backup.ps1", "")], ..Default::default() });
        assert_eq!((plain[0].id, plain[0].severity, plain[0].evidence.as_str()), ("HF-EVT-PS-FLAGGED", Severity::Info, r"C:\Users\ann\backup.ps1 (1 block(s), last 2026-12-08T20:12:13; none of the kinds this tool names)"));
        let bad = judge(&Facts { events: vec![ps("", "downloads from the network"), ps("", "decodes hidden text and runs it")], ..Default::default() });
        assert_eq!((bad[0].severity, bad[0].evidence.as_str()), (Severity::High, "(typed or passed on the command line, no file) (2 block(s), last 2026-12-08T20:12:13; by the words in it, it downloads from the network, decodes hidden text and runs it)"));
        // Explicit credentials: Windows signing a user in at the machine itself is not it.
        let own = ev("Security", 4648, &[("SubjectUserSid", "S-1-5-18"), ("SubjectUserName", "PC$"), ("TargetUserName", "ann@example.com"), ("TargetServerName", "localhost"), ("ProcessName", r"C:\Windows\System32\lsass.exe")]);
        let other = ev("Security", 4648, &[("SubjectUserSid", "S-1-5-21-1-2-3-1001"), ("SubjectUserName", "ann"), ("TargetUserName", "admin"), ("TargetServerName", "FILESRV"), ("ProcessName", r"C:\Windows\System32\net.exe"), ("Pair", "ann -> admin")]);
        let itself = ev("Security", 4648, &[("SubjectUserSid", "S-1-5-21-1-2-3-1001"), ("SubjectUserName", "ann"), ("TargetUserName", "admin"), ("TargetServerName", "pc")]);
        assert!(!explicit_elsewhere(&own, "PC") && explicit_elsewhere(&other, "PC") && !explicit_elsewhere(&itself, "PC"));
        let got = judge(&Facts { host: "PC".into(), events: vec![own, other, itself, ev("Security", 4724, &[("TargetUserName", "Administrator"), ("SubjectUserName", "ann")])], ..Default::default() });
        assert_eq!(got.iter().map(|x| (x.id, x.severity)).collect::<Vec<_>>(), [("HF-EVT-EXPLICIT-CREDENTIALS", Severity::Info), ("HF-EVT-ACCOUNT-TAKEN-OVER", Severity::Low)]);
        assert_eq!(got[0].evidence, "1 time(s); who -> as whom: ann -> admin x1; toward: FILESRV x1; by: net.exe x1");
        assert_eq!(got[1].evidence, "password of Administrator reset by ann (2026-12-08T20:12:13)");
    }

    #[test]
    fn what_is_pointed_out() {
        assert!(judge(&Facts::default()).is_empty());
        let mut events = vec![
            ev("Security", 1102, &[("SubjectUserName", "ann"), ("SubjectDomainName", "PC")]),
            ev("Security", 4732, &[("TargetSid", "S-1-5-32-544"), ("MemberSid", "S-1-5-21-1-2-3-1005"), ("MemberName", "-"), ("SubjectUserName", "ann")]),
            ev("Security", 4732, &[("TargetSid", "S-1-5-32-545"), ("MemberSid", "S-1-5-21-1-2-3-1005")]),
            ev("Security", 4720, &[("TargetUserName", "support"), ("TargetDomainName", "PC"), ("SubjectUserName", "ann")]),
            ev("System", 7045, &[("ServiceName", "PSEXESVC"), ("ImagePath", r"%SystemRoot%\PSEXESVC.exe"), ("AccountName", "LocalSystem")]),
            ev("System", 7045, &[("ServiceName", "x"), ("ImagePath", r"cmd.exe /c echo hi"), ("AccountName", "LocalSystem")]),
            ev("Microsoft-Windows-Windows Defender/Operational", 1116, &[("Threat Name", "Trojan:Win32/Test"), ("Path", r"file:_C:\Users\ann\Downloads\x.exe")]),
            ev("Microsoft-Windows-Windows Defender/Operational", 1117, &[("Threat Name", "Trojan:Win32/Test"), ("Path", r"file:_C:\Users\ann\Downloads\x.exe process:_pid:18948,ProcessStart:1344")]),
            ev("Microsoft-Windows-Windows Defender/Operational", 5001, &[]),
            ev("Security", 4624, &[("LogonType", "10"), ("TargetUserName", "ann"), ("IpAddress", "203.0.113.9")]),
            ev("Security", 4624, &[("LogonType", "2"), ("TargetUserName", "ann"), ("IpAddress", "8.8.8.8")]),
            ev("Security", 4624, &[("LogonType", "3"), ("TargetUserName", "admin"), ("TargetDomainName", "PC"), ("IpAddress", "10.0.0.7")]),
            ev("Security", 4624, &[("LogonType", "3"), ("TargetUserName", "PC$"), ("IpAddress", "10.0.0.7")]),
            ev("Security", 4624, &[("LogonType", "3"), ("TargetUserName", "ANONYMOUS LOGON"), ("TargetDomainName", "NT AUTHORITY"), ("IpAddress", "10.0.0.9")]),
            ev("Security", 4624, &[("LogonType", "3"), ("TargetUserName", "ann"), ("IpAddress", "-")]),
        ];
        events.extend((0..25).map(|i| ev("Security", 4625, &[("TargetUserName", if i < 20 { "administrator" } else { "admin" }), ("IpAddress", "198.51.100.7")])));
        let got = judge(&Facts { days: 30, events, ..Default::default() });
        assert_eq!(got.iter().map(|x| (x.id, x.severity)).collect::<Vec<_>>(), [
            ("HF-EVT-LOG-CLEARED", Severity::High),
            ("HF-EVT-ADMIN-ADDED", Severity::Medium),
            ("HF-EVT-ACCOUNT-CREATED", Severity::Low),
            ("HF-EVT-SERVICE-ODD-INSTALL", Severity::Medium),
            ("HF-EVT-SERVICE-INSTALLED", Severity::Info),
            ("HF-EVT-DEFENDER-DETECTION", Severity::Medium),
            ("HF-EVT-DEFENDER-OFF", Severity::Medium),
            ("HF-EVT-FAILED-SIGNINS", Severity::Low),
            ("HF-EVT-NETWORK-SIGNINS", Severity::Info),
            ("HF-EVT-RDP-FROM-INTERNET", Severity::Medium),
        ]);
        assert_eq!(got[8].evidence, "1 sign-in(s); accounts: admin x1; from: 10.0.0.7 x1");
        assert_eq!(got[0].evidence, r"Security log cleared 2026-12-08T20:12:13 by PC\ann");
        assert_eq!(got[3].evidence, "x -> cmd.exe /c echo hi (as LocalSystem; 2026-12-08T20:12:13)");
        assert_eq!(got[5].evidence, r"Trojan:Win32/Test in C:\Users\ann\Downloads\x.exe (2 event(s), last 2026-12-08T20:12:13)");
        // A driver a tool loads at every start is one line.
        let again: Vec<Event> = (0..3).map(|i| ev("System", 7045, &[("ServiceName", "cpuz160"), ("ImagePath", if i == 0 { r"C:\ProgramData\CPUID\a" } else { r"C:\ProgramData\CPUID\b" })])).collect();
        assert_eq!(judge(&Facts { events: again, ..Default::default() })[0].evidence, r"cpuz160 x3, 2026-12-08 to 2026-12-08 -> C:\ProgramData\CPUID\a and 1 other file names (as a driver)");
        assert_eq!(got[1].evidence, "S-1-5-21-1-2-3-1005 added to Administrators 2026-12-08T20:12:13 by ann");
        assert_eq!(got[7].evidence, "25 failed; accounts: administrator x20, admin x5; from: 198.51.100.7 x25");
        assert_eq!(got[9].evidence, "1 sign-in(s); accounts: ann x1; from: 203.0.113.9 x1");
    }

    /// Events as this tool read them on a real PC on 2026-12-12 (names shortened), one of each
    /// new kind, and what each must turn into.
    #[test]
    fn events_read_on_a_real_pc() {
        let head = |provider: &str, id: u32| format!("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}'/><EventID>{id}</EventID><TimeCreated SystemTime='2026-12-10T03:59:01.8769332Z'/></System>");
        // Values without names (Windows Installer), numbered from one.
        let msi = parse("Application", &format!("{}<EventData><Data>Corsair Device Control Service</Data><Data>1.9.18</Data><Data>1033</Data><Data>0</Data><Data>Corsair</Data><Data>(NULL)</Data><Binary>7B33</Binary></EventData></Event>", head("MsiInstaller", 1033))).unwrap();
        assert_eq!((msi.get("#1"), msi.get("#2"), msi.get("#4"), msi.get("#5"), msi.get("#6")), ("Corsair Device Control Service", "1.9.18", "0", "Corsair", "(NULL)"));
        assert_eq!((what("Application", 1033, &msi).as_str(), summary(&msi).as_str()), ("A program was installed (Windows Installer)", "Corsair Device Control Service 1.9.18 (Corsair)"));
        let failed = parse("Application", &format!("{}<EventData><Data>Xbox Service</Data><Data>4.0.305.0</Data><Data>1033</Data><Data>1603</Data><Data>Microsoft Corporation</Data></EventData></Event>", head("MsiInstaller", 1033))).unwrap();
        assert_eq!((what("Application", 1033, &failed).as_str(), summary(&failed).as_str()), ("A program's installation failed (Windows Installer)", "Xbox Service 4.0.305.0 (Microsoft Corporation), Windows Installer status 1603"));
        // Values in elements of their own (Remote Desktop's session log).
        let rdp = parse(LOG_RDP, &format!("{}<UserData><EventXML xmlns='Event_NS'><User>PC\\ann</User><SessionID>2</SessionID><Address>10.1.2.3</Address></EventXML></UserData></Event>", head("Microsoft-Windows-TerminalServices-LocalSessionManager", 21))).unwrap();
        assert_eq!((rdp.get("User"), rdp.get("Address"), summary(&rdp).as_str()), (r"PC\ann", "10.1.2.3", r"PC\ann from 10.1.2.3"));
        // Tamper protection putting a setting back.
        let tamper = parse(LOG_DEFENDER, &format!("{}<EventData><Data Name='Product Name'>Microsoft Defender Antivirus</Data><Data Name='Changed Type'>Reverted</Data><Data Name='Value'>HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\REAL-TIME PROTECTION\\DisableRealtimeMonitoring = 1 -&gt; 0</Data></EventData></Event>", head("Microsoft-Windows-Windows Defender", 5013))).unwrap();
        assert_eq!(summary(&tamper), "Reverted: real-time protection (DisableRealtimeMonitoring) 1 -> 0");
        // A firewall rule made in the console.
        let rule = parse(LOG_FIREWALL, &format!("{}<EventData><Data Name='RuleName'>APP-SERVER</Data><Data Name='ApplicationPath'></Data><Data Name='Direction'>1</Data><Data Name='Protocol'>6</Data><Data Name='LocalPorts'>40123</Data><Data Name='Action'>3</Data><Data Name='Profiles'>2147483647</Data><Data Name='ModifyingUser'>S-1-5-21-1-2-3-1001</Data><Data Name='ModifyingApplication'>C:\\Windows\\System32\\mmc.exe</Data></EventData></Event>", head("Microsoft-Windows-Windows Firewall With Advanced Security", 2097))).unwrap();
        assert_eq!(summary(&rule), r#""APP-SERVER" for any program, port(s) 40123, on every profile, added with C:\Windows\System32\mmc.exe by S-1-5-21-1-2-3-1001"#);
        // The clock: the time service's corrections are not jumps, sleep is not a change by a program.
        let clock = |old: &str, new: &str, reason: &str| ev("System", 1, &[("NewTime", new), ("OldTime", old), ("Reason", reason), ("ProcessName", r"C:\Windows\System32\rundll32.exe")]);
        assert_eq!(clock_moved(&clock("2026-12-12T09:30:10.6789510Z", "2026-12-12T09:30:10.6828423Z", "1")), Some(0));
        assert_eq!(clock_moved(&clock("2026-12-12T09:30:10Z", "2026-12-11T09:30:10Z", "1")), Some(-86_400));
        assert_eq!(clock_moved(&clock("", "2026-12-11T09:30:10Z", "1")), None);
        let got = judge(&Facts { events: vec![msi, failed, rdp.clone(), tamper, rule, clock("2026-12-12T09:30:10Z", "2026-12-11T09:30:10Z", "1"), clock("2026-11-28T03:29:51Z", "2026-11-28T08:55:48Z", "2"), clock("2026-12-12T09:30:10.1Z", "2026-12-12T09:30:12.9Z", "1")], ..Default::default() });
        assert_eq!(
            got.iter().map(|x| (x.id, x.severity)).collect::<Vec<_>>(),
            [("HF-EVT-DEFENDER-TAMPER-BLOCKED", Severity::Medium), ("HF-EVT-FIREWALL-RULE-BY-HAND", Severity::Low), ("HF-EVT-PROGRAMS-INSTALLED", Severity::Info), ("HF-EVT-CLOCK-CHANGED", Severity::Low)],
            "{got:#?}"
        );
        assert_eq!(got[2].evidence, "installed: Corsair Device Control Service 1.9.18 (Corsair) (2026-12-10T03:59:01) | failed to install: Xbox Service 4.0.305.0 (Microsoft Corporation), Windows Installer status 1603 (2026-12-10T03:59:01)");
        assert_eq!(got[3].evidence, r"moved by -86400 s, from 2026-12-12T09:30:10 to 2026-12-11T09:30:10, by C:\Windows\System32\rundll32.exe (2026-12-08T20:12:13)");
        // Remote Desktop's own log is used only when the Security log could not be read.
        let without = judge(&Facts { events: vec![rdp], unread: vec!["Security".into()], ..Default::default() });
        assert_eq!((without[0].id, without[0].evidence.as_str()), ("HF-EVT-RDP-SIGNINS", r"1 session(s) opened or reconnected, from Remote Desktop's own log (the Security log could not be read); accounts: PC\ann x1; from: 10.1.2.3 x1"));
    }

    #[test]
    fn defender_settings_firewall_rules_and_downloads() {
        let key = r"HKLM\SOFTWARE\Microsoft\Windows Defender";
        assert_eq!(defender_setting(&format!(r"{key}\SpyNet\SubmitSamplesConsent = 0x0")), Some(("automatic sample submission (SubmitSamplesConsent)", "0x0")));
        assert_eq!(defender_setting(&format!(r"{key}\REAL-TIME PROTECTION\DisableRealtimeMonitoring = 1 -> 0")).map(|x| x.1), Some("1 -> 0"));
        // Defender's own housekeeping, by the hundred on a real PC, is nobody's change.
        for own in [r"\UX Configuration\ToastOrSsoTrigger = 0x1", r"\CoreService\WdConfigHash = 0x5", r"\Features\Controls\203 = 0x1", r"\ServiceStartStates = 0x1", ""] {
            assert_eq!(defender_setting(&format!("{key}{own}")), None, "{own}");
        }
        assert!(defender_lowered(&format!(r"{key}\Real-Time Protection\DisableRealtimeMonitoring = 0x1")) && !defender_lowered(&format!(r"{key}\Real-Time Protection\DisableRealtimeMonitoring = 0x0")));
        assert!(defender_lowered(&format!(r"{key}\SpyNet\SpynetReporting = 0x0")) && !defender_lowered(&format!(r"{key}\SpyNet\SpynetReporting = 0x2")) && !defender_lowered(&format!(r"{key}\SpyNet\SubmitSamplesConsent = 0x0")));
        assert!(defender_lowered(&format!(r"{key}\Features\TamperProtection = 0x4")) && !defender_lowered(&format!(r"{key}\Features\TamperProtection = 0x5")));
        let change = |old: &str, new: &str| ev(LOG_DEFENDER, 5007, &[("Old Value", &format!("{key}{old}")), ("New Value", &format!("{key}{new}"))]);
        let low = judge(&Facts { events: vec![change(r"\SpyNet\SubmitSamplesConsent = 0x1", r"\SpyNet\SubmitSamplesConsent = 0x0"), change(r"\CoreService\WdConfigHash = 0x1", r"\CoreService\WdConfigHash = 0x2")], ..Default::default() });
        assert_eq!(low.iter().map(|x| (x.id, x.severity, x.evidence.as_str())).collect::<Vec<_>>(), [("HF-EVT-DEFENDER-SETTING-CHANGED", Severity::Low, "automatic sample submission (SubmitSamplesConsent): 0x1 -> 0x0 (2026-12-08T20:12:13)")]);
        let off = judge(&Facts { events: vec![change(r"\Real-Time Protection\DisableBehaviorMonitoring = 0x0", r"\Real-Time Protection\DisableBehaviorMonitoring = 0x1")], ..Default::default() });
        assert_eq!((off[0].id, off[0].severity), ("HF-EVT-DEFENDER-SETTING-CHANGED", Severity::Medium));
        // An exclusion is the exclusion finding's, not this one's.
        let excl = judge(&Facts { events: vec![ev(LOG_DEFENDER, 5007, &[("New Value", &format!(r"{key}\Exclusions\Paths\C:\x = 0x0"))])], ..Default::default() });
        assert_eq!(excl.iter().map(|x| x.id).collect::<Vec<_>>(), ["HF-EVT-DEFENDER-EXCLUSION-ADDED"]);

        assert_eq!((profiles_text("2147483647"), profiles_text("7"), profiles_text("4"), profiles_text("3"), profiles_text("x")), ("every profile".into(), "every profile".into(), "Public".into(), "Domain, Private".into(), String::new()));
        assert!(rule_by_hand(r"C:\Windows\System32\mmc.exe") && rule_by_hand(r"C:\WINDOWS\system32\NETSH.EXE") && !rule_by_hand(r"C:\WINDOWS\System32\svchost.exe") && !rule_by_hand(r"C:\Program Files (x86)\Microsoft\EdgeUpdate\Install\x\setup.exe") && !rule_by_hand(""));
        let rule = |name: &str, by: &str, times: &str| ev(LOG_FIREWALL, 2097, &[("RuleName", name), ("ApplicationPath", r"C:\Program Files\App\app.exe"), ("LocalPorts", "*"), ("Profiles", "2"), ("ModifyingApplication", by), ("ModifyingUserName", r"PC\ann (S-1-5-21-1-2-3-1001)"), ("Times", times), ("First", "2026-12-01T00:00:00.5Z")]);
        let fw = judge(&Facts { events: vec![rule("Game", r"C:\WINDOWS\System32\svchost.exe", "40"), rule("Chat", r"C:\Windows\System32\svchost.exe", "1"), rule("App", r"C:\Program Files\App\setup.exe", "1"), rule("Back door", r"C:\Windows\System32\netsh.exe", "2")], ..Default::default() });
        assert_eq!(fw.iter().map(|x| (x.id, x.severity)).collect::<Vec<_>>(), [("HF-EVT-FIREWALL-RULE-BY-HAND", Severity::Low), ("HF-EVT-FIREWALL-RULES-ADDED", Severity::Info)]);
        assert_eq!(fw[0].evidence, r#""Back door" for C:\Program Files\App\app.exe, any port, on Private, added with C:\Windows\System32\netsh.exe by PC\ann (S-1-5-21-1-2-3-1001) (2026-12-08T20:12:13 x2, first 2026-12-01T00:00:00)"#);
        assert_eq!(fw[1].evidence, r"C:\WINDOWS\System32\svchost.exe added 41: Game, Chat | C:\Program Files\App\setup.exe added 1: App");

        assert_eq!((url_origin("https://g.live.com/odclientsettings/ProdV2?sig=SECRET"), url_origin("http://203.0.113.9:8080/a.exe"), url_origin("C:\\a\\b.txt"), url_origin("")), ("https://g.live.com".into(), "http://203.0.113.9:8080".into(), "C:\\a\\b.txt".into(), String::new()));
        assert!(!bits_odd(r"C:\Program Files\Microsoft OneDrive\OneDriveStandaloneUpdater.exe", "https://g.live.com") && !bits_odd("", "http://edgedl.me.gvt1.com") && !bits_odd(r"C:\Windows\System32\svchost.exe", ""));
        assert!(bits_odd(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "") && bits_odd(r"C:\Users\ann\AppData\Local\Temp\x.exe", "") && bits_odd("", "http://203.0.113.9:8080") && bits_odd(r"C:\Windows\System32\bitsadmin.exe", "https://example.test"));
        let job = |title: &str, program: &str| ev(LOG_BITS, 3, &[("jobTitle", title), ("jobOwner", r"PC\ann"), ("processPath", program)]);
        let transfer = |title: &str, url: &str, times: &str| ev(LOG_BITS, 59, &[("name", title), ("url", url), ("Times", times)]);
        let bits = judge(&Facts { events: vec![job("Chrome Component Updater", r"C:\Program Files\Google\Chrome\Application\chrome.exe"), transfer("Chrome Component Updater", "http://edgedl.me.gvt1.com", "53"), job("BITS Transfer", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"), transfer("BITS Transfer", "http://203.0.113.9", "1"), transfer("Old job", "https://example.test", "2")], ..Default::default() });
        assert_eq!(bits.iter().map(|x| (x.id, x.severity)).collect::<Vec<_>>(), [("HF-EVT-BITS-ODD", Severity::Low), ("HF-EVT-BITS-TRANSFERS", Severity::Info)]);
        assert_eq!(bits[0].evidence, r#""BITS Transfer" by C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe: 1 transfer(s) from http://203.0.113.9 (last 2026-12-08T20:12:13)"#);
        assert_eq!(bits[1].evidence, r#""Chrome Component Updater" by C:\Program Files\Google\Chrome\Application\chrome.exe: 53 transfer(s) from http://edgedl.me.gvt1.com (last 2026-12-08T20:12:13) | "Old job" by (program not recorded): 2 transfer(s) from https://example.test (last 2026-12-08T20:12:13)"#);
    }

    #[test]
    fn refused_loads_blocks_subscriptions_and_account_events() {
        let refused = |file: &str, times: &str| ev(LOG_CODE_INTEGRITY, 3033, &[("FileNameBuffer", file), ("ProcessNameBuffer", r"C:\Windows\System32\svchost.exe"), ("Times", times), ("First", "2026-12-01T00:00:00Z")]);
        let quiet = judge(&Facts { events: vec![refused(r"C:\Program Files\Bonjour\mdnsNSP.dll", "736")], ..Default::default() });
        assert_eq!((quiet[0].id, quiet[0].severity, quiet[0].evidence.as_str()), ("HF-EVT-LOAD-REFUSED", Severity::Info, r"C:\Program Files\Bonjour\mdnsNSP.dll into C:\Windows\System32\svchost.exe (2026-12-08T20:12:13 x736, first 2026-12-01T00:00:00)"));
        assert_eq!(judge(&Facts { events: vec![refused(r"C:\Users\ann\AppData\Local\Temp\hook.dll", "1")], ..Default::default() })[0].severity, Severity::Low);
        let got = judge(&Facts {
            events: vec![
                ev(LOG_CODE_INTEGRITY, 3077, &[("File Name", r"C:\Users\ann\Downloads\tool.exe"), ("Process Name", r"C:\Windows\explorer.exe")]),
                ev(LOG_APPLOCKER_EXE, 8004, &[("FilePath", r"%OSDRIVE%\USERS\ANN\DOWNLOADS\TOOL.EXE"), ("TargetUser", "S-1-5-21-1-2-3-1001")]),
                ev(LOG_APPLOCKER_SCRIPT, 8007, &[("FilePath", r"%OSDRIVE%\USERS\ANN\A.PS1")]),
                ev(LOG_WMI, 5861, &[("Namespace", "//./root/subscription"), ("ESS", "Updater"), ("CONSUMER", "CommandLineEventConsumer=\"Updater\"")]),
                ev("Security", 4726, &[("TargetUserName", "temp1"), ("TargetDomainName", "PC"), ("SubjectUserName", "ann")]),
                ev("Security", 4740, &[("TargetUserName", "bob"), ("TargetDomainName", "LAPTOP7"), ("SubjectUserName", "PC$")]),
                ev("Security", 4732, &[("TargetSid", "S-1-5-32-555"), ("TargetUserName", "Remote Desktop Users"), ("MemberSid", "S-1-5-21-1-2-3-1005"), ("MemberName", "-"), ("SubjectUserName", "ann")]),
                // Being put in Users is what creating an account does, and Administrators has its own finding.
                ev("Security", 4732, &[("TargetSid", "S-1-5-32-545"), ("TargetUserName", "Users"), ("MemberSid", "S-1-5-21-1-2-3-1005"), ("SubjectUserName", "ann")]),
            ],
            ..Default::default()
        });
        assert_eq!(
            got.iter().map(|x| (x.id, x.severity)).collect::<Vec<_>>(),
            [("HF-EVT-APP-CONTROL-BLOCKED", Severity::Low), ("HF-EVT-WMI-SUBSCRIPTION", Severity::Medium), ("HF-EVT-ACCOUNT-DELETED", Severity::Info), ("HF-EVT-LOCKOUT", Severity::Low), ("HF-EVT-GROUP-MEMBER-ADDED", Severity::Low)],
            "{got:#?}"
        );
        assert_eq!(got[0].evidence, r"WDAC: C:\Users\ann\Downloads\tool.exe (started by C:\Windows\explorer.exe) (2026-12-08T20:12:13) | AppLocker: %OSDRIVE%\USERS\ANN\DOWNLOADS\TOOL.EXE for S-1-5-21-1-2-3-1001 (2026-12-08T20:12:13) | AppLocker: %OSDRIVE%\USERS\ANN\A.PS1 (2026-12-08T20:12:13)");
        assert_eq!(got[3].evidence, "bob locked out 2026-12-08T20:12:13, the wrong passwords came from LAPTOP7");
        assert_eq!(got[4].evidence, "S-1-5-21-1-2-3-1005 added to Remote Desktop Users 2026-12-08T20:12:13 by ann");
        // The same event number from another log is another event.
        assert!(judge(&Facts { events: vec![ev("Application", 5861, &[]), ev("Application", 3033, &[]), ev("Security", 1, &[("Reason", "1")]), ev("System", 4726, &[])], ..Default::default() }).is_empty());
    }

    #[test]
    fn repeats_fold_and_script_parts_join() {
        let at = |id: u32, time: &str, file: &str| Event { log: LOG_CODE_INTEGRITY, id, time: time.into(), data: vec![("FileNameBuffer".into(), file.into())] };
        let folded = fold_repeats(vec![at(3033, "2026-12-12T03:00:00Z", r"C:\a.dll"), at(3077, "2026-12-12T02:30:00Z", r"C:\a.dll"), at(3033, "2026-12-12T02:00:00Z", r"C:\A.DLL"), at(3033, "2026-12-12T01:00:00Z", r"C:\b.dll"), at(3033, "2026-12-11T01:00:00Z", r"C:\a.dll")], 3033, &["FileNameBuffer"]);
        assert_eq!(folded.iter().map(|e| (e.id, e.time.as_str(), e.get("Times"), e.get("First"))).collect::<Vec<_>>(), [(3033, "2026-12-12T03:00:00Z", "3", "2026-12-11T01:00:00Z"), (3077, "2026-12-12T02:30:00Z", "", ""), (3033, "2026-12-12T01:00:00Z", "", "")]);
        // A long script arrives in parts: Windows' own code is known by one part and what a script does by any.
        let part = |block: &str, n: &str, text: &str, path: &str| Event { log: LOG_POWERSHELL, id: 4104, time: format!("2026-12-12T20:30:4{n}Z"), data: vec![("MessageNumber".into(), n.into()), ("ScriptBlockText".into(), text.into()), ("ScriptBlockId".into(), block.into()), ("Path".into(), path.into())] };
        let (kept, stock) = script_blocks(vec![
            part("defender-module", "3", "if ($PSBoundParameters.ContainsKey('DisableRealtimeMonitoring')) {", ""),
            part("defender-module", "2", "function Set-MpPreference {", ""),
            part("defender-module", "1", "$__cmdletization_objectModelWrapper = x", ""),
            part("somebody", "2", "IEX ([Convert]::FromBase64String($a))", r"C:\Users\ann\a.ps1"),
            part("somebody", "1", "(New-Object Net.WebClient).DownloadString($u)", r"C:\Users\ann\a.ps1"),
            part("", "1", "Get-Date", ""),
            part("", "1", "Get-Date", ""),
        ]);
        assert_eq!(stock, 1);
        assert_eq!(kept.iter().map(|e| (e.get("Path"), e.get("Indicators"), e.get("Parts"), e.get("ScriptBlockText"))).collect::<Vec<_>>(), [(r"C:\Users\ann\a.ps1", "decodes hidden text and runs it; downloads from the network", "2", ""), ("", "", "1", ""), ("", "", "1", "")]);
        assert_eq!((summary(&kept[0]), summary(&kept[1])), (r"C:\Users\ann\a.ps1, by the words in it, it decodes hidden text and runs it, downloads from the network".to_string(), "typed or passed on the command line, no file".to_string()));
    }
}
