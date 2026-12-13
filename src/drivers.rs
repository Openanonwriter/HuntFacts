//! Phase 3: kernel drivers. Every driver Windows has a service entry for, where its file is, who
//! signed it and whether it is loaded. The facts come from `win::drivers`; the judgement is here
//! and is tested on any machine.
//!
//! A driver runs inside the Windows kernel, above every protection a program is held to. That is
//! why the ones that are unsigned, sit where users can write, or exist to hand programs raw
//! access to hardware and memory are worth a line each.

use crate::escalate::Step;
use crate::model::{Finding, Severity};

#[derive(Clone, Debug, Default)]
pub struct Driver {
    /// The service name.
    pub name: String,
    /// The file, as a normal path.
    pub path: String,
    pub exists: bool,
    /// "running", "stopped", ... as the service manager says.
    pub state: &'static str,
    /// "boot", "system", "automatic", "manual", "disabled".
    pub start: &'static str,
    /// "embedded", "catalog", "untrusted", "unsigned", or "not checked".
    pub signature: &'static str,
    pub signer: Option<String>,
    /// From the file's version information.
    pub company: String,
    pub description: String,
    pub version: String,
    /// Who below administrator level can change the file (names).
    pub writers: Vec<String>,
    /// For a file that is not there: who below administrator level can write to its folder, and
    /// so can put a file of that name there.
    pub folder_writers: Vec<String>,
    /// SHA-256 of the file, for drivers that hand out hardware access: what to look up in a
    /// list of known-vulnerable drivers (loldrivers.io, Microsoft's blocklist).
    pub sha256: Option<String>,
    /// For a loaded driver that hands out hardware access: the name its device was found under
    /// (`\\.\name`). None: not looked for, or not found under the names tried.
    pub device: Option<String>,
    /// Who below administrator level may open that device.
    pub device_openers: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// Windows' own list of vulnerable drivers it refuses to load: 1 on, 0 off
    /// (VulnerableDriverBlocklistEnable). None: not set, which is on for Windows 11 22H2 and later.
    pub blocklist: Option<u32>,
    pub drivers: Vec<Driver>,
    pub out_of_time: bool,
}

/// Where the service entry says the driver's file is, as a path that can be opened.
/// `\SystemRoot\x`, `\??\C:\x`, `System32\drivers\x` and nothing at all are the forms Windows uses.
pub fn file_path(image_path: &str, service: &str, system_root: &str) -> String {
    let p = image_path.trim().trim_matches('"');
    let root = system_root.trim_end_matches('\\');
    let lower = p.to_lowercase();
    if p.is_empty() {
        format!(r"{root}\System32\drivers\{service}.sys")
    } else if let Some(rest) = lower.strip_prefix(r"\systemroot\") {
        format!(r"{root}\{}", &p[p.len() - rest.len()..])
    } else if let Some(rest) = p.strip_prefix(r"\??\") {
        rest.to_string()
    } else if lower.starts_with("system32\\") || lower.starts_with("syswow64\\") {
        format!(r"{root}\{p}")
    } else if lower.starts_with("%systemroot%\\") || lower.starts_with("%windir%\\") {
        format!(r"{root}\{}", &p[p.find('\\').map_or(0, |i| i + 1)..])
    } else {
        p.to_string()
    }
}

/// Drivers whose purpose is to let ordinary programs read and write hardware ports, physical
/// memory or kernel memory, by file name. Hardware tools ship them; attackers bring the same
/// files to switch off security software ("bring your own vulnerable driver"). The name says
/// what kind of driver it is, not that this copy has a known hole.
const RAW_ACCESS: &[&str] = &[
    "msio64.sys", "msio32.sys", "asio.sys", "asio2.sys", "asio3.sys", "asio64.sys", "asio32.sys", "asupio.sys", "asupio64.sys", "iomap64.sys", "iomap.sys", "winring0.sys", "winring0x64.sys", "rtcore64.sys",
    "rtcore32.sys", "gdrv.sys", "gdrv2.sys", "dbutil_2_3.sys", "dbutildrv2.sys", "iqvw64e.sys", "eneio64.sys", "enetechio64.sys", "glckio2.sys", "inpoutx64.sys", "atillk64.sys", "physmem.sys", "speedfan.sys",
    "amifldrv64.sys", "mhyprot2.sys", "procexp152.sys", "kprocesshacker.sys", "aswarpot.sys", "zamguard64.sys", "truesight.sys", "asrdrv101.sys", "asrdrv102.sys", "asrdrv103.sys", "asrdrv104.sys", "asrdrv106.sys",
];

/// The same kind of driver where the file name says nothing (some tools unpack theirs under a
/// random name), by the start of the service name.
const RAW_ACCESS_SERVICES: &[&str] = &["cpuz", "corsairllaccess", "amdryzenmasterdriver", "ctiaio", "hwinfo", "winring0", "rtcore"];

pub fn is_raw_access(d: &Driver) -> bool {
    let name = d.name.to_lowercase();
    RAW_ACCESS.contains(&d.path.rsplit('\\').next().unwrap_or(&d.path).to_lowercase().as_str()) || RAW_ACCESS_SERVICES.iter().any(|p| name.starts_with(p))
}

/// Windows' own folders for drivers and programs. A driver file anywhere else is out of place.
pub fn usual_place(path: &str) -> bool {
    let p = path.to_lowercase();
    // Windows' temporary folder is under Windows and is nobody's place for a driver.
    p.len() > 2 && !p[2..].starts_with("\\windows\\temp\\") && (p[2..].starts_with("\\windows\\") || p[2..].starts_with("\\program files\\") || p[2..].starts_with("\\program files (x86)\\"))
}

/// The ways into the kernel: a driver file somebody below administrator level can change, or a
/// missing one they can supply.
pub fn escalations(f: &Facts) -> Vec<Step> {
    let mut out = Vec::new();
    // Loaded drivers that hand hardware and memory access to programs: one entry for all of them.
    let loaded: Vec<&Driver> = f.drivers.iter().filter(|d| d.state == "running" && is_raw_access(d)).collect();
    // Where the device itself is open to accounts below administrator, those accounts can talk
    // to the driver. Some of these drivers then check the caller themselves; that is not tested.
    let mut open: Vec<(Vec<String>, Vec<String>)> = Vec::new();
    for d in loaded.iter().filter(|d| !d.device_openers.is_empty()) {
        let listed = if d.sha256.as_deref().and_then(crate::vulndrivers::lookup).is_some() { "; this file is on the list of known vulnerable drivers" } else { "" };
        let label = format!("{} ({}, device \\\\.\\{}{listed})", d.name, d.path, d.device.as_deref().unwrap_or("?"));
        match open.iter_mut().find(|g| g.0 == d.device_openers) {
            Some(g) => g.1.push(label),
            None => open.push((d.device_openers.clone(), vec![label])),
        }
    }
    for (who, names) in open {
        out.push(Step { who, becomes: "the kernel".into(), via: "a loaded hardware-access driver can be opened without administrator rights", object: format!("{} driver(s): {}", names.len(), names.join(", ")), when: "at once" });
    }
    let raw: Vec<String> = loaded
        .iter()
        .map(|d| {
            let device = match (&d.device, d.device_openers.is_empty()) {
                (Some(_), true) => "; device closed to users",
                (Some(_), false) => "; device open to users, see above",
                (None, _) => "; device not found by name or not open to this run, so who may open it is unknown",
            };
            format!("{} ({}{device})", d.name, d.path)
        })
        .collect();
    if !raw.is_empty() {
        // Anything running with administrator rights can use one to read and write kernel memory.
        out.push(Step { who: vec!["BUILTIN\\Administrators (S-1-5-32-544)".into()], becomes: "the kernel".into(), via: "a loaded driver hands programs direct access to hardware and memory", object: format!("{} driver(s): {}", raw.len(), raw.join(", ")), when: "at once" });
    }
    for d in f.drivers.iter().filter(|d| d.start != "disabled") {
        let when = if matches!(d.start, "boot" | "system" | "automatic") { "at the next restart" } else { "when the driver is next started" };
        if d.exists && !d.writers.is_empty() {
            out.push(Step { who: d.writers.clone(), becomes: "the kernel".into(), via: "the driver file can be replaced", object: format!("driver {}: {}", d.name, d.path), when });
        }
        if !d.exists && !d.folder_writers.is_empty() {
            out.push(Step { who: d.folder_writers.clone(), becomes: "the kernel".into(), via: "the driver file is missing and its folder is writable", object: format!("driver {}: {}", d.name, d.path), when });
        }
    }
    out
}

fn trusted(d: &Driver) -> bool {
    matches!(d.signature, "embedded" | "catalog")
}

/// Part of Windows itself, going by the signature (not by the name in the file, which anyone can
/// write). Microsoft signs other makers' drivers too, as "Hardware Compatibility Publisher":
/// those are the other makers', not Windows' own.
pub fn windows_own(d: &Driver) -> bool {
    trusted(d) && d.signer.as_deref().is_some_and(|s| (s.starts_with("Microsoft Windows") || s == "Microsoft Corporation") && s != "Microsoft Windows Hardware Compatibility Publisher")
}

fn finding(id: &'static str, severity: Severity, title: &str, evidence: String, why: &'static str, fix: &'static str, attack: &'static str) -> Finding {
    Finding { id, severity, title: title.into(), evidence, why, fix, attack, section: "drivers", shared: "" }
}

fn show(d: &Driver) -> String {
    let what = if d.description.is_empty() { d.company.clone() } else if d.company.is_empty() { d.description.clone() } else { format!("{}, {}", d.description, d.company) };
    format!("{} ({}{}{})", d.path, d.state, if what.is_empty() { "" } else { "; " }, what)
}

pub fn judge(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    let list = |v: Vec<&Driver>| {
        let mut s: Vec<String> = v.iter().map(|d| show(d)).collect();
        s.sort();
        s.dedup();
        s.join("; ")
    };

    let unsigned: Vec<&Driver> = f.drivers.iter().filter(|d| d.exists && matches!(d.signature, "unsigned" | "untrusted")).collect();
    if !unsigned.is_empty() {
        out.push(finding(
            "HF-DRV-UNSIGNED",
            if unsigned.iter().any(|d| d.state == "running") { Severity::High } else { Severity::Medium },
            "Kernel driver(s) without a trusted signature",
            list(unsigned),
            "Windows refuses to load an unsigned driver unless that protection has been switched off (test signing, a boot option, an old exemption). One that is running means it was, or that the signature broke after loading.",
            "Find out what installed each. Remove what nobody can account for; check that test signing is off (bcdedit).",
            "T1014",
        ));
    }
    let writable: Vec<&Driver> = f.drivers.iter().filter(|d| d.exists && !d.writers.is_empty()).collect();
    if !writable.is_empty() {
        let mut s: Vec<String> = writable.iter().map(|d| format!("{} (writable by {})", d.path, d.writers.join(", "))).collect();
        s.sort();
        out.push(finding(
            "HF-DRV-FILE-WRITABLE",
            Severity::High,
            "Kernel driver file(s) that users without administrator rights can change",
            s.join("; "),
            "Whoever can write the file decides what runs in the kernel at the next start: a direct way from a normal account to full control of the machine.",
            "Correct the permissions (only administrators and SYSTEM may change it) and check the file is still the vendor's.",
            "T1574.010",
        ));
    }
    let odd: Vec<&Driver> = f.drivers.iter().filter(|d| d.exists && !usual_place(&d.path)).collect();
    if !odd.is_empty() {
        out.push(finding(
            "HF-DRV-ODD-PLACE",
            Severity::Medium,
            "Kernel driver(s) loaded from outside Windows' and Program Files' folders",
            list(odd),
            "Installers put drivers under Windows or Program Files. One in a temporary, data or user folder was put there by a tool that loads it on the fly, which is also how an attacker's driver arrives.",
            "Identify the tool. Remove the driver service if the tool is gone.",
            "T1543.003",
        ));
    }
    let plantable: Vec<String> = f.drivers.iter().filter(|d| !d.exists && !d.folder_writers.is_empty()).map(|d| format!("{} -> {} (folder writable by {}; start: {})", d.name, d.path, d.folder_writers.join(", "), d.start)).collect();
    if !plantable.is_empty() {
        out.push(finding(
            "HF-DRV-MISSING-FILE-PLANTABLE",
            Severity::Medium,
            "Driver service(s) whose file is missing from a folder users can write to",
            plantable.join("; "),
            "The service entry still names the file. Whoever can write to that folder can put a file of that name there, and it runs in the kernel the next time the service is started (by the tool it belonged to, by an administrator, or at boot if it starts by itself).",
            "Delete the leftover service entry (sc delete <name>), or reinstall the tool it belongs to.",
            "T1574.010",
        ));
    }
    let raw: Vec<&Driver> = f.drivers.iter().filter(|d| d.exists && is_raw_access(d)).collect();
    if !raw.is_empty() {
        out.push(finding(
            "HF-DRV-RAW-ACCESS",
            if raw.iter().any(|d| d.state == "running") { Severity::Medium } else { Severity::Low },
            "Driver(s) that give programs direct access to hardware and memory",
            raw.iter().map(|d| format!("{}{}", list(vec![*d]), d.sha256.as_ref().map_or(String::new(), |h| format!(" [version {}; SHA-256 {h}]", if d.version.is_empty() { "?" } else { &d.version })))).collect::<Vec<_>>().join("; "),
            "Lighting, fan, overclocking and diagnostic tools ship these so a normal program can reach ports and memory. Several have had holes that let any program on the machine take it over, and attackers bring such drivers along to switch off security software. Whether this copy is a version with a known hole is not checked.",
            "Look each SHA-256 up at loldrivers.io to see whether this exact file is a known-vulnerable one. Uninstall the tool it belongs to if it is not needed. Otherwise update the tool, and keep Windows' vulnerable driver blocklist and memory integrity on.",
            "T1068",
        ));
    }
    // This exact file is a known vulnerable or malicious driver.
    let known: Vec<(&Driver, crate::vulndrivers::Known)> = f.drivers.iter().filter_map(|d| d.sha256.as_deref().and_then(crate::vulndrivers::lookup).map(|k| (d, k))).collect();
    if !known.is_empty() {
        let malicious = known.iter().any(|(_, k)| k.malicious);
        let loaded = known.iter().any(|(d, _)| d.state == "running");
        out.push(finding(
            "HF-DRV-KNOWN-BAD",
            if malicious { Severity::Critical } else if loaded { Severity::High } else { Severity::Medium },
            if malicious { "A driver known to be malicious is on this machine" } else { "A driver with a known security hole is on this machine" },
            known
                .iter()
                .map(|(d, k)| {
                    let open = if d.device_openers.is_empty() { String::new() } else { format!("; its device can be opened by {}", d.device_openers.join(", ")) };
                    format!("{} ({}; {}; listed as {}{}{}; SHA-256 {}{open})", d.path, d.state, if d.version.is_empty() { "no version".to_string() } else { format!("version {}", d.version) }, if k.malicious { "malicious" } else { "vulnerable" }, if k.name.is_empty() { String::new() } else { format!(" {}", k.name) }, if k.cve.is_empty() { String::new() } else { format!(", {}", k.cve) }, d.sha256.as_deref().unwrap_or(""))
                })
                .collect::<Vec<_>>()
                .join(" | "),
            "The file's SHA-256 is on the LOLDrivers list of drivers that let a program reach kernel memory or that were made to attack. A loaded vulnerable driver is a ready way from an ordinary program to full control of the machine, and to switching off security software; public exploit code exists for many of them. The list is built into this tool and is as old as the date in the report's driver summary.",
            "Uninstall or update the product the driver came with (lighting, monitoring and overclocking suites), then check the entry is gone: sc.exe query <name>. Turn on memory integrity (Windows Security > Device security > Core isolation), which stops listed drivers from loading. Look the hash up at https://www.loldrivers.io for the details.",
            "T1068",
        ));
    }
    if f.blocklist == Some(0) {
        out.push(finding(
            "HF-DRV-BLOCKLIST-OFF",
            Severity::Medium,
            "Windows' blocklist of vulnerable drivers is turned off",
            "VulnerableDriverBlocklistEnable=0".into(),
            "Windows keeps a list of signed drivers with known holes and refuses to load them. With it off, an intruder with administrator rights can bring one along and use it to reach the kernel and switch off security software.",
            "Windows Security > Device security > Core isolation > Microsoft Vulnerable Driver Blocklist: on.",
            "T1068",
        ));
    }
    let gone: Vec<String> = f.drivers.iter().filter(|d| !d.exists && d.start != "disabled").map(|d| format!("{} -> {}", d.name, d.path)).collect();
    if !gone.is_empty() {
        let more = gone.len().saturating_sub(15);
        out.push(finding(
            "HF-DRV-FILE-MISSING",
            Severity::Info,
            "Driver service(s) whose file is not there",
            format!("{}{}", gone.iter().take(15).cloned().collect::<Vec<_>>().join("; "), if more > 0 { format!("; and {more} more") } else { String::new() }),
            "Leftovers of removed software, or drivers a tool unpacks only while it runs. A service entry pointing at a missing file in a folder users can write to would let them supply the file; the DRIVER lines give the paths.",
            "Remove entries whose software is gone.",
            "",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drv(name: &str, path: &str, state: &'static str, signature: &'static str, signer: Option<&str>) -> Driver {
        Driver { name: name.into(), path: path.into(), exists: true, state, start: "system", signature, signer: signer.map(String::from), ..Default::default() }
    }

    #[test]
    fn service_entries_become_file_paths() {
        let r = r"C:\WINDOWS";
        assert_eq!(file_path(r"\SystemRoot\System32\drivers\acpi.sys", "ACPI", r), r"C:\WINDOWS\System32\drivers\acpi.sys");
        assert_eq!(file_path(r"\??\C:\WINDOWS\system32\drivers\MsIo64.sys", "MSIO", r), r"C:\WINDOWS\system32\drivers\MsIo64.sys");
        assert_eq!(file_path(r"System32\DRIVERS\nvlddmkm.sys", "nvlddmkm", r), r"C:\WINDOWS\System32\DRIVERS\nvlddmkm.sys");
        assert_eq!(file_path("", "Beep", r), r"C:\WINDOWS\System32\drivers\Beep.sys");
        assert_eq!(file_path(r#""C:\Program Files\Tool\t.sys""#, "t", r), r"C:\Program Files\Tool\t.sys");
        assert_eq!(file_path(r"%SystemRoot%\system32\drivers\x.sys", "x", r), r"C:\WINDOWS\system32\drivers\x.sys");
        let named = |name: &str, path: &str| Driver { name: name.into(), path: path.into(), ..Default::default() };
        assert!(is_raw_access(&named("MSIO", r"C:\WINDOWS\system32\drivers\MsIo64.sys")) && !is_raw_access(&named("ACPI", r"C:\WINDOWS\system32\drivers\acpi.sys")));
        // A tool that unpacks its driver under a random name is known by its service name.
        assert!(is_raw_access(&named("cpuz160", r"C:\ProgramData\CPUID Software\sdk\xsDb114X")) && is_raw_access(&named("CorsairLLAccess8F05", r"C:\x\y.sys")));
        assert!(usual_place(r"C:\Windows\System32\drivers\a.sys") && usual_place(r"D:\Program Files\T\a.sys") && !usual_place(r"C:\Users\ann\AppData\Local\Temp\a.sys") && !usual_place(r"C:\ProgramData\T\a.sys") && !usual_place(r"C:\WINDOWS\temp\cpuz159\cpuz159_x64.sys"));
    }

    #[test]
    fn a_stock_machine_has_no_findings() {
        let f = Facts {
            drivers: vec![drv("ACPI", r"C:\WINDOWS\System32\drivers\acpi.sys", "running", "catalog", Some("Microsoft Windows")), drv("nvlddmkm", r"C:\WINDOWS\System32\DriverStore\FileRepository\nv\nvlddmkm.sys", "running", "embedded", Some("NVIDIA Corporation"))],
            ..Default::default()
        };
        assert!(judge(&f).is_empty());
        assert!(windows_own(&f.drivers[0]) && !windows_own(&f.drivers[1]));
        let by = |signer: &str| drv("x", r"C:\WINDOWS\System32\drivers\x.sys", "running", "embedded", Some(signer));
        assert!(windows_own(&by("Microsoft Windows Hardware Abstraction Layer Publisher")) && windows_own(&by("Microsoft Windows Early Launch Anti-malware Publisher")));
        assert!(!windows_own(&by("Microsoft Windows Hardware Compatibility Publisher")));
    }

    #[test]
    fn what_is_pointed_out() {
        let mut io = drv("MSIO", r"C:\WINDOWS\system32\drivers\MsIo64.sys", "running", "embedded", Some("Microsoft Windows Hardware Compatibility Publisher"));
        (io.company, io.description) = ("MICSYS Technology Co., LTd".into(), "MICSYS IO driver".into());
        let mut open = drv("vendordrv", r"C:\Program Files\Vendor\v.sys", "stopped", "embedded", Some("Vendor Inc"));
        open.writers = vec!["BUILTIN\\Users".into()];
        let mut gone = drv("old", r"C:\WINDOWS\system32\drivers\old.sys", "stopped", "not checked", None);
        gone.exists = false;
        let mut gone_disabled = gone.clone();
        (gone_disabled.name, gone_disabled.start) = ("off".into(), "disabled");
        let mut leftover = drv("HWiNFO_215", r"C:\Users\ann\AppData\Local\Temp\HWiNFO_x64_215.sys", "stopped", "not checked", None);
        (leftover.exists, leftover.start, leftover.folder_writers) = (false, "manual", vec!["PC\\ann".into()]);
        let f = Facts { drivers: vec![io, drv("evil", r"C:\Users\ann\AppData\Local\Temp\e.sys", "running", "unsigned", None), open, gone, gone_disabled, leftover], ..Default::default() };
        // The same driver with its device open to every user is a way up for every user.
        let mut wide = f.drivers[0].clone();
        (wide.device, wide.device_openers) = (Some("MsIo".into()), vec!["Everyone (S-1-1-0)".into()]);
        let steps = escalations(&Facts { drivers: vec![wide], ..Default::default() });
        assert_eq!(steps.iter().map(|s| (s.who.join(","), s.via)).collect::<Vec<_>>(), [("Everyone (S-1-1-0)".to_string(), "a loaded hardware-access driver can be opened without administrator rights"), ("BUILTIN\\Administrators (S-1-5-32-544)".to_string(), "a loaded driver hands programs direct access to hardware and memory")]);
        assert!(steps[0].object.contains(r"device \\.\MsIo)") && steps[1].object.contains("device open to users, see above"), "{:?}", steps);
        // The same file with its real hash is a known vulnerable driver: High while loaded.
        let mut listed = f.drivers[0].clone();
        (listed.sha256, listed.device, listed.device_openers) = (Some("a7261f13f11c3b845c27cfeeb1cdc6a9400090cebd8e5adbf8c506c1fd9811de".into()), Some("MSIO".into()), vec!["Everyone (S-1-1-0)".into()]);
        let bad = Facts { drivers: vec![listed.clone()], ..Default::default() };
        let hit = judge(&bad).into_iter().find(|x| x.id == "HF-DRV-KNOWN-BAD").expect("the finding");
        assert!(hit.severity == Severity::High && hit.evidence.contains("listed as vulnerable msio64.sys; SHA-256 a7261f13") && hit.evidence.ends_with("its device can be opened by Everyone (S-1-1-0))"), "{}", hit.evidence);
        assert!(escalations(&bad)[0].object.contains("this file is on the list of known vulnerable drivers"));
        listed.state = "stopped";
        assert_eq!(judge(&Facts { drivers: vec![listed], ..Default::default() }).into_iter().find(|x| x.id == "HF-DRV-KNOWN-BAD").unwrap().severity, Severity::Medium);
        let up: Vec<_> = escalations(&f).into_iter().map(|s| (s.who.join(","), s.via, s.object, s.when)).collect();
        assert_eq!(up, [
            ("BUILTIN\\Administrators (S-1-5-32-544)".to_string(), "a loaded driver hands programs direct access to hardware and memory", r"1 driver(s): MSIO (C:\WINDOWS\system32\drivers\MsIo64.sys; device not found by name or not open to this run, so who may open it is unknown)".to_string(), "at once"),
            ("BUILTIN\\Users".to_string(), "the driver file can be replaced", r"driver vendordrv: C:\Program Files\Vendor\v.sys".to_string(), "at the next restart"),
            ("PC\\ann".to_string(), "the driver file is missing and its folder is writable", r"driver HWiNFO_215: C:\Users\ann\AppData\Local\Temp\HWiNFO_x64_215.sys".to_string(), "when the driver is next started"),
        ]);
        let got: Vec<_> = judge(&f).into_iter().map(|x| (x.id, x.severity, x.evidence)).collect();
        assert_eq!(got, [
            ("HF-DRV-UNSIGNED", Severity::High, r"C:\Users\ann\AppData\Local\Temp\e.sys (running)".to_string()),
            ("HF-DRV-FILE-WRITABLE", Severity::High, r"C:\Program Files\Vendor\v.sys (writable by BUILTIN\Users)".to_string()),
            ("HF-DRV-ODD-PLACE", Severity::Medium, r"C:\Users\ann\AppData\Local\Temp\e.sys (running)".to_string()),
            ("HF-DRV-MISSING-FILE-PLANTABLE", Severity::Medium, r"HWiNFO_215 -> C:\Users\ann\AppData\Local\Temp\HWiNFO_x64_215.sys (folder writable by PC\ann; start: manual)".to_string()),
            ("HF-DRV-RAW-ACCESS", Severity::Medium, r"C:\WINDOWS\system32\drivers\MsIo64.sys (running; MICSYS IO driver, MICSYS Technology Co., LTd)".to_string()),
            ("HF-DRV-FILE-MISSING", Severity::Info, r"old -> C:\WINDOWS\system32\drivers\old.sys; HWiNFO_215 -> C:\Users\ann\AppData\Local\Temp\HWiNFO_x64_215.sys".to_string()),
        ]);
    }
}
