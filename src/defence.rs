//! Phase 2, first part: the antivirus and what it has been told to ignore. The facts come from
//! `win::defend`; the judgement is here and is tested on any machine.
//!
//! Five checks are shared with rcalink's `security_posture` and keep its rating and title
//! (docs/SECURITY_POSTURE.md): real-time protection, tamper protection, definition age, "has
//! exclusions", network protection. What HuntFacts adds is its own findings: each exclusion judged
//! on what it opens, protection switched off by policy, parts of real-time protection off, threats
//! set to "allow".

use crate::model::{Finding, Severity};

/// An antivirus product registered with Windows Security (client Windows only).
#[derive(Clone, Debug, Default)]
pub struct Product {
    pub name: String,
    pub is_defender: bool,
    /// The raw state number Windows Security holds.
    pub state: Option<u32>,
    pub enabled: Option<bool>,
    pub up_to_date: Option<bool>,
    pub exe: String,
}

/// A security product recognised by the name of its service.
#[derive(Clone, Debug, Default)]
pub struct Agent {
    pub service: &'static str,
    pub product: &'static str,
    /// "running", "stopped", "starting", "stopping", "paused", "unknown"
    pub state: &'static str,
    /// "boot", "system", "automatic", "manual", "disabled", "unknown"
    pub start: &'static str,
}

/// A setting that policy can override: the value in force and where it comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Setting {
    pub value: Option<u32>,
    /// "policy", "local", or "" when not set anywhere.
    pub source: &'static str,
}

impl Setting {
    pub fn is(&self, v: u32) -> bool {
        self.value == Some(v)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Defender {
    /// "running", "stopped", ... as in `Agent::state`.
    pub service: &'static str,
    pub service_start: &'static str,
    /// 1 = real-time protection switched off.
    pub realtime_off: Setting,
    pub behavior_off: Setting,
    pub download_scan_off: Setting,
    pub script_scan_off: Setting,
    /// The legacy "turn Defender off" switch (DisableAntiSpyware), in policy or locally.
    pub disabled: Setting,
    /// Two registry values that have to do with passive mode (Defender standing aside for
    /// another product), as found. They are reported, not judged: on GitHub's Server 2025 machine
    /// the ForceDefenderPassiveMode policy was 1 while Defender itself reported running mode
    /// "Normal" (the machine is not onboarded to Defender for Endpoint), so the value alone does
    /// not say Defender is passive.
    pub passive_value: Option<u32>,
    pub force_passive_policy: bool,
    /// The raw TamperProtection number; odd = on.
    pub tamper: Option<u32>,
    pub signature_version: Option<String>,
    pub engine_version: Option<String>,
    /// Seconds since 1970 of the definitions in use.
    pub signature_time: Option<u64>,
    /// 0 = cloud protection off, 1 basic, 2 advanced.
    pub cloud: Setting,
    pub sample_submission: Setting,
    /// 0 off, 1 block, 2 audit.
    pub network_protection: Setting,
    pub pua: Setting,
    pub controlled_folders: Setting,
    /// Defender for Endpoint: the sensor is onboarded.
    pub endpoint_onboarded: bool,
}

impl Defender {
    pub fn tamper_on(&self) -> Option<bool> {
        self.tamper.map(|t| t & 1 == 1)
    }

    /// Real-time protection as far as the configuration says: the service runs and nothing
    /// switches it off. Passive mode cannot be told from the registry (see `passive_value`), so a
    /// Defender that stands aside for another product can show as on here.
    pub fn realtime_on(&self) -> bool {
        self.service == "running" && !self.realtime_off.is(1) && !self.disabled.is(1)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Exclusion {
    /// "path", "extension", "process", "ip", "asr" (attack surface reduction), "cfa-app"
    /// (allowed through controlled folder access)
    pub kind: &'static str,
    pub value: String,
    /// "local", "policy" or "mdm"
    pub source: &'static str,
    /// For a path that names one place: is it there. None when not checked (wildcards, variables).
    pub exists: Option<bool>,
    /// Who below administrator level can write there (names), when it exists.
    pub writers: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct AsrRule {
    pub id: String,
    /// 0 off, 1 block, 2 audit, 6 warn
    pub action: u32,
    pub source: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct ThreatAction {
    pub threat: String,
    pub action: u32,
}

#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub products: Vec<Product>,
    pub agents: Vec<Agent>,
    /// None when Defender is not on the machine.
    pub defender: Option<Defender>,
    /// None when the lists could not be read (they need administrator).
    pub exclusions: Option<Vec<Exclusion>>,
    pub asr: Vec<AsrRule>,
    pub threats: Vec<ThreatAction>,
}

/// Microsoft's names for the attack surface reduction rules, by GUID (Microsoft Learn, "ASR rules
/// overview", read 2026-12-07). A GUID not listed here is reported without a name.
pub fn asr_name(id: &str) -> Option<&'static str> {
    Some(match id.to_ascii_lowercase().as_str() {
        "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84" => "Block Office applications from injecting code into other processes",
        "26190899-1602-49e8-8b27-eb1d0a1ce869" => "Block Office communication application from creating child processes",
        "d1e49aac-8f56-4280-b9ba-993a6d77406c" => "Block process creations originating from PSExec and WMI commands",
        "33ddedf1-c6e0-47cb-833e-de6133960387" => "Block rebooting machine in Safe Mode",
        "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4" => "Block untrusted and unsigned processes that run from USB",
        "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb" => "Block use of copied or impersonated system tools",
        "a8f5898e-1dc8-49a9-9878-85004b8a61e6" => "Block Webshell creation for Servers",
        "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b" => "Block Win32 API calls from Office macros",
        "c1db55ab-c21a-4637-bb3f-a12568109d35" => "Use advanced protection against ransomware",
        "e6db77e5-3df2-4cf1-b95a-636979351e5b" => "Block persistence through WMI event subscription",
        "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2" => "Block credential stealing from the Windows local security authority subsystem",
        "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c" => "Block Adobe Reader from creating child processes",
        "d4f940ab-401b-4efc-aadc-ad5f3c50688a" => "Block all Office applications from creating child processes",
        "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550" => "Block executable content from email client and webmail",
        "01443614-cd74-433a-b99e-2ecdc07bfc25" => "Block executable files from running unless they meet a prevalence, age, or trusted list criterion",
        "5beb7efe-fd9a-4556-801d-275e5ffc04cc" => "Block execution of potentially obfuscated scripts",
        "d3e037e1-3eb8-44c8-a917-57927947596d" => "Block JavaScript or VBScript from launching downloaded executable content",
        "3b576869-a4ec-4529-8536-b80a7769e899" => "Block Office applications from creating executable content",
        _ => return None,
    })
}

pub fn asr_action(a: u32) -> &'static str {
    match a {
        0 => "off",
        1 => "block",
        2 => "audit",
        6 => "warn",
        _ => "unknown",
    }
}

pub fn threat_action(a: u32) -> &'static str {
    match a {
        1 => "clean",
        2 => "quarantine",
        3 => "remove",
        6 => "allow",
        8 => "user defined",
        9 => "no action",
        10 => "block",
        _ => "unknown",
    }
}

/// File types that are programs or scripts: excluding one means none of them is ever scanned.
const RUNNABLE: &[&str] = &["exe", "dll", "sys", "scr", "com", "msi", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk", "jar", "py", "cpl", "ocx"];

/// Programs that exist to run other code: excluding one excludes whatever it is told to run.
const RUNNERS: &[&str] = &[
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msbuild.exe", "installutil.exe", "python.exe", "pythonw.exe", "node.exe", "java.exe",
    "javaw.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe", "msiexec.exe", "bash.exe", "wsl.exe",
];

/// What makes an exclusion dangerous, in plain words; empty when nothing does. `serious` reasons
/// make the finding High.
pub fn reasons(e: &Exclusion) -> Vec<(&'static str, bool)> {
    let mut out = Vec::new();
    let v = e.value.trim().trim_matches('"').to_lowercase().replace('/', "\\");
    match e.kind {
        "extension" => {
            let ext = v.trim_start_matches('*').trim_start_matches('.');
            if ext.is_empty() || ext == "*" {
                out.push(("every file type", true));
            } else if RUNNABLE.contains(&ext) {
                out.push(("a file type that is a program or script", true));
            }
        }
        "ip" => {}
        _ => {
            let path = v.trim_end_matches('\\');
            let name = path.rsplit('\\').next().unwrap_or("");
            let parts: Vec<&str> = path.split('\\').collect();
            let drive_only = parts.len() == 1 && parts[0].len() == 2 && parts[0].ends_with(':');
            if e.kind == "process" {
                if !path.contains('\\') {
                    out.push(("named without a folder: any program of that name, wherever it is", false));
                }
                if RUNNERS.contains(&name) {
                    out.push(("a program that runs other code: whatever it is told to run goes unscanned", true));
                }
            }
            if drive_only || (parts.len() == 2 && parts[0].len() == 2 && parts[1] == "*") {
                out.push(("a whole drive", true));
            } else if path.contains('*') || path.contains('?') {
                out.push(("a wildcard", false));
            }
            let is = |suffix: &str| path.len() > 2 && &path[2..] == suffix;
            if e.kind != "process" || path.contains('\\') {
                if is("\\users") || (parts.len() == 3 && parts[1] == "users" && parts[2] != "public") {
                    out.push(("a whole user profile", true));
                }
                if path.contains("\\users\\public") {
                    out.push(("the Public folder, which every user can write to", true));
                }
                if path.contains("\\temp") || path.contains("%temp%") || path.contains("%tmp%") {
                    out.push(("a temporary folder", true));
                }
                if path.contains("\\downloads") {
                    out.push(("a downloads folder", true));
                }
                if path.contains("\\appdata") || path.contains("%appdata%") || path.contains("%localappdata%") {
                    out.push(("inside a user's AppData, which that user can write to", true));
                }
                if is("\\programdata") || path == "%programdata%" || path == "%allusersprofile%" {
                    out.push(("all of ProgramData, where every user can create files", true));
                }
                if is("\\windows") || is("\\windows\\system32") || path == "%windir%" || path == "%systemroot%" {
                    out.push(("the Windows folder itself", true));
                }
            }
        }
    }
    if !e.writers.is_empty() {
        out.push(("it can be written to without administrator rights", true));
    }
    out
}

fn finding(id: &'static str, severity: Severity, title: &str, evidence: String, why: &'static str, fix: &'static str, attack: &'static str, shared: &'static str) -> Finding {
    Finding { id, severity, title: title.into(), evidence, why, fix, attack, section: "defences", shared }
}

fn show(e: &Exclusion) -> String {
    format!("{} {}{}", e.kind, e.value, if e.source == "local" { String::new() } else { format!(" ({})", e.source) })
}

/// `now` is seconds since 1970.
pub fn judge(f: &Facts, now: u64) -> Vec<Finding> {
    let mut out = Vec::new();
    let other_registered: Vec<&str> = f.products.iter().filter(|p| !p.is_defender).map(|p| p.name.as_str()).collect();
    // Defender for Endpoint's sensor and Sysmon watch; they do not stand in for an antivirus.
    let running: Vec<&str> = f.agents.iter().filter(|a| a.state == "running" && !matches!(a.service, "WinDefend" | "Sense" | "Sysmon" | "Sysmon64")).map(|a| a.product).collect();

    if let Some(d) = &f.defender {
        // --- shared with security_posture: same rating, same title ---
        if !d.realtime_on() && other_registered.is_empty() {
            let mut why_off = Vec::new();
            if d.service != "running" {
                why_off.push(format!("the Defender service is {}", d.service));
            }
            if d.realtime_off.is(1) {
                why_off.push(format!("real-time monitoring is switched off ({})", d.realtime_off.source));
            }
            if d.disabled.is(1) {
                why_off.push(format!("Defender is switched off ({})", d.disabled.source));
            }
            let mut evidence = format!("{}; no other antivirus registered", why_off.join("; "));
            if !running.is_empty() {
                evidence.push_str(&format!("; security products seen running: {}", running.join(", ")));
            }
            out.push(finding(
                "HF-DEF-REALTIME-OFF",
                Severity::High,
                "Real-time virus protection is off",
                evidence,
                "Nothing checks files as they arrive or programs as they start, so known malware runs unhindered.",
                "Turn real-time protection on in Windows Security.",
                "T1562.001",
                "defender_realtime",
            ));
        }
        if d.tamper_on() == Some(false) {
            out.push(finding(
                "HF-DEF-TAMPER-OFF",
                Severity::Medium,
                "Defender tamper protection is off",
                format!("TamperProtection={}", d.tamper.unwrap_or(0)),
                "Without it a program running as administrator can switch protection off or add exclusions with one command.",
                "Turn on Tamper Protection in Windows Security > Virus & threat protection settings.",
                "T1562.001",
                "defender_tamper_protection",
            ));
        }
        if let Some(t) = d.signature_time {
            let days = now.saturating_sub(t) / 86_400;
            if days > 7 {
                out.push(finding(
                    "HF-DEF-SIGNATURES-OLD",
                    Severity::Medium,
                    "Virus definitions are old",
                    format!("{days} days old{}", d.signature_version.as_ref().map_or(String::new(), |v| format!(" (version {v})"))),
                    "Malware newer than the definitions is not recognised.",
                    "Run Windows Update or Update-MpSignature.",
                    "",
                    "defender_signatures",
                ));
            }
        }
        if !d.network_protection.is(1) {
            out.push(finding(
                "HF-DEF-NETWORK-PROTECTION-OFF",
                Severity::Low,
                "Defender network protection is off",
                format!("EnableNetworkProtection={}", d.network_protection.value.map_or("not set".into(), |v| v.to_string())),
                "Connections from any program to known malicious addresses are not blocked.",
                "Set-MpPreference -EnableNetworkProtection Enabled",
                "",
                "defender_network_protection",
            ));
        }

        // --- HuntFacts' own ---
        if other_registered.is_empty() && (d.disabled.is(1) && d.disabled.source == "policy" || d.realtime_off.is(1) && d.realtime_off.source == "policy" || d.service_start == "disabled") {
            let mut how = Vec::new();
            if d.disabled.is(1) && d.disabled.source == "policy" {
                how.push("policy value DisableAntiSpyware=1");
            }
            if d.realtime_off.is(1) && d.realtime_off.source == "policy" {
                how.push("policy value DisableRealtimeMonitoring=1");
            }
            if d.service_start == "disabled" {
                how.push("the Defender service is set to disabled");
            }
            out.push(finding(
                "HF-DEF-OFF-BY-POLICY",
                Severity::High,
                "Defender is switched off by a setting that survives restarts, and no other antivirus is registered",
                how.join("; "),
                "This is the way to keep protection off for good. Where nobody in IT set it, it is what an intruder with administrator rights does first.",
                "Find out who set it (Group Policy, a script, by hand in the registry) and remove it unless another antivirus is meant to be here.",
                "T1562.001",
                "",
            ));
        }
        if d.realtime_on() {
            let parts: Vec<&str> = [(d.behavior_off, "behaviour monitoring"), (d.download_scan_off, "scanning of downloads and attachments"), (d.script_scan_off, "script scanning")]
                .iter()
                .filter(|(s, _)| s.is(1))
                .map(|(_, n)| *n)
                .collect();
            if !parts.is_empty() {
                out.push(finding(
                    "HF-DEF-PART-OFF",
                    Severity::Medium,
                    "Parts of Defender's real-time protection are switched off",
                    parts.join("; "),
                    "Real-time protection shows as on while a part of it does nothing: fileless and script-borne attacks pass the parts that are off.",
                    "Turn them back on (Set-MpPreference -DisableBehaviorMonitoring, -DisableIOAVProtection, -DisableScriptScanning to $false).",
                    "T1562.001",
                    "",
                ));
            }
        }
        if d.cloud.is(0) {
            out.push(finding(
                "HF-DEF-CLOUD-OFF",
                Severity::Low,
                "Defender cloud-delivered protection is off",
                format!("SpynetReporting=0 ({})", d.cloud.source),
                "New malware is recognised hours or days later, when definitions arrive, instead of within seconds.",
                "Turn on cloud-delivered protection in Windows Security.",
                "",
                "",
            ));
        }
    }

    if let Some(ex) = &f.exclusions {
        let scanned_less: Vec<&Exclusion> = ex.iter().filter(|e| matches!(e.kind, "path" | "process" | "extension")).collect();
        if !scanned_less.is_empty() {
            out.push(finding(
                "HF-DEF-EXCLUSIONS",
                Severity::Medium,
                "Defender has exclusions: nothing in them is scanned",
                scanned_less.iter().map(|e| e.value.as_str()).collect::<Vec<_>>().join("; "),
                "An excluded folder, file type or program is a place where malware is not looked for. Attackers look for exclusions, and add their own.",
                "Remove exclusions that are not needed; never exclude Downloads, Temp or a whole drive.",
                "T1562.001",
                "defender_exclusions",
            ));
        }
        let mut risky: Vec<(String, bool)> = Vec::new();
        for e in ex {
            let r = reasons(e);
            if !r.is_empty() {
                let who = if e.writers.is_empty() { String::new() } else { format!(" (writable by {})", e.writers.join(", ")) };
                risky.push((format!("{} [{}]{who}", show(e), r.iter().map(|(t, _)| *t).collect::<Vec<_>>().join("; ")), r.iter().any(|(_, serious)| *serious)));
            }
        }
        if !risky.is_empty() {
            out.push(finding(
                "HF-DEF-EXCLUSION-RISKY",
                if risky.iter().any(|(_, s)| *s) { Severity::High } else { Severity::Medium },
                "Defender exclusion(s) that give malware a place to run unseen",
                risky.into_iter().map(|(t, _)| t).collect::<Vec<_>>().join(" | "),
                "Each of these is somewhere a user without administrator rights (or a program running as one) can put a file, or a kind of file that is itself a program. What is put there is never scanned.",
                "Remove them, or narrow each to the one file or folder that needs it, in a place only administrators can write to.",
                "T1562.001",
                "",
            ));
        }
    }

    let allowed: Vec<String> = f.threats.iter().filter(|t| matches!(t.action, 6 | 9)).map(|t| format!("threat {} = {}", t.threat, threat_action(t.action))).collect();
    if !allowed.is_empty() {
        out.push(finding(
            "HF-DEF-THREAT-ALLOWED",
            Severity::High,
            "Defender is told to leave specific threats alone",
            allowed.join("; "),
            "Something Defender recognises as malicious has been marked to be allowed. A user may have done it for a tool they wanted; an intruder does it for theirs.",
            "Look each threat up (Get-MpThreatCatalog -ThreatID) and remove the entry unless it is known and wanted (Remove-MpPreference -ThreatIDDefaultAction_Ids).",
            "T1562.001",
            "",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_796_593_205;

    fn set(v: u32, source: &'static str) -> Setting {
        Setting { value: Some(v), source }
    }

    fn healthy() -> Facts {
        Facts {
            products: vec![Product { name: "Windows Defender".into(), is_defender: true, state: Some(0x61100), enabled: Some(true), up_to_date: Some(true), exe: "windowsdefender://".into() }],
            agents: vec![Agent { service: "WinDefend", product: "Microsoft Defender Antivirus", state: "running", start: "automatic" }],
            defender: Some(Defender { service: "running", service_start: "automatic", tamper: Some(5), signature_time: Some(NOW - 86_400), network_protection: set(1, "local"), cloud: set(2, "local"), ..Default::default() }),
            exclusions: Some(vec![]),
            ..Default::default()
        }
    }

    fn ids(f: &Facts) -> Vec<&'static str> {
        let mut v: Vec<_> = judge(f, NOW).into_iter().map(|x| x.id).collect();
        v.sort_unstable();
        v
    }

    fn ex(kind: &'static str, value: &str) -> Exclusion {
        Exclusion { kind, value: value.into(), source: "local", ..Default::default() }
    }

    #[test]
    fn a_healthy_pc_has_no_findings() {
        assert_eq!(ids(&healthy()), Vec::<&str>::new());
        // No Defender on the machine at all: nothing to say about Defender, and no panic.
        assert_eq!(ids(&Facts::default()), Vec::<&str>::new());
    }

    #[test]
    fn shared_checks_keep_the_shared_rating() {
        let mut f = healthy();
        let d = f.defender.as_mut().unwrap();
        d.realtime_off = set(1, "local");
        d.tamper = Some(4);
        d.signature_time = Some(NOW - 9 * 86_400);
        d.signature_version = Some("1.2.3.4".into());
        d.network_protection = Setting::default();
        f.exclusions = Some(vec![ex("path", r"D:\build"), ex("extension", "obj"), ex("ip", "10.1.2.3")]);
        let got = judge(&f, NOW);
        let by = |id: &str| got.iter().find(|x| x.id == id).unwrap_or_else(|| panic!("{id} missing: {got:?}"));
        let r = by("HF-DEF-REALTIME-OFF");
        assert_eq!((r.severity, r.title.as_str(), r.shared, r.evidence.as_str()), (Severity::High, "Real-time virus protection is off", "defender_realtime", "real-time monitoring is switched off (local); no other antivirus registered"));
        let t = by("HF-DEF-TAMPER-OFF");
        assert_eq!((t.severity, t.title.as_str(), t.shared), (Severity::Medium, "Defender tamper protection is off", "defender_tamper_protection"));
        let s = by("HF-DEF-SIGNATURES-OLD");
        assert_eq!((s.severity, s.title.as_str(), s.shared, s.evidence.as_str()), (Severity::Medium, "Virus definitions are old", "defender_signatures", "9 days old (version 1.2.3.4)"));
        let n = by("HF-DEF-NETWORK-PROTECTION-OFF");
        assert_eq!((n.severity, n.title.as_str(), n.shared, n.evidence.as_str()), (Severity::Low, "Defender network protection is off", "defender_network_protection", "EnableNetworkProtection=not set"));
        let e = by("HF-DEF-EXCLUSIONS");
        assert_eq!((e.severity, e.title.as_str(), e.shared, e.evidence.as_str()), (Severity::Medium, "Defender has exclusions: nothing in them is scanned", "defender_exclusions", r"D:\build; obj"));
        // Plain exclusions, none of them dangerous in itself: no second finding.
        assert_eq!(got.len(), 5, "{got:?}");

        // 7 days is still fine, as there; audit mode (2) is not "on", as there.
        let mut f = healthy();
        f.defender.as_mut().unwrap().signature_time = Some(NOW - 7 * 86_400 - 3600);
        f.defender.as_mut().unwrap().network_protection = set(2, "policy");
        assert_eq!(ids(&f), ["HF-DEF-NETWORK-PROTECTION-OFF"]);
    }

    #[test]
    fn another_antivirus_explains_defender_being_off() {
        let mut f = healthy();
        let d = f.defender.as_mut().unwrap();
        (d.service, d.disabled, d.tamper) = ("stopped", set(1, "policy"), None);
        d.network_protection = set(1, "local");
        f.products.push(Product { name: "Other AV".into(), enabled: Some(true), ..Default::default() });
        assert_eq!(ids(&f), Vec::<&str>::new());
        // The same box with nothing else registered: off, and off for good.
        f.products.pop();
        f.agents.push(Agent { service: "CSFalconService", product: "CrowdStrike Falcon", state: "running", start: "automatic" });
        let got = judge(&f, NOW);
        assert_eq!(got.iter().map(|x| x.id).collect::<Vec<_>>(), ["HF-DEF-REALTIME-OFF", "HF-DEF-OFF-BY-POLICY"]);
        assert!(got[0].evidence.starts_with("the Defender service is stopped; Defender is switched off (policy); no other"), "{}", got[0].evidence);
        assert!(got[0].evidence.ends_with("no other antivirus registered; security products seen running: CrowdStrike Falcon"), "{}", got[0].evidence);
        assert_eq!(got[1].evidence, "policy value DisableAntiSpyware=1");
    }

    #[test]
    fn each_exclusion_is_judged_on_what_it_opens() {
        let why = |kind: &'static str, value: &str| reasons(&ex(kind, value)).into_iter().map(|(t, _)| t).collect::<Vec<_>>().join("; ");
        assert_eq!(why("path", r"C:\"), "a whole drive");
        assert_eq!(why("path", "D:"), "a whole drive");
        assert_eq!(why("path", r"C:\*"), "a whole drive");
        assert_eq!(why("path", r"C:\Users\ann"), "a whole user profile");
        assert_eq!(why("path", r"C:\Users\ann\Downloads\tools"), "a downloads folder");
        assert_eq!(why("path", r"C:\Users\ann\AppData\Local\Temp"), "a temporary folder; inside a user's AppData, which that user can write to");
        assert_eq!(why("path", r"C:\Windows\Temp"), "a temporary folder");
        assert_eq!(why("path", r"C:\Users\Public\x"), "the Public folder, which every user can write to");
        assert_eq!(why("path", r"C:\ProgramData"), "all of ProgramData, where every user can create files");
        assert_eq!(why("path", r"C:\ProgramData\Vendor\db"), "");
        assert_eq!(why("path", r"C:\Program Files\Vendor"), "");
        assert_eq!(why("path", r"D:\data\*\cache"), "a wildcard");
        assert_eq!(why("path", r"C:\Windows\"), "the Windows folder itself");
        assert_eq!(why("extension", ".EXE"), "a file type that is a program or script");
        assert_eq!(why("extension", "ps1"), "a file type that is a program or script");
        assert_eq!(why("extension", "*"), "every file type");
        assert_eq!(why("extension", "mdf"), "");
        assert_eq!(why("process", "powershell.exe"), "named without a folder: any program of that name, wherever it is; a program that runs other code: whatever it is told to run goes unscanned");
        assert_eq!(why("process", r"C:\Program Files\Vendor\agent.exe"), "");
        assert_eq!(why("process", "backup.exe"), "named without a folder: any program of that name, wherever it is");
        assert_eq!(why("ip", "10.1.2.3"), "");

        let mut f = healthy();
        let mut open = ex("path", r"D:\build");
        (open.exists, open.writers) = (Some(true), vec!["BUILTIN\\Users".into()]);
        f.exclusions = Some(vec![open, ex("process", "backup.exe"), ex("asr", r"C:\Users\ann\Downloads\x.exe")]);
        let got = judge(&f, NOW);
        let r = got.iter().find(|x| x.id == "HF-DEF-EXCLUSION-RISKY").unwrap();
        assert_eq!(r.severity, Severity::High);
        assert_eq!(
            r.evidence,
            "path D:\\build [it can be written to without administrator rights] (writable by BUILTIN\\Users) | process backup.exe [named without a folder: any program of that name, wherever it is] | asr C:\\Users\\ann\\Downloads\\x.exe [a downloads folder]"
        );
        // Only a mild reason: Medium. And the plain "has exclusions" finding does not count the ASR one.
        f.exclusions = Some(vec![ex("process", "backup.exe"), ex("asr", r"C:\tools\x.exe")]);
        let got = judge(&f, NOW);
        assert_eq!(got.iter().map(|x| (x.id, x.severity, x.evidence.as_str())).collect::<Vec<_>>()[0], ("HF-DEF-EXCLUSIONS", Severity::Medium, "backup.exe"));
        assert_eq!(got[1].severity, Severity::Medium);
        // Lists that could not be read: no finding claims there are none.
        f.exclusions = None;
        assert_eq!(ids(&f), Vec::<&str>::new());
    }

    #[test]
    fn parts_off_cloud_off_and_allowed_threats() {
        let mut f = healthy();
        let d = f.defender.as_mut().unwrap();
        (d.behavior_off, d.script_scan_off, d.cloud) = (set(1, "local"), set(1, "policy"), set(0, "policy"));
        f.threats = vec![ThreatAction { threat: "2147519003".into(), action: 6 }, ThreatAction { threat: "5".into(), action: 2 }];
        let got = judge(&f, NOW);
        assert_eq!(got.iter().map(|x| (x.id, x.severity, x.evidence.as_str())).collect::<Vec<_>>(), [
            ("HF-DEF-PART-OFF", Severity::Medium, "behaviour monitoring; script scanning"),
            ("HF-DEF-CLOUD-OFF", Severity::Low, "SpynetReporting=0 (policy)"),
            ("HF-DEF-THREAT-ALLOWED", Severity::High, "threat 2147519003 = allow"),
        ]);
        assert_eq!((asr_name("D4F940AB-401B-4EFC-AADC-AD5F3C50688A"), asr_name("x"), asr_action(6)), (Some("Block all Office applications from creating child processes"), None, "warn"));
    }
}
