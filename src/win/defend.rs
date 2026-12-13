//! Phase 2 facts from Windows: registered antivirus products, security products recognised by
//! their service, Microsoft Defender's state, and everything Defender has been told to ignore.
//! All of it is read from the registry and the service manager; nothing is asked of Defender
//! itself and nothing is changed.
//!
//! The registry holds what was configured, in two places: Defender's own key (set in Windows
//! Security or with Set-MpPreference) and the policy key (Group Policy). Policy wins, so a setting
//! is reported with the place it came from.

use std::path::Path;

use super::reg::{Key, Root, Value, View};
use super::{acl, ident, svc};
use crate::defence::{Agent, AsrRule, Defender, Exclusion, Facts, Product, Setting, ThreatAction};
use crate::perm;

const LOCAL: &str = r"SOFTWARE\Microsoft\Windows Defender";
const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";

/// Security products by the name of their Windows service. A product not listed here is not
/// seen by this check; Windows Security's own list (`Product`) does not depend on it.
const KNOWN: &[(&str, &str)] = &[
    ("WinDefend", "Microsoft Defender Antivirus"),
    ("Sense", "Microsoft Defender for Endpoint"),
    ("CSFalconService", "CrowdStrike Falcon"),
    ("SentinelAgent", "SentinelOne"),
    ("CylanceSvc", "Cylance"),
    ("CbDefense", "Carbon Black Cloud"),
    ("Sophos Endpoint Defense Service", "Sophos"),
    ("SAVService", "Sophos Anti-Virus"),
    ("ekrn", "ESET"),
    ("McShield", "McAfee / Trellix"),
    ("mfemms", "Trellix Endpoint Security"),
    ("SepMasterService", "Symantec Endpoint Protection"),
    ("ds_agent", "Trend Micro Deep Security"),
    ("ntrtscan", "Trend Micro Apex One"),
    ("xagt", "Trellix (FireEye) Endpoint Agent"),
    ("cyserver", "Palo Alto Cortex XDR"),
    ("ElasticEndpoint", "Elastic Defend"),
    ("MBAMService", "Malwarebytes"),
    ("EPSecurityService", "Bitdefender Endpoint Security"),
    ("VSSERV", "Bitdefender"),
    ("WRSVC", "Webroot"),
    ("HuntressAgent", "Huntress"),
    ("avast! Antivirus", "Avast"),
    ("AVG Antivirus", "AVG"),
    ("WazuhSvc", "Wazuh agent"),
    ("osqueryd", "osquery"),
    ("Sysmon64", "Sysmon"),
    ("Sysmon", "Sysmon"),
];

fn open(path: &str, errors: &mut Vec<String>) -> Option<Key> {
    match Key::open(Root::Machine, path, View::Native64) {
        Ok(k) => k,
        Err(e) => {
            errors.push(e);
            None
        }
    }
}

/// A number stored as a number, or as text (policy values are often text).
pub fn number(v: &Value) -> Option<u32> {
    match v {
        Value::Dword(n) => Some(*n),
        Value::Qword(n) => u32::try_from(*n).ok(),
        Value::Str(s) | Value::Expand(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn read_number(base: &str, sub: &str, name: &str) -> Option<u32> {
    let path = if sub.is_empty() { base.to_string() } else { format!("{base}\\{sub}") };
    Key::open(Root::Machine, &path, View::Native64).ok().flatten()?.value(name).ok().flatten().as_ref().and_then(number)
}

/// The value in force: the policy key's if it has one, else Defender's own.
fn setting(sub: &str, name: &str) -> Setting {
    if let Some(v) = read_number(POLICY, sub, name) {
        return Setting { value: Some(v), source: "policy" };
    }
    match read_number(LOCAL, sub, name) {
        Some(v) => Setting { value: Some(v), source: "local" },
        None => Setting::default(),
    }
}

fn products(errors: &mut Vec<String>) -> Vec<Product> {
    let base = r"SOFTWARE\Microsoft\Security Center\Provider\Av";
    let mut out = Vec::new();
    // Not there on Windows Server, which has no Windows Security centre: no products, no error.
    let Some(root) = open(base, errors) else { return out };
    for id in root.subkeys().unwrap_or_default() {
        let Some(k) = open(&format!("{base}\\{id}"), errors) else { continue };
        let name = k.string("DISPLAYNAME").unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let state = k.dword("STATE");
        out.push(Product {
            is_defender: name.to_lowercase().contains("defender"),
            // Windows Security's state number: the fourth hex digit from the right is 1 when the
            // product is on; the second is 0 when its definitions are current.
            enabled: state.map(|s| (s >> 12) & 0xF == 1),
            up_to_date: state.map(|s| (s >> 4) & 0xF == 0),
            state,
            exe: k.string("PRODUCTEXE").unwrap_or_default(),
            name,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn agents() -> Vec<Agent> {
    KNOWN.iter().filter_map(|&(service, product)| svc::start(service).map(|start| Agent { service, product, state: svc::state(service), start })).collect()
}

fn defender(errors: &mut Vec<String>) -> Option<Defender> {
    let key = open(LOCAL, errors);
    let start = svc::start("WinDefend");
    if key.is_none() && start.is_none() {
        return None;
    }
    let sig = open(&format!(r"{LOCAL}\Signature Updates"), errors);
    let signature_time = sig.as_ref().and_then(|k| k.value("AVSignatureApplied").ok().flatten()).and_then(|v| match v {
        // A Windows file time, stored as eight bytes.
        Value::Binary(b) if b.len() == 8 => ident::filetime_to_unix(i64::from_le_bytes(b.try_into().unwrap())),
        Value::Qword(q) => ident::filetime_to_unix(q as i64),
        _ => None,
    });
    Some(Defender {
        service: svc::state("WinDefend"),
        service_start: start.unwrap_or("not installed"),
        realtime_off: setting("Real-Time Protection", "DisableRealtimeMonitoring"),
        behavior_off: setting("Real-Time Protection", "DisableBehaviorMonitoring"),
        download_scan_off: setting("Real-Time Protection", "DisableIOAVProtection"),
        script_scan_off: setting("Real-Time Protection", "DisableScriptScanning"),
        disabled: setting("", "DisableAntiSpyware"),
        passive_value: read_number(LOCAL, "", "PassiveMode"),
        force_passive_policy: read_number(r"SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection", "", "ForceDefenderPassiveMode") == Some(1),
        tamper: read_number(LOCAL, "Features", "TamperProtection"),
        signature_version: sig.as_ref().and_then(|k| k.string("AVSignatureVersion")),
        engine_version: sig.as_ref().and_then(|k| k.string("EngineVersion")),
        signature_time,
        cloud: setting("Spynet", "SpynetReporting"),
        sample_submission: setting("Spynet", "SubmitSamplesConsent"),
        network_protection: setting(r"Windows Defender Exploit Guard\Network Protection", "EnableNetworkProtection"),
        pua: setting("", "PUAProtection"),
        controlled_folders: setting(r"Windows Defender Exploit Guard\Controlled Folder Access", "EnableControlledFolderAccess"),
        endpoint_onboarded: read_number(r"SOFTWARE\Microsoft\Windows Advanced Threat Protection", "Status", "OnboardingState") == Some(1),
    })
}

/// Names of the values under a key. Ok(empty) when the key is not there; Err when it cannot be read.
fn names(path: &str) -> Result<Vec<(String, Value)>, String> {
    match Key::open(Root::Machine, path, View::Native64)? {
        Some(k) => k.values().map(|v| v.into_iter().filter(|(n, _)| !n.is_empty()).collect()),
        None => Ok(Vec::new()),
    }
}

/// Fills in whether the place is there and who below administrator level can write to it, for an
/// entry that names one place on a local drive. Wildcards, variables and network paths are left
/// unchecked: reading a share would put traffic on the network.
fn look(e: &mut Exclusion) {
    let v = e.value.trim().trim_matches('"');
    let b = v.as_bytes();
    let local_path = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/');
    if !local_path || v.contains(['*', '?', '%']) {
        return;
    }
    let p = Path::new(v);
    e.exists = Some(p.exists());
    if e.exists == Some(true) {
        if let Ok(sec) = acl::read(p) {
            e.writers = perm::putters(&sec).into_iter().map(|w| acl::display(&w.sid)).collect();
        }
    }
}

fn exclusions(errors: &mut Vec<String>) -> Option<Vec<Exclusion>> {
    let mut out: Vec<Exclusion> = Vec::new();
    let mut read_any = false;
    let mut denied = false;
    let lists = [("Paths", "path"), ("Extensions", "extension"), ("Processes", "process"), ("IpAddresses", "ip")];
    for (base, source) in [(LOCAL, "local"), (POLICY, "policy")] {
        let mut from = |path: String, kind: &'static str, out: &mut Vec<Exclusion>| match names(&path) {
            Ok(v) => {
                read_any = true;
                out.extend(v.into_iter().map(|(value, _)| Exclusion { kind, value, source, ..Default::default() }));
            }
            Err(e) => {
                denied = true;
                // "Access is denied" comes once per list without administrator rights: said once, below.
                if !e.contains("os error 5") {
                    errors.push(format!("Defender exclusions ({source}): {e}"));
                }
            }
        };
        for (sub, kind) in lists {
            from(format!(r"{base}\Exclusions\{sub}"), kind, &mut out);
        }
        from(format!(r"{base}\Windows Defender Exploit Guard\ASR\ASROnlyExclusions"), "asr", &mut out);
        from(format!(r"{base}\Windows Defender Exploit Guard\Controlled Folder Access\AllowedApplications"), "cfa-app", &mut out);
    }
    // Set through device management (Intune): one value per list, entries separated by "|".
    if let Ok(Some(k)) = Key::open(Root::Machine, &format!(r"{LOCAL}\Policy Manager"), View::Native64) {
        for (name, kind) in [("ExcludedPaths", "path"), ("ExcludedExtensions", "extension"), ("ExcludedProcesses", "process")] {
            if let Some(list) = k.string(name) {
                out.extend(list.split('|').map(str::trim).filter(|s| !s.is_empty()).map(|v| Exclusion { kind, value: v.to_string(), source: "mdm", ..Default::default() }));
            }
        }
    }
    if denied {
        errors.push("Defender exclusions: access denied to some or all of the lists (reading them needs administrator, and device management can hide them even then); the EXCLUSION lines, if any, are not the whole list".into());
    }
    if !read_any {
        return None;
    }
    for e in out.iter_mut().filter(|e| matches!(e.kind, "path" | "process" | "asr" | "cfa-app")) {
        look(e);
    }
    out.sort_by(|a, b| (a.kind, a.value.to_lowercase(), a.source).cmp(&(b.kind, b.value.to_lowercase(), b.source)));
    out.dedup_by(|a, b| a.kind == b.kind && a.source == b.source && a.value.eq_ignore_ascii_case(&b.value));
    Some(out)
}

fn asr(errors: &mut Vec<String>) -> Vec<AsrRule> {
    let mut out = Vec::new();
    for (base, source) in [(LOCAL, "local"), (POLICY, "policy")] {
        match names(&format!(r"{base}\Windows Defender Exploit Guard\ASR\Rules")) {
            Ok(v) => out.extend(v.iter().filter_map(|(id, val)| number(val).map(|action| AsrRule { id: id.to_lowercase(), action, source }))),
            Err(e) => errors.push(format!("attack surface reduction rules ({source}): {e}")),
        }
    }
    out.sort_by(|a, b| (&a.id, a.source).cmp(&(&b.id, b.source)));
    out
}

fn threats(errors: &mut Vec<String>) -> Vec<ThreatAction> {
    let mut out = Vec::new();
    for (path, source) in [(format!(r"{LOCAL}\Threats\ThreatIDDefaultAction"), "local"), (format!(r"{POLICY}\Threats\ThreatIdDefaultAction"), "policy")] {
        match names(&path) {
            Ok(v) => out.extend(v.iter().filter_map(|(id, val)| number(val).map(|action| ThreatAction { threat: id.clone(), action }))),
            Err(e) => errors.push(format!("threat default actions ({source}): {e}")),
        }
    }
    out.sort_by(|a, b| a.threat.cmp(&b.threat));
    out
}

pub fn collect(errors: &mut Vec<String>) -> Facts {
    Facts { products: products(errors), agents: agents(), defender: defender(errors), exclusions: exclusions(errors), asr: asr(errors), threats: threats(errors) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine() {
        let mut errors = Vec::new();
        let f = collect(&mut errors);
        // Whatever the machine has, the parts agree with each other.
        {
            let d = f.defender.as_ref().expect("Defender's settings");
            assert!(f.agents.iter().any(|a| a.service == "WinDefend") == (d.service_start != "not installed"), "{f:?}");
            assert!(d.signature_time.is_none_or(|t| t > 1_500_000_000 && t < crate::clock::unix_now() + 86_400), "{d:?}");
        }
        for p in &f.products {
            assert!(!p.name.is_empty() && p.state.is_some() == p.enabled.is_some(), "{p:?}");
        }
        assert_eq!(number(&Value::Str(" 2 ".into())), Some(2));
        assert_eq!(number(&Value::Dword(6)), Some(6));
        assert_eq!(number(&Value::Str("x".into())), None);
    }
}
