//! `defences`: which antivirus is registered and running, how Microsoft Defender is set, and what
//! it has been told to ignore: every exclusion (paths, file types, programs, addresses; set
//! locally, by policy or by device management), attack surface reduction rules and their
//! exclusions, programs allowed through controlled folder access, threats set to "allow".
//!
//! It reads the configuration from the registry. It does not ask Defender what it is doing right
//! now, so a setting changed in the last moments, or one Defender overrides by itself, can differ.

use super::{Ctx, Out};
use crate::clock;
use crate::defence::{asr_action, asr_name, reasons, threat_action, Facts, Setting};
use crate::json::Json;
use crate::model::Record;

fn num(s: Setting) -> Json {
    s.value.map_or(Json::Null, |v| Json::Int(v.into()))
}

fn flag(b: Option<bool>) -> Json {
    b.map_or(Json::Null, Json::Bool)
}

/// The facts as report lines, in a fixed order. `now` is seconds since 1970.
pub fn records(f: &Facts, now: u64) -> Vec<Record> {
    let mut out = Vec::new();
    for p in &f.products {
        out.push(Record {
            kind: "AV",
            fields: vec![
                ("name", Json::s(p.name.clone())),
                ("enabled", flag(p.enabled)),
                ("up_to_date", flag(p.up_to_date)),
                ("state", p.state.map_or(Json::Null, |s| Json::s(format!("{s:#x}")))),
                ("exe", Json::s(p.exe.clone())),
            ],
        });
    }
    for a in &f.agents {
        out.push(Record { kind: "AGENT", fields: vec![("product", Json::s(a.product)), ("service", Json::s(a.service)), ("state", Json::s(a.state)), ("start", Json::s(a.start))] });
    }
    if let Some(d) = &f.defender {
        let by_policy: Vec<Json> = [
            (d.realtime_off, "real-time monitoring"),
            (d.behavior_off, "behaviour monitoring"),
            (d.download_scan_off, "download scan"),
            (d.script_scan_off, "script scan"),
            (d.disabled, "off switch"),
            (d.cloud, "cloud"),
            (d.sample_submission, "sample submission"),
            (d.network_protection, "network protection"),
            (d.pua, "pua"),
            (d.controlled_folders, "controlled folders"),
        ]
        .iter()
        .filter(|(s, _)| s.source == "policy")
        .map(|(_, n)| Json::s(*n))
        .collect();
        out.push(Record {
            kind: "DEFENDER",
            fields: vec![
                ("service", Json::s(d.service)),
                ("service_start", Json::s(d.service_start)),
                ("realtime", Json::Bool(d.realtime_on())),
                ("tamper", flag(d.tamper_on())),
                ("tamper_raw", d.tamper.map_or(Json::Null, |t| Json::Int(t.into()))),
                ("passive_mode_value", d.passive_value.map_or(Json::Null, |v| Json::Int(v.into()))),
                ("force_passive_policy", Json::Bool(d.force_passive_policy)),
                ("switched_off", Json::Bool(d.disabled.is(1))),
                ("realtime_monitoring_off", Json::Bool(d.realtime_off.is(1))),
                ("behavior_monitoring_off", Json::Bool(d.behavior_off.is(1))),
                ("download_scan_off", Json::Bool(d.download_scan_off.is(1))),
                ("script_scan_off", Json::Bool(d.script_scan_off.is(1))),
                ("signature_version", Json::opt(d.signature_version.clone())),
                ("engine_version", Json::opt(d.engine_version.clone())),
                ("signature_time", d.signature_time.map_or(Json::Null, |t| Json::s(clock::iso(t)))),
                ("signature_age_days", d.signature_time.map_or(Json::Null, |t| Json::Int((now.saturating_sub(t) / 86_400) as i64))),
                ("cloud", num(d.cloud)),
                ("sample_submission", num(d.sample_submission)),
                ("network_protection", num(d.network_protection)),
                ("pua", num(d.pua)),
                ("controlled_folders", num(d.controlled_folders)),
                ("endpoint_onboarded", Json::Bool(d.endpoint_onboarded)),
                ("set_by_policy", Json::Arr(by_policy)),
            ],
        });
    }
    for e in f.exclusions.iter().flatten() {
        out.push(Record {
            kind: "EXCLUSION",
            fields: vec![
                ("kind", Json::s(e.kind)),
                ("value", Json::s(e.value.clone())),
                ("source", Json::s(e.source)),
                ("exists", flag(e.exists)),
                ("writable_by", Json::Arr(e.writers.iter().map(|w| Json::s(w.clone())).collect())),
                ("risk", Json::Arr(reasons(e).into_iter().map(|(t, _)| Json::s(t)).collect())),
            ],
        });
    }
    for r in &f.asr {
        out.push(Record { kind: "ASR", fields: vec![("rule", Json::s(r.id.clone())), ("action", Json::s(asr_action(r.action))), ("action_raw", Json::Int(r.action.into())), ("source", Json::s(r.source)), ("name", Json::opt(asr_name(&r.id)))] });
    }
    for t in &f.threats {
        out.push(Record { kind: "THREAT_ACTION", fields: vec![("threat", Json::s(t.threat.clone())), ("action", Json::s(threat_action(t.action))), ("action_raw", Json::Int(t.action.into()))] });
    }
    out
}

pub fn run(ctx: &Ctx, out: &mut Out) {
    let _ = ctx;
    #[cfg(windows)]
    {
        let facts = crate::win::defend::collect(&mut out.errors);
        let now = clock::unix_now();
        out.records = records(&facts, now);
        out.findings = crate::defence::judge(&facts, now);
        if facts.defender.is_none() {
            out.errors.push("Microsoft Defender is not on this machine (no service, no settings): nothing about it is reported".into());
        }
    }
    #[cfg(not(windows))]
    out.errors.push("not Windows: nothing read".into());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::defence::{Agent, AsrRule, Defender, Exclusion, Product, ThreatAction};

    #[test]
    fn lines() {
        let now = 1_796_593_205;
        let f = Facts {
            products: vec![Product { name: "Windows Defender".into(), is_defender: true, state: Some(0x61100), enabled: Some(true), up_to_date: Some(true), exe: "windowsdefender://".into() }],
            agents: vec![Agent { service: "WinDefend", product: "Microsoft Defender Antivirus", state: "running", start: "automatic" }],
            defender: Some(Defender {
                service: "running",
                service_start: "automatic",
                tamper: Some(5),
                signature_version: Some("1.1.1.1".into()),
                signature_time: Some(now - 3 * 86_400 - 5),
                network_protection: Setting { value: Some(1), source: "policy" },
                ..Default::default()
            }),
            exclusions: Some(vec![Exclusion { kind: "path", value: r"C:\Users\ann\Downloads".into(), source: "policy", exists: Some(true), writers: vec!["PC\\ann (S-1-5-21-1-2-3-1001)".into()] }]),
            asr: vec![AsrRule { id: "d4f940ab-401b-4efc-aadc-ad5f3c50688a".into(), action: 2, source: "local" }, AsrRule { id: "00000000-0000-0000-0000-000000000000".into(), action: 1, source: "policy" }],
            threats: vec![ThreatAction { threat: "2147519003".into(), action: 6 }],
        };
        let r = records(&f, now);
        let line = |kind: &str, n: usize| {
            let rec = r.iter().filter(|x| x.kind == kind).nth(n).unwrap();
            rec.fields.iter().map(|(k, v)| format!("{k}={}", v.text())).collect::<Vec<_>>().join(" ")
        };
        assert_eq!(line("AV", 0), "name=Windows Defender enabled=yes up_to_date=yes state=0x61100 exe=windowsdefender://");
        assert_eq!(line("AGENT", 0), "product=Microsoft Defender Antivirus service=WinDefend state=running start=automatic");
        let d = line("DEFENDER", 0);
        assert!(d.starts_with("service=running service_start=automatic realtime=yes tamper=yes tamper_raw=5 passive_mode_value=- force_passive_policy=no switched_off=no"), "{d}");
        assert!(d.contains(" signature_version=1.1.1.1 engine_version=- ") && d.contains(" signature_age_days=3 cloud=- ") && d.ends_with("network_protection=1 pua=- controlled_folders=- endpoint_onboarded=no set_by_policy=network protection"), "{d}");
        assert_eq!(
            line("EXCLUSION", 0),
            "kind=path value=C:\\Users\\ann\\Downloads source=policy exists=yes writable_by=PC\\ann (S-1-5-21-1-2-3-1001) risk=a downloads folder, it can be written to without administrator rights"
        );
        assert_eq!(line("ASR", 0), "rule=d4f940ab-401b-4efc-aadc-ad5f3c50688a action=audit action_raw=2 source=local name=Block all Office applications from creating child processes");
        assert_eq!(line("ASR", 1), "rule=00000000-0000-0000-0000-000000000000 action=block action_raw=1 source=policy name=-");
        assert_eq!(line("THREAT_ACTION", 0), "threat=2147519003 action=allow action_raw=6");
        // Nothing read: nothing claimed.
        assert!(records(&Facts::default(), now).is_empty());
    }
}
