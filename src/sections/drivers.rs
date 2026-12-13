//! `drivers`: every kernel driver with a service entry. Counts by state and signer, and a line
//! for each driver that is not part of Windows itself: file, state, signer, the maker's
//! description, and who can change the file.

use super::{Ctx, Out};
use crate::drivers::{is_raw_access, usual_place, windows_own, Facts};
use crate::json::Json;
use crate::model::Record;

pub fn records(f: &Facts) -> Vec<Record> {
    let count = |p: &dyn Fn(&crate::drivers::Driver) -> bool| Json::Int(f.drivers.iter().filter(|d| p(d)).count() as i64);
    let mut out = vec![Record {
        kind: "DRIVERS",
        fields: vec![
            ("entries", Json::Int(f.drivers.len() as i64)),
            ("running", count(&|d| d.state == "running")),
            ("part_of_windows", count(&|d| windows_own(d))),
            ("checked_against_known_bad_list", count(&|d| d.sha256.is_some())),
            ("known_bad_list", Json::s(format!("LOLDrivers, {} samples, taken {}", crate::vulndrivers::count(), crate::vulndrivers::LIST_DATE))),
            ("known_bad_list_age_days", crate::events::days_between(crate::vulndrivers::LIST_DATE, &crate::clock::iso(crate::clock::unix_now())).map_or(Json::Null, Json::Int)),
            ("other_makers", count(&|d| d.exists && !windows_own(d))),
            ("file_missing", count(&|d| !d.exists)),
            ("ran_out_of_time", Json::Bool(f.out_of_time)),
        ],
    }];
    if f.blocklist != Some(0) {
        out.push(Record { kind: "OK", fields: vec![("what", Json::s("Windows' blocklist of vulnerable drivers")), ("seen", Json::s(if f.blocklist == Some(1) { "on" } else { "not switched off (on by default from Windows 11 22H2)" }))] });
    }
    let checked = f.drivers.iter().filter(|d| d.sha256.is_some()).count();
    if checked > 0 && !f.drivers.iter().any(|d| d.sha256.as_deref().and_then(crate::vulndrivers::lookup).is_some()) {
        out.push(Record { kind: "OK", fields: vec![("what", Json::s("Known vulnerable or malicious drivers")), ("seen", Json::s(format!("none among the {checked} driver files that are not Windows' own (list of {})", crate::vulndrivers::LIST_DATE)))] });
    }
    // Windows' own run to hundreds and are the same on every machine: the others get a line each.
    for d in f.drivers.iter().filter(|d| !windows_own(d)) {
        let mut notes = Vec::new();
        if d.exists && is_raw_access(d) {
            notes.push("gives programs direct hardware and memory access");
        }
        if d.exists && !usual_place(&d.path) {
            notes.push("outside Windows and Program Files");
        }
        out.push(Record {
            kind: "DRIVER",
            fields: vec![
                ("name", Json::s(d.name.clone())),
                ("state", Json::s(d.state)),
                ("start", Json::s(d.start)),
                ("path", Json::s(d.path.clone())),
                ("exists", Json::Bool(d.exists)),
                ("signature", Json::s(d.signature)),
                ("signer", Json::opt(d.signer.clone())),
                ("company", Json::s(d.company.clone())),
                ("description", Json::s(d.description.clone())),
                ("version", Json::s(d.version.clone())),
                ("writable_by", Json::Arr(d.writers.iter().chain(d.folder_writers.iter()).map(|w| Json::s(w.clone())).collect())),
                ("sha256", Json::opt(d.sha256.clone())),
                ("device", Json::opt(d.device.clone())),
                ("device_open_to", Json::Arr(d.device_openers.iter().map(|w| Json::s(w.clone())).collect())),
                ("note", Json::s(notes.join("; "))),
            ],
        });
    }
    out
}

pub fn run(ctx: &Ctx, out: &mut Out) {
    #[cfg(windows)]
    {
        let facts = crate::win::drivers::collect(ctx.budget, &mut out.errors);
        out.records = records(&facts);
        let admins = crate::win::ident::escalation_context();
        out.records.extend(crate::drivers::escalations(&facts).iter().map(|s| crate::escalate::record(s, &admins)));
        out.findings = crate::drivers::judge(&facts);
        // An old list finds old drivers only: say so where it is read.
        if let Some(age) = crate::events::days_between(crate::vulndrivers::LIST_DATE, &crate::clock::iso(crate::clock::unix_now())).filter(|a| *a > 90) {
            out.errors.push(format!("the built-in list of known vulnerable drivers is {age} days old (taken {}): drivers reported since then are not on it; a newer HuntFacts build carries a newer list", crate::vulndrivers::LIST_DATE));
        }
        out.out_of_time = facts.out_of_time;
    }
    #[cfg(not(windows))]
    {
        let _ = ctx;
        out.errors.push("not Windows: nothing read".into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drivers::Driver;

    #[test]
    fn lines() {
        let f = Facts {
            drivers: vec![
                Driver { name: "ACPI".into(), path: r"C:\WINDOWS\System32\drivers\acpi.sys".into(), exists: true, state: "running", start: "boot", signature: "catalog", signer: Some("Microsoft Windows".into()), ..Default::default() },
                Driver {
                    name: "MSIO".into(),
                    path: r"C:\WINDOWS\system32\drivers\MsIo64.sys".into(),
                    exists: true,
                    state: "running",
                    start: "system",
                    signature: "embedded",
                    signer: Some("Microsoft Windows Hardware Compatibility Publisher".into()),
                    company: "MICSYS Technology Co., LTd".into(),
                    description: "MICSYS IO driver".into(),
                    version: "1.3".into(),
                    ..Default::default()
                },
            ],
            out_of_time: false,
            blocklist: None,
        };
        let t: Vec<String> = records(&f).iter().map(|r| format!("{} {}", r.kind, r.fields.iter().map(|(k, v)| format!("{k}={}", v.text())).collect::<Vec<_>>().join(" "))).collect();
        let t: Vec<String> = t.into_iter().filter(|l| !l.starts_with("OK ")).collect();
        assert_eq!(t, [
            format!("DRIVERS entries=2 running=2 part_of_windows=1 checked_against_known_bad_list=0 known_bad_list=LOLDrivers, {} samples, taken {} known_bad_list_age_days={} other_makers=1 file_missing=0 ran_out_of_time=no", crate::vulndrivers::count(), crate::vulndrivers::LIST_DATE, crate::events::days_between(crate::vulndrivers::LIST_DATE, &crate::clock::iso(crate::clock::unix_now())).unwrap()).as_str(),
            r"DRIVER name=MSIO state=running start=system path=C:\WINDOWS\system32\drivers\MsIo64.sys exists=yes signature=embedded signer=Microsoft Windows Hardware Compatibility Publisher company=MICSYS Technology Co., LTd description=MICSYS IO driver version=1.3 writable_by= sha256=- device=- device_open_to= note=gives programs direct hardware and memory access",
        ]);
    }
}
