//! `programs`: program files in the places users can write to (every profile's AppData, the top
//! of each profile, ProgramData, the Public folders, odd folders at the root of the system
//! drive), each checked for a trusted signature; and folders in Program Files that nothing on the
//! installed list accounts for. It walks and hashes, so it takes time: it is not part of
//! `--quick`, and it stops cleanly when the time budget runs out and says how far it got.

use super::{Ctx, Out};
use crate::clock;
use crate::exes::{double_extension, is_system_name, odd_place, Facts};
use crate::json::Json;
use crate::model::Record;

pub fn records(f: &Facts) -> Vec<Record> {
    let trusted: u64 = f.signers.iter().map(|s| s.1).sum();
    let mut out = vec![Record {
        kind: "SCAN",
        fields: vec![
            ("folders_walked", Json::Int(f.roots.len() as i64)),
            ("program_files", Json::Int(f.seen as i64)),
            ("trusted_signature", Json::Int(trusted as i64)),
            ("listed", Json::Int(f.listed.len() as i64)),
            ("not_checked", Json::Int(f.not_checked as i64)),
            ("ran_out_of_time", Json::Bool(f.out_of_time)),
        ],
    }];
    for r in &f.roots {
        out.push(Record { kind: "WALKED", fields: vec![("folder", Json::s(r.clone()))] });
    }
    for (name, count) in f.signers.iter().take(60) {
        out.push(Record { kind: "SIGNER", fields: vec![("name", Json::s(name.clone())), ("program_files", Json::Int(*count as i64))] });
    }
    for e in &f.listed {
        let mut notes = Vec::new();
        if is_system_name(&e.path) {
            notes.push("name of a Windows system program");
        }
        if double_extension(&e.path) {
            notes.push("named like a document");
        }
        if let Some(p) = odd_place(&e.path) {
            notes.push(p);
        }
        out.push(Record {
            kind: "EXE",
            fields: vec![
                ("path", Json::s(e.path.clone())),
                ("signature", Json::s(e.signature)),
                ("signer", Json::opt(e.signer.clone())),
                ("status", Json::s(format!("{:#010x}", e.status as u32))),
                ("size", Json::Int(e.size as i64)),
                ("modified", e.modified.map_or(Json::Null, |t| Json::s(clock::iso(t)))),
                ("sha256", Json::opt(e.sha256.clone())),
                ("note", Json::s(notes.join("; "))),
            ],
        });
    }
    for u in &f.unregistered {
        out.push(Record { kind: "UNREGISTERED", fields: vec![("folder", Json::s(u.clone()))] });
    }
    out
}

pub fn run(ctx: &Ctx, out: &mut Out) {
    #[cfg(windows)]
    {
        // The installed list, to tell which Program Files folders it accounts for. Its own
        // errors belong to the `software` section and are not repeated here.
        let installed = crate::win::software::collect(&mut Vec::new());
        let facts = crate::win::exes::collect(ctx.budget, &installed.programs, &mut out.errors);
        out.records = records(&facts);
        out.findings = crate::exes::judge(&facts);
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
    use crate::exes::Exe;

    #[test]
    fn lines() {
        let f = Facts {
            roots: vec![r"C:\Users\Public".into()],
            seen: 12,
            signers: vec![("Vendor Inc".into(), 10)],
            listed: vec![Exe { path: r"C:\Users\Public\svchost.exe".into(), size: 4096, modified: Some(0), signature: "unsigned", signer: None, status: 0x800B_0100_u32 as i32, sha256: Some("ab".repeat(32)) }],
            not_checked: 1,
            unregistered: vec![r"C:\Program Files\Odd".into()],
            out_of_time: true,
        };
        let t: Vec<String> = records(&f).iter().map(|r| format!("{} {}", r.kind, r.fields.iter().map(|(k, v)| format!("{k}={}", v.text())).collect::<Vec<_>>().join(" "))).collect();
        assert_eq!(t, [
            "SCAN folders_walked=1 program_files=12 trusted_signature=10 listed=1 not_checked=1 ran_out_of_time=yes".to_string(),
            r"WALKED folder=C:\Users\Public".to_string(),
            "SIGNER name=Vendor Inc program_files=10".to_string(),
            format!(r"EXE path=C:\Users\Public\svchost.exe signature=unsigned signer=- status=0x800b0100 size=4096 modified=1970-01-01T00:00:00Z sha256={} note=name of a Windows system program; in the Public folder", "ab".repeat(32)),
            r"UNREGISTERED folder=C:\Program Files\Odd".to_string(),
        ]);
    }
}
