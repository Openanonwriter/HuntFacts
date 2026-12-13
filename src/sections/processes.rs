//! `processes`: the running programs, with each one's file, signer and parent.

use super::{Ctx, Out};
use crate::json::Json;
use crate::model::Record;
use crate::procs::Facts;

pub fn records(f: &Facts) -> Vec<Record> {
    let trusted = |p: &&crate::procs::Process| matches!(p.signature, "embedded" | "catalog" | "package");
    let windows = f.processes.iter().filter(trusted).filter(|p| p.signer.as_deref().is_some_and(|s| s.starts_with("Microsoft "))).count();
    let mut out = vec![Record {
        kind: "PROCESSES",
        fields: vec![
            ("running", Json::Int(f.processes.len() as i64)),
            ("signed_by_microsoft_not_listed", Json::Int(windows as i64)),
            ("file_not_named", Json::Int(f.processes.iter().filter(|p| p.path.is_empty()).count() as i64)),
            ("in_app_packages", Json::Int(f.processes.iter().filter(|p| p.signature == "package").count() as i64)),
            ("unsigned", Json::Int(f.processes.iter().filter(|p| matches!(p.signature, "unsigned" | "untrusted")).count() as i64)),
        ],
    }];
    // Microsoft's own run to hundreds and are the same everywhere: the others get a line each.
    for p in f.processes.iter().filter(|p| !p.path.is_empty() && !(trusted(p) && p.signer.as_deref().is_some_and(|s| s.starts_with("Microsoft ")) && !crate::procs::user_place(&p.path))) {
        out.push(Record {
            kind: "PROCESS",
            fields: vec![
                ("pid", Json::Int(p.pid.into())),
                ("parent", Json::Int(p.parent.into())),
                ("name", Json::s(p.name.clone())),
                ("path", Json::s(p.path.clone())),
                ("exists", p.exists.map_or(Json::Null, Json::Bool)),
                ("signature", Json::s(p.signature)),
                ("signer", Json::opt(p.signer.clone())),
                ("session", Json::Int(p.session.into())),
            ],
        });
    }
    out
}

pub fn run(ctx: &Ctx, out: &mut Out) {
    #[cfg(windows)]
    {
        let facts = crate::win::procs::collect(ctx.budget, &mut out.errors);
        out.records = records(&facts);
        out.findings = crate::procs::judge(&facts);
    }
    #[cfg(not(windows))]
    {
        let _ = ctx;
        out.errors.push("not Windows: nothing read".into());
    }
}
