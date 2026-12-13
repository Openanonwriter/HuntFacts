//! `downloads`: recent programs, installers, scripts, disk images, shortcuts and archives in the
//! folders downloads land in, with where each came from and who signed it.
//! `streams`: named data streams hidden behind files in the user and shared data folders.

use super::{Ctx, Out};
use crate::clock;
use crate::downloads::Facts;
use crate::json::Json;
use crate::model::Record;

pub fn records(f: &Facts) -> Vec<Record> {
    let mut out = vec![Record {
        kind: "DOWNLOADS",
        fields: vec![("look_back_days", Json::Int(f.days.into())), ("files_looked_at", Json::Int(f.scanned as i64)), ("listed", Json::Int(f.files.len() as i64)), ("recent_other_kinds_not_listed", Json::Int(f.other_recent as i64)), ("deleted_listed", Json::Int(f.deleted.len() as i64)), ("deleted_other_kinds_not_listed", Json::Int(f.deleted_other as i64)), ("recent_signed_programs_without_mark_not_listed", Json::Int(f.signed_unmarked as i64)), ("ran_out_of_time", Json::Bool(f.out_of_time))],
    }];
    for x in &f.files {
        out.push(Record {
            kind: "DOWNLOAD",
            fields: vec![
                ("path", Json::s(x.path.clone())),
                ("kind", Json::s(x.kind)),
                ("when", Json::s(clock::iso(x.when))),
                ("size", Json::Int(x.len as i64)),
                ("zone", x.zone.map_or(Json::Null, |z| Json::Int(z.into()))),
                ("from", Json::opt(x.from.clone())),
                ("signature", Json::s(x.signature)),
                ("signer", Json::opt(x.signer.clone())),
                ("sha256", Json::opt(x.sha256.clone())),
                ("name_and_content_disagree", Json::Bool(x.mismatch)),
            ],
        });
    }
    for d in &f.deleted {
        out.push(Record { kind: "DELETED", fields: vec![("path", Json::s(d.path.clone())), ("kind", Json::s(d.kind)), ("deleted", Json::s(clock::iso(d.when))), ("size", Json::Int(d.len as i64)), ("files_inside", Json::Int(d.files as i64)), ("programs_or_scripts_inside", Json::Int(d.programs as i64)), ("recycle_bin_of", Json::s(d.by.clone()))] });
    }
    out
}

pub fn stream_records(f: &Facts) -> Vec<Record> {
    let mut out = vec![Record { kind: "STREAMS", fields: vec![("files_and_folders_looked_at", Json::Int(f.scanned as i64)), ("ordinary_streams", Json::Int(f.ordinary_streams as i64)), ("other_streams", Json::Int(f.streams.len() as i64)), ("whole_drives_searched", Json::s(f.whole_drives.join(", "))), ("ran_out_of_time", Json::Bool(f.out_of_time))] }];
    for s in &f.streams {
        out.push(Record { kind: "STREAM", fields: vec![("path", Json::s(s.path.clone())), ("size", Json::Int(s.len as i64)), ("content", Json::s(s.content))] });
    }
    out
}

pub fn run(ctx: &Ctx, out: &mut Out) {
    #[cfg(windows)]
    {
        let facts = crate::win::downloads::recent(ctx.opts.days, ctx.budget, &mut out.errors);
        out.records = records(&facts);
        out.findings = crate::downloads::judge(&facts);
        out.out_of_time = facts.out_of_time;
    }
    #[cfg(not(windows))]
    {
        let _ = ctx;
        out.errors.push("not Windows: nothing read".into());
    }
}

pub fn run_streams(ctx: &Ctx, out: &mut Out) {
    #[cfg(windows)]
    {
        let facts = crate::win::downloads::streams(ctx.budget, &mut out.errors, ctx.opts.ads_full);
        out.records = stream_records(&facts);
        out.findings = crate::downloads::judge(&facts);
        out.out_of_time = facts.out_of_time;
    }
    #[cfg(not(windows))]
    {
        let _ = ctx;
        out.errors.push("not Windows: nothing read".into());
    }
}
