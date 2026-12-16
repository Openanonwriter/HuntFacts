//! `software`: every program Windows has on record as installed (64-bit, 32-bit, per signed-in
//! user) and the packaged apps registered for the machine. It reads the installed lists; what is
//! on the disk without being on a list is the `programs` section's work.

use super::{Ctx, Out};
use crate::json::Json;
use crate::model::Record;
use crate::software::{is_intruder_tool, Facts};

pub fn records(f: &Facts) -> Vec<Record> {
    let mut out = vec![Record {
        kind: "SOFTWARE",
        fields: vec![
            ("programs", Json::Int(f.programs.len() as i64)),
            ("entries_without_a_name", Json::Int(f.unnamed.into())),
            ("packaged_apps", Json::Int(f.packages.len() as i64)),
            ("packaged_apps_outside_store", Json::Int(f.packages.iter().filter(|p| p.outside_store).count() as i64)),
        ],
    }];
    for p in &f.programs {
        let kind = if crate::software::is_remote_program(&p.name, &p.publisher) { "remote access" } else if is_intruder_tool(&p.name) { "intruder tool" } else { "" };
        out.push(Record {
            kind: "PROGRAM",
            fields: vec![
                ("name", Json::s(p.name.clone())),
                ("version", Json::s(p.version.clone())),
                ("publisher", Json::s(p.publisher.clone())),
                ("scope", Json::s(p.scope.clone())),
                ("installed", Json::s(p.installed.clone())),
                ("location", Json::s(p.location.clone())),
                ("location_exists", p.location_exists.map_or(Json::Null, Json::Bool)),
                ("writable_by", Json::Arr(p.location_writers.iter().map(|w| Json::s(w.clone())).collect())),
                ("hidden", Json::Bool(p.system_component)),
                ("kind", Json::s(kind)),
                ("key", Json::s(p.key.clone())),
            ],
        });
    }
    // Windows' own packaged apps run to hundreds; only the ones registered from elsewhere get a line each.
    for p in f.packages.iter().filter(|p| p.outside_store) {
        out.push(Record { kind: "PACKAGE", fields: vec![("name", Json::s(p.full_name.clone())), ("path", Json::s(p.path.clone())), ("outside_store", Json::Bool(true))] });
    }
    for e in &f.editor_extensions {
        out.push(Record { kind: "EDITOREXT", fields: vec![("editor", Json::s(e.editor)), ("id", Json::s(e.id.clone())), ("version", Json::s(e.version.clone())), ("publisher", Json::s(e.publisher.clone())), ("installed_from", Json::s(match e.source.as_str() { "gallery" => "the marketplace", "vsix" => "a file", "" => "not said", other => other })), ("user", Json::s(e.user.clone()))] });
    }
    out
}

pub fn run(ctx: &Ctx, out: &mut Out) {
    let _ = ctx;
    #[cfg(windows)]
    {
        let facts = crate::win::software::collect(&mut out.errors);
        out.records = records(&facts);
        let admins = crate::win::ident::escalation_context();
        out.records.extend(crate::software::escalations(&facts).iter().map(|s| crate::escalate::record(s, &admins)));
        out.findings = crate::software::judge(&facts);
    }
    #[cfg(not(windows))]
    out.errors.push("not Windows: nothing read".into());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::software::{Package, Program};

    #[test]
    fn lines() {
        let f = Facts {
            programs: vec![Program {
                name: "AnyDesk".into(),
                version: "8.0.9".into(),
                publisher: "AnyDesk Software GmbH".into(),
                scope: "machine (32-bit)".into(),
                key: "AnyDesk".into(),
                location: r"C:\Program Files (x86)\AnyDesk".into(),
                location_exists: Some(true),
                installed: "20260101".into(),
                ..Default::default()
            }],
            unnamed: 3,
            packages: vec![Package { full_name: "A_1_x64__p".into(), path: r"C:\Windows\SystemApps\A".into(), outside_store: false }, Package { full_name: "Dev_1_x64__q".into(), path: r"D:\src\Dev".into(), outside_store: true }],
            editor_extensions: vec![],
        };
        let t: Vec<String> = records(&f).iter().map(|r| format!("{} {}", r.kind, r.fields.iter().map(|(k, v)| format!("{k}={}", v.text())).collect::<Vec<_>>().join(" "))).collect();
        assert_eq!(t, [
            "SOFTWARE programs=1 entries_without_a_name=3 packaged_apps=2 packaged_apps_outside_store=1",
            r"PROGRAM name=AnyDesk version=8.0.9 publisher=AnyDesk Software GmbH scope=machine (32-bit) installed=20260101 location=C:\Program Files (x86)\AnyDesk location_exists=yes writable_by= hidden=no kind=remote access key=AnyDesk",
            r"PACKAGE name=Dev_1_x64__q path=D:\src\Dev outside_store=yes",
        ]);
    }
}
