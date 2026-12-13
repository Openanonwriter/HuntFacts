//! `environment`: the machine's environment variables and those of each signed-in user, and every
//! folder on the search paths with who can write to it. A value whose name says it is a secret is
//! not written: only that it exists and how long it is.

use super::{Ctx, Out};
use crate::env::{is_code_loading, secret_name, shown, Facts};
use crate::json::Json;
use crate::model::Record;

pub fn records(f: &Facts) -> Vec<Record> {
    let mut out = Vec::new();
    for v in &f.vars {
        let note = if secret_name(&v.name) && !v.value.is_empty() { "secret by its name" } else if is_code_loading(&v.name) { "makes programs load code" } else { "" };
        out.push(Record { kind: "ENV", fields: vec![("scope", Json::s(v.scope.clone())), ("name", Json::s(v.name.clone())), ("value", Json::s(shown(v))), ("note", Json::s(note))] });
    }
    for p in &f.paths {
        out.push(Record {
            kind: "PATHENTRY",
            fields: vec![
                ("scope", Json::s(p.scope.clone())),
                ("variable", Json::s(p.variable.clone())),
                ("folder", Json::s(p.folder.clone())),
                ("exists", p.exists.map_or(Json::Null, Json::Bool)),
                ("writable_by", Json::Arr(p.writers.iter().map(|w| Json::s(w.clone())).collect())),
            ],
        });
    }
    out
}

pub fn run(ctx: &Ctx, out: &mut Out) {
    let _ = ctx;
    #[cfg(windows)]
    {
        let facts = crate::win::env::collect();
        out.records = records(&facts);
        let admins = crate::win::ident::escalation_context();
        out.records.extend(crate::env::escalations(&facts).iter().map(|s| crate::escalate::record(s, &admins)));
        out.findings = crate::env::judge(&facts);
    }
    #[cfg(not(windows))]
    out.errors.push("not Windows: nothing read".into());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::{PathEntry, Var};

    #[test]
    fn lines() {
        let f = Facts {
            vars: vec![Var { scope: "machine".into(), name: "TEMP".into(), value: r"C:\Windows\TEMP".into() }, Var { scope: "user S-1-5-21-1-2-3-1001".into(), name: "GITHUB_TOKEN".into(), value: "ghp_secretvalue".into() }],
            paths: vec![PathEntry { scope: "machine".into(), variable: "Path".into(), folder: r"C:\Tools".into(), exists: Some(true), writers: vec!["BUILTIN\\Users".into()] }],
        };
        let t: Vec<String> = records(&f).iter().map(|r| format!("{} {}", r.kind, r.fields.iter().map(|(k, v)| format!("{k}={}", v.text())).collect::<Vec<_>>().join(" "))).collect();
        assert_eq!(t, [
            r"ENV scope=machine name=TEMP value=C:\Windows\TEMP note=",
            "ENV scope=user S-1-5-21-1-2-3-1001 name=GITHUB_TOKEN value=(not written: the name says it is a secret; 15 characters) note=secret by its name",
            r"PATHENTRY scope=machine variable=Path folder=C:\Tools exists=yes writable_by=BUILTIN\Users",
        ]);
        assert!(!t.join("\n").contains("ghp_secretvalue"));
    }
}
