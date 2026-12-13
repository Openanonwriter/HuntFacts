//! `browsers`: the extensions installed in Chrome, Edge and Brave for every Windows profile this
//! run can read, with what each asks for and where it updates from, and extensions a policy
//! forces in. Firefox is not read yet.

use super::{Ctx, Out};
use crate::browser::{all_sites, from_store, Facts};
use crate::json::Json;
use crate::model::Record;

pub fn records(f: &Facts) -> Vec<Record> {
    let mut out = vec![Record { kind: "BROWSERS", fields: vec![("extensions", Json::Int(f.extensions.len() as i64)), ("forced_by_policy", Json::Int(f.forced.len() as i64)), ("manifests_unreadable", Json::Int(f.unreadable.into()))] }];
    for e in &f.extensions {
        out.push(Record {
            kind: "EXTENSION",
            fields: vec![
                ("browser", Json::s(e.browser)),
                ("user", Json::s(e.user.clone())),
                ("profile", Json::s(e.profile.clone())),
                ("name", Json::s(e.name.clone())),
                ("version", Json::s(e.version.clone())),
                ("id", Json::s(e.id.clone())),
                ("from_store", Json::Bool(from_store(e))),
                ("all_sites", Json::Bool(all_sites(e))),
                ("update_url", Json::opt(e.update_url.clone())),
                ("asks_for", Json::Arr(e.permissions.iter().map(|p| Json::s(p.clone())).collect())),
            ],
        });
    }
    for x in &f.forced {
        out.push(Record { kind: "FORCED_EXTENSION", fields: vec![("browser", Json::s(x.browser)), ("scope", Json::s(x.scope.clone())), ("entry", Json::s(x.entry.clone()))] });
    }
    out
}

pub fn run(ctx: &Ctx, out: &mut Out) {
    let _ = ctx;
    #[cfg(windows)]
    {
        let facts = crate::win::browser::collect(&mut out.errors);
        out.records = records(&facts);
        out.findings = crate::browser::judge(&facts);
    }
    #[cfg(not(windows))]
    out.errors.push("not Windows: nothing read".into());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::{Extension, Forced};

    #[test]
    fn lines() {
        let f = Facts {
            extensions: vec![Extension {
                browser: "Edge",
                user: "ann".into(),
                profile: "Default".into(),
                id: "b".repeat(32),
                name: "Blocker".into(),
                version: "3.1".into(),
                permissions: vec!["<all_urls>".into(), "storage".into()],
                update_url: Some("https://edge.microsoft.com/extensionwebstorebase/v1/crx".into()),
            }],
            forced: vec![Forced { browser: "Chrome", scope: "machine".into(), entry: "abc;https://x.example/u.xml".into() }],
            unreadable: 1,
        };
        let t: Vec<String> = records(&f).iter().map(|r| format!("{} {}", r.kind, r.fields.iter().map(|(k, v)| format!("{k}={}", v.text())).collect::<Vec<_>>().join(" "))).collect();
        assert_eq!(t, [
            "BROWSERS extensions=1 forced_by_policy=1 manifests_unreadable=1".to_string(),
            format!("EXTENSION browser=Edge user=ann profile=Default name=Blocker version=3.1 id={} from_store=yes all_sites=yes update_url=https://edge.microsoft.com/extensionwebstorebase/v1/crx asks_for=<all_urls>, storage", "b".repeat(32)),
            "FORCED_EXTENSION browser=Chrome scope=machine entry=abc;https://x.example/u.xml".to_string(),
        ]);
    }
}
