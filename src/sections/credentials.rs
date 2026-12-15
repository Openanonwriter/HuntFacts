//! `credentials`: where passwords, keys and sign-in tokens are stored on the box, whose they are
//! and who else can read them; and the machine settings that decide how easily sign-in secrets
//! are taken from memory. No value of a credential is written.

use super::{Ctx, Out};
use crate::creds::Facts;
use crate::json::Json;
use crate::model::Record;

pub fn records(f: &Facts) -> Vec<Record> {
    let num = |v: Option<u32>| v.map_or(Json::Null, |n| Json::Int(n.into()));
    let mut out = vec![Record { kind: "LSA", fields: vec![("wdigest_plain_passwords", num(f.wdigest)), ("lsa_protection", num(f.run_as_ppl)), ("cached_domain_logons", Json::opt(f.cached_logons.clone()))] }];
    out.push(Record { kind: "ADMINSIGNS", fields: vec![("entra_connect_installed", Json::Bool(f.sync_server)), ("admin_modules", Json::Arr(f.admin_modules.iter().map(|m| Json::s(m.clone())).collect()))] });
    let mut ok = |what: &'static str, seen: &str| out.push(Record { kind: "OK", fields: vec![("what", Json::s(what)), ("seen", Json::s(seen))] });
    if matches!(f.run_as_ppl, Some(1 | 2)) {
        ok("LSA protection", "on: sign-in secrets in memory are closed to ordinary administrator tools");
    }
    if f.wdigest != Some(1) {
        ok("Passwords in memory in plain text (WDigest)", "not kept");
    }
    if f.gpp.is_empty() {
        ok("Group Policy files with a password", "none on this machine");
    }
    if f.secret_copies.is_empty() && f.secret_files_checked > 0 {
        ok("Copies of the password hives and dumps of the sign-in process", &format!("none among the {} file(s) looked at in the drive roots, the temporary and shared folders and the users' desktop, download and document folders{}", f.secret_files_checked, if f.secret_check_cut_short { " (the look was cut short by the time budget)" } else { "" }));
    }
    for c in &f.secret_copies {
        out.push(Record { kind: "SECRETCOPY", fields: vec![("kind", Json::s(c.kind)), ("path", Json::s(c.path.clone())), ("size", Json::Int(c.len as i64)), ("last_written", c.modified.map_or(Json::Null, |t| Json::s(crate::clock::iso(t)))), ("readable_by", Json::Arr(c.others.iter().map(|w| Json::s(w.clone())).collect()))] });
    }
    for (file, who) in &f.gpp {
        out.push(Record { kind: "GPPPASSWORD", fields: vec![("file", Json::s(file.clone())), ("readable_by", Json::Arr(who.iter().map(|w| Json::s(w.clone())).collect()))] });
    }
    for s in &f.stores {
        out.push(Record {
            kind: "CREDSTORE",
            fields: vec![
                ("kind", Json::s(s.kind)),
                ("cloud", Json::Bool(s.cloud)),
                ("owner", Json::s(s.owner.clone())),
                ("where", Json::s(s.path.clone())),
                ("seen", Json::s(s.detail.clone())),
                ("form", Json::s(s.grade.name())),
                ("readable_by_others", Json::Arr(s.others.iter().map(|w| Json::s(w.clone())).collect())),
            ],
        });
    }
    out
}

pub fn run(ctx: &Ctx, out: &mut Out) {
    let _ = ctx;
    #[cfg(windows)]
    {
        let facts = crate::win::creds::collect(ctx.budget, &mut out.errors);
        out.records = records(&facts);
        let admins = crate::win::ident::escalation_context();
        out.records.extend(crate::creds::escalations(&facts).iter().map(|s| crate::escalate::record(s, &admins)));
        out.findings = crate::creds::judge(&facts);
    }
    #[cfg(not(windows))]
    out.errors.push("not Windows: nothing read".into());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::creds::{Grade, Store};

    #[test]
    fn lines() {
        let f = Facts {
            wdigest: Some(0),
            run_as_ppl: None,
            cached_logons: Some("10".into()),
            gpp: vec![],
            sync_server: false,
            admin_modules: vec![],
            secret_copies: vec![],
            secret_files_checked: 0,
            secret_check_cut_short: false,
            stores: vec![Store { kind: "SSH private key", cloud: false, owner: "PC\\ann (S-1-5-21-1-2-3-1001)".into(), path: r"C:\Users\ann\.ssh\id_ed25519".into(), detail: "private key WITHOUT a passphrase".into(), grade: Grade::Plain, others: vec![] }],
        };
        let t: Vec<String> = records(&f).iter().map(|r| format!("{} {}", r.kind, r.fields.iter().map(|(k, v)| format!("{k}={}", v.text())).collect::<Vec<_>>().join(" "))).collect();
        assert_eq!(t, [
            "LSA wdigest_plain_passwords=0 lsa_protection=- cached_domain_logons=10",
            "ADMINSIGNS entra_connect_installed=no admin_modules=",
            "OK what=Passwords in memory in plain text (WDigest) seen=not kept",
            "OK what=Group Policy files with a password seen=none on this machine",
            r"CREDSTORE kind=SSH private key cloud=no owner=PC\ann (S-1-5-21-1-2-3-1001) where=C:\Users\ann\.ssh\id_ed25519 seen=private key WITHOUT a passphrase form=usable as it lies readable_by_others=",
        ]);
    }
}
