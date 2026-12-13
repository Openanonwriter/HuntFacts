//! `identity`: every local account and group, who is in which group, the password and lockout
//! policy, what the machine is joined to, who holds the rights that amount to control of it, who
//! is signed in, and whose profiles are on the disk. It asks this machine only: nothing is asked
//! of a domain controller or of Entra, so a domain or Entra group in a local group is reported as
//! that group, not as the people in it.

use super::{Ctx, Out};
use crate::clock;
use crate::identity::{sid_origin, Facts, Member};
use crate::json::Json;
use crate::model::Record;

fn time(t: Option<u64>) -> Json {
    t.map_or(Json::Null, |t| Json::s(clock::iso(t)))
}

fn int(n: u32) -> Json {
    Json::Int(n.into())
}

fn who(m: &Member) -> String {
    m.name.clone().unwrap_or_else(|| m.sid.clone())
}

/// The facts as report lines, in a fixed order.
pub fn records(f: &Facts) -> Vec<Record> {
    let mut out = Vec::new();
    let machine = f.machine_sid.as_deref();
    let e = f.join.entra.as_ref();
    out.push(Record {
        kind: "JOIN",
        fields: vec![
            ("state", Json::s(f.join.state())),
            ("domain", Json::opt(f.join.domain.clone())),
            ("workgroup", Json::opt(f.join.workgroup.clone())),
            ("entra", Json::opt(e.map(|e| e.join_type))),
            ("entra_tenant", Json::opt(e.map(|e| e.tenant_name.clone()))),
            ("entra_tenant_id", Json::opt(e.map(|e| e.tenant_id.clone()))),
            ("entra_device_id", Json::opt(e.map(|e| e.device_id.clone()))),
            ("entra_joined_by", Json::opt(e.map(|e| e.join_user.clone()))),
            ("machine_sid", Json::opt(f.machine_sid.clone())),
        ],
    });
    if let Some(p) = &f.policy {
        out.push(Record {
            kind: "POLICY",
            fields: vec![
                ("min_password_length", int(p.min_length)),
                ("max_password_age_days", p.max_age_days.map_or(Json::Null, int)),
                ("password_history", int(p.history)),
                ("lockout_threshold", int(p.lockout_threshold)),
                ("lockout_minutes", int(p.lockout_minutes)),
                ("lockout_window_minutes", int(p.lockout_window_minutes)),
            ],
        });
    }
    for a in &f.accounts {
        // The local groups the account is in by its own name; groups it reaches through another group are not followed.
        let groups: Vec<Json> = f.groups.iter().filter(|g| a.sid.is_some() && g.members.iter().any(|m| Some(&m.sid) == a.sid.as_ref())).map(|g| Json::s(g.name.clone())).collect();
        out.push(Record {
            kind: "ACCOUNT",
            fields: vec![
                ("name", Json::s(a.name.clone())),
                ("sid", Json::opt(a.sid.clone())),
                ("rid", int(a.rid)),
                ("enabled", Json::Bool(a.enabled)),
                ("locked", Json::Bool(a.locked)),
                ("password_required", Json::Bool(a.password_required)),
                ("password_never_expires", Json::Bool(a.password_never_expires)),
                ("password_age_days", a.password_age_days.map_or(Json::Null, int)),
                ("password_expired", Json::Bool(a.password_expired)),
                ("source", Json::s(a.source)),
                ("last_logon", time(a.last_logon)),
                ("groups", Json::Arr(groups)),
                ("full_name", Json::s(a.full_name.clone())),
                ("comment", Json::s(a.comment.clone())),
            ],
        });
    }
    for g in &f.groups {
        out.push(Record {
            kind: "GROUP",
            fields: vec![("name", Json::s(g.name.clone())), ("sid", Json::opt(g.sid.clone())), ("members", Json::Int(g.members.len() as i64)), ("comment", Json::s(g.comment.clone()))],
        });
    }
    for g in &f.groups {
        for m in &g.members {
            out.push(Record {
                kind: "MEMBER",
                fields: vec![
                    ("group", Json::s(g.name.clone())),
                    ("group_sid", Json::opt(g.sid.clone())),
                    ("name", Json::opt(m.name.clone())),
                    ("sid", Json::s(m.sid.clone())),
                    ("kind", Json::s(m.kind)),
                    ("origin", Json::s(sid_origin(&m.sid, machine))),
                ],
            });
        }
    }
    for r in f.rights.iter().flatten() {
        out.push(Record {
            kind: "RIGHT",
            fields: vec![("name", Json::s(r.name)), ("holders", Json::Arr(r.holders.iter().map(|m| Json::s(who(m))).collect())), ("holder_sids", Json::Arr(r.holders.iter().map(|m| Json::s(m.sid.clone())).collect()))],
        });
    }
    for l in &f.logons {
        out.push(Record {
            kind: "LOGON",
            fields: vec![
                ("user", Json::s(if l.domain.is_empty() { l.user.clone() } else { format!("{}\\{}", l.domain, l.user) })),
                ("sid", Json::opt(l.sid.clone())),
                ("kind", Json::s(l.kind)),
                ("session", int(l.session_id)),
                ("since", time(l.logon_time)),
                ("package", Json::s(l.package.clone())),
            ],
        });
    }
    for d in &f.desktops {
        out.push(Record {
            kind: "DESKTOP",
            fields: vec![
                ("session", int(d.session_id)),
                ("station", Json::s(d.station.clone())),
                ("state", Json::s(d.state)),
                ("user", if d.user.is_empty() { Json::Null } else if d.domain.is_empty() { Json::s(d.user.clone()) } else { Json::s(format!("{}\\{}", d.domain, d.user)) }),
            ],
        });
    }
    for p in &f.profiles {
        out.push(Record {
            kind: "PROFILE",
            fields: vec![
                ("sid", Json::s(p.sid.clone())),
                ("name", Json::opt(p.name.clone())),
                ("origin", Json::s(sid_origin(&p.sid, machine))),
                ("path", Json::s(p.path.clone())),
                ("folder_exists", Json::Bool(p.folder_exists)),
                ("loaded", Json::Bool(p.loaded)),
                ("last_load", time(p.last_load)),
            ],
        });
    }
    if !f.privileged.is_empty() {
        let listed = |domain: &str, user: &str, sid: Option<&str>| crate::identity::listed(&f.privileged, domain, user, sid);
        out.push(Record {
            kind: "PRIVILEGEDLIST",
            fields: vec![
                ("accounts_named", Json::Int(f.privileged.len() as i64)),
                ("signed_in_here_now", Json::Int(f.logons.iter().filter(|l| listed(&l.domain, &l.user, l.sid.as_deref())).count() as i64)),
                ("with_a_profile_here", Json::Int(f.profiles.iter().filter(|p| listed("", p.name.as_deref().map(|n| n.rsplit('\\').next().unwrap_or(n)).unwrap_or(""), Some(&p.sid))).count() as i64)),
                ("sessions_of_other_users_seen", Json::Bool(f.rights.is_some())),
            ],
        });
    }
    out
}

pub fn run(ctx: &Ctx, out: &mut Out) {
    let _ = ctx;
    #[cfg(windows)]
    {
        let mut facts = crate::win::ident::collect(&mut out.errors);
        facts.privileged = ctx.privileged.to_vec();
        out.records = records(&facts);
        let admins = crate::win::ident::escalation_context();
        out.records.extend(crate::identity::escalations(&facts).iter().map(|s| crate::escalate::record(s, &admins)));
        out.findings = crate::identity::judge(&facts, clock::unix_now());
    }
    #[cfg(not(windows))]
    out.errors.push("not Windows: nothing read".into());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{Account, Group, Right};

    #[test]
    fn lines() {
        let m = "S-1-5-21-1-2-3";
        let f = Facts {
            machine_sid: Some(m.into()),
            accounts: vec![Account { name: "ann".into(), rid: 1001, sid: Some(format!("{m}-1001")), enabled: true, password_required: true, last_logon: Some(0), source: "local", ..Default::default() }],
            groups: vec![Group {
                name: "Administrators".into(),
                sid: Some("S-1-5-32-544".into()),
                comment: String::new(),
                members: vec![
                    Member { sid: format!("{m}-1001"), name: Some("BOX\\ann".into()), kind: "user" },
                    Member { sid: "S-1-5-21-9-9-9-512".into(), name: None, kind: "unknown" },
                    Member { sid: "S-1-12-1-1-2-3-4".into(), name: None, kind: "unknown" },
                ],
            }],
            rights: Some(vec![Right { name: "SeDebugPrivilege", holders: vec![Member { sid: "S-1-5-32-544".into(), name: Some("BUILTIN\\Administrators".into()), kind: "local group" }] }]),
            ..Default::default()
        };
        let r = records(&f);
        let line = |kind: &str, n: usize| {
            let rec = r.iter().filter(|x| x.kind == kind).nth(n).unwrap();
            rec.fields.iter().map(|(k, v)| format!("{k}={}", v.text())).collect::<Vec<_>>().join(" ")
        };
        assert!(line("JOIN", 0).starts_with("state=workgroup domain=- workgroup=- entra=-"), "{}", line("JOIN", 0));
        assert!(line("ACCOUNT", 0).contains("name=ann sid=S-1-5-21-1-2-3-1001 rid=1001 enabled=yes") && line("ACCOUNT", 0).contains("last_logon=1970-01-01T00:00:00Z groups=Administrators"), "{}", line("ACCOUNT", 0));
        assert_eq!(line("GROUP", 0), "name=Administrators sid=S-1-5-32-544 members=3 comment=");
        assert!(line("MEMBER", 0).ends_with("name=BOX\\ann sid=S-1-5-21-1-2-3-1001 kind=user origin=local"));
        assert!(line("MEMBER", 1).ends_with("name=- sid=S-1-5-21-9-9-9-512 kind=unknown origin=domain"));
        assert!(line("MEMBER", 2).ends_with("origin=Entra"));
        assert_eq!(line("RIGHT", 0), "name=SeDebugPrivilege holders=BUILTIN\\Administrators holder_sids=S-1-5-32-544");
        // No policy read, no rights read: no line pretends otherwise.
        assert!(!r.iter().any(|x| x.kind == "POLICY") && records(&Facts::default()).iter().all(|x| x.kind == "JOIN"));
    }
}
