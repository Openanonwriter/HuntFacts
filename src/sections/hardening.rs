//! `hardening`: User Account Control, Secure Boot and isolation, the firewall's profiles and its
//! rules for programs in user-writable folders, services that widen the attack surface, what is
//! logged, where updates come from, printer driver installation, SmartScreen and script settings,
//! application control. Registry and service states only.
//!
//! Not here yet (PLAN.md): patch level, BitLocker, TPM, audit policy, certificates, Office macro
//! settings, and whether the Security log actually reaches back far enough.

use super::{Ctx, Out};
use crate::clock;
use crate::harden::{conversion_name, protection_name, Facts};
use crate::json::Json;
use crate::model::Record;

fn n(v: Option<u32>) -> Json {
    v.map_or(Json::Null, |x| Json::Int(x.into()))
}

fn on(v: Option<u32>) -> Json {
    v.map_or(Json::Null, |x| Json::Bool(x != 0))
}

/// The facts as report lines, in a fixed order.
pub fn records(f: &Facts, now: u64) -> Vec<Record> {
    let mut out = vec![
        Record { kind: "UAC", fields: vec![("enabled", on(f.enable_lua)), ("admin_prompt", n(f.consent_admin)), ("local_accounts_full_rights_remotely", Json::Bool(f.local_account_token_filter == Some(1)))] },
        Record {
            kind: "BOOT",
            fields: vec![("secure_boot", on(f.secure_boot)), ("memory_integrity_configured", on(f.memory_integrity_enabled)), ("credential_guard_configured", n(f.credential_guard))],
        },
    ];
    if let Some(running) = &f.vbs_running {
        out.push(Record { kind: "VBS", fields: vec![("memory_integrity_running", Json::Bool(running.contains(&2))), ("credential_guard_running", Json::Bool(running.contains(&1))), ("services_running", Json::Arr(running.iter().map(|s| Json::Int(*s)).collect()))] });
    }
    match &f.tpm {
        Some(Some(t)) => out.push(Record { kind: "TPM", fields: vec![("present", Json::Bool(true)), ("enabled", t.enabled.map_or(Json::Null, Json::Bool)), ("activated", t.activated.map_or(Json::Null, Json::Bool)), ("spec", Json::s(t.spec.clone()))] }),
        Some(None) => out.push(Record { kind: "TPM", fields: vec![("present", Json::Bool(false)), ("enabled", Json::Null), ("activated", Json::Null), ("spec", Json::s(""))] }),
        None => {}
    }
    if let Some(made) = &f.shadow_copies {
        let when = |t: Option<&u64>| t.filter(|t| **t > 0).map_or(Json::Null, |t| Json::s(crate::clock::iso(*t)));
        out.push(Record { kind: "SHADOWCOPIES", fields: vec![("kept", Json::Int(made.len() as i64)), ("oldest", when(made.first())), ("newest", when(made.last()))] });
    }
    for v in f.volumes.iter().flatten() {
        out.push(Record {
            kind: "BITLOCKER",
            fields: vec![
                ("drive", Json::s(v.drive.clone())),
                ("kind", Json::s(match v.kind { Some(0) => "system", Some(1) => "fixed data", Some(2) => "removable", _ => "unknown" })),
                ("protection", Json::s(protection_name(v.protection))),
                ("status", Json::s(conversion_name(v.conversion))),
            ],
        });
    }
    if let Some(count) = f.updates_listed {
        out.push(Record {
            kind: "UPDATE",
            fields: vec![
                ("newest", Json::opt(f.last_update.as_ref().map(|u| u.0.clone()))),
                ("installed", f.last_update.as_ref().map_or(Json::Null, |u| Json::s(clock::iso(u.1)[..10].to_string()))),
                ("days_ago", f.last_update.as_ref().map_or(Json::Null, |u| Json::Int((now.saturating_sub(u.1) / 86_400) as i64))),
                ("updates_listed", Json::Int(count.into())),
            ],
        });
    }
    for p in &f.profiles {
        out.push(Record {
            kind: "FIREWALL",
            fields: vec![("profile", Json::s(p.name)), ("enabled", on(p.enabled)), ("inbound_default", Json::s(match p.default_inbound { Some(0) => "allow", Some(_) => "block", None => "block (not set: Windows blocks by default)" })), ("set_by", Json::s(p.source))],
        });
    }
    if let Some(rules) = &f.rules {
        // Listed one by one only where the program is missing: the rule opens the firewall for
        // whatever is put at that path. Rules that differ only in protocol or port show once.
        let mut missing: Vec<(String, String, String)> =
            rules.iter().filter(|r| r.app_exists == Some(false)).map(|r| (if r.name.is_empty() { r.id.clone() } else { r.name.clone() }, r.profiles.join(", "), r.app.clone())).collect();
        missing.sort_by_key(|m| (m.2.to_lowercase(), m.0.to_lowercase(), m.1.clone()));
        missing.dedup_by(|a, b| a.2.eq_ignore_ascii_case(&b.2) && a.0 == b.0 && a.1 == b.1);
        out.push(Record {
            kind: "FWRULES",
            fields: vec![
                ("inbound_allow_for_a_program", Json::Int(rules.len() as i64)),
                ("program_missing", Json::Int(rules.iter().filter(|r| r.app_exists == Some(false)).count() as i64)),
                ("program_could_not_be_checked", Json::Int(rules.iter().filter(|r| r.app_exists.is_none()).count() as i64)),
            ],
        });
        for (name, profiles, program) in missing {
            out.push(Record { kind: "FWRULE", fields: vec![("name", Json::s(name)), ("profiles", Json::s(if profiles.is_empty() { "all".to_string() } else { profiles })), ("program", Json::s(program)), ("program_exists", Json::Bool(false))] });
        }
    }
    for s in &f.services {
        out.push(Record { kind: "SERVICE", fields: vec![("name", Json::s(s.name)), ("state", Json::s(s.state)), ("start", Json::s(s.start))] });
    }
    out.push(Record {
        kind: "LOGGING",
        fields: vec![
            ("security_log_max_mb", f.security_log_max_bytes.map_or(Json::Null, |b| Json::Int((b as f64 / 1_048_576.0).round() as i64))),
            ("powershell_script_blocks", on(f.script_block_logging)),
            ("powershell_modules", on(f.module_logging)),
            ("powershell_transcripts", on(f.transcription)),
            ("command_line_in_process_events", on(f.command_line_in_events)),
        ],
    });
    out.push(Record { kind: "UPDATES", fields: vec![("wsus_server", Json::opt(f.wsus_server.clone())), ("wsus_in_use", on(f.use_wsus))] });
    out.push(Record { kind: "PRINTING", fields: vec![("driver_install_admins_only", on(f.point_and_print_admins_only)), ("no_warning_on_install", on(f.point_and_print_no_warning))] });
    out.push(Record {
        kind: "SCRIPTS",
        fields: vec![
            ("smartscreen_policy", n(f.smartscreen_policy)),
            ("smartscreen_explorer", Json::opt(f.smartscreen_explorer.clone())),
            ("powershell_execution_policy", Json::opt(f.execution_policy.clone())),
            ("execution_policy_set_by", Json::s(if f.execution_policy.is_some() { f.execution_policy_source } else { "" })),
            ("script_host", on(f.script_host_enabled)),
        ],
    });
    for a in f.audit.iter().flatten() {
        out.push(Record { kind: "AUDIT", fields: vec![("subcategory", Json::s(a.name.clone())), ("success", Json::Bool(a.success)), ("failure", Json::Bool(a.failure)), ("id", Json::s(a.guid.clone()))] });
    }
    for m in &f.macros {
        out.push(Record {
            kind: "OFFICE",
            fields: vec![
                ("user_sid", Json::s(m.user_sid.clone())),
                ("app", Json::s(format!("{} {}", m.app, m.version))),
                ("macros", Json::s(match m.value { 1 => "run all", 2 => "ask", 3 => "signed only", 4 => "none", _ => "unknown" })),
                ("value", Json::Int(m.value.into())),
                ("set_by", Json::s(m.source)),
            ],
        });
    }
    for r in &f.roots {
        out.push(Record {
            kind: "ROOTCERT",
            fields: vec![("store", Json::s(r.store)), ("subject", Json::s(r.subject.clone())), ("issuer", Json::s(r.issuer.clone())), ("expires", r.not_after.map_or(Json::Null, |t| Json::s(clock::iso(t)[..10].to_string()))), ("sha1", Json::s(r.sha1.clone())), ("private_key_on_machine", Json::Bool(r.key_on_machine))],
        });
    }
    out.push(Record {
        kind: "APPCONTROL",
        fields: vec![("applocker_rules", Json::Int(f.applocker_rules.into())), ("wdac_policy_files", Json::Int(f.wdac_policies.into())), ("software_restriction_rules", Json::Int(f.software_restriction_rules.into()))],
    });
    out
}

pub fn run(ctx: &Ctx, out: &mut Out) {
    let _ = ctx;
    #[cfg(windows)]
    {
        let facts = crate::win::harden::collect(&mut out.errors);
        let now = clock::unix_now();
        out.records = records(&facts, now);
        let admins = crate::win::ident::escalation_context();
        out.records.extend(crate::harden::escalations(&facts).iter().map(|s| crate::escalate::record(s, &admins)));
        out.findings = crate::harden::judge(&facts, now);
    }
    #[cfg(not(windows))]
    out.errors.push("not Windows: nothing read".into());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harden::{Audit, Macro, Profile, Root, Rule, Service, Tpm, Volume};

    #[test]
    fn lines() {
        let f = Facts {
            enable_lua: Some(1),
            consent_admin: Some(5),
            secure_boot: Some(1),
            profiles: vec![Profile { name: "Public", enabled: Some(1), default_inbound: Some(1), source: "local" }],
            rules: Some(vec![
                Rule { id: "{1}".into(), name: "Core".into(), profiles: vec![], app: r"C:\Windows\System32\svchost.exe".into(), app_exists: Some(true) },
                Rule { id: "{2}".into(), name: String::new(), profiles: vec!["Public".into()], app: r"C:\Users\ann\gone.exe".into(), app_exists: Some(false) },
                Rule { id: "{2}".into(), name: String::new(), profiles: vec!["Public".into()], app: r"c:\users\ann\GONE.exe".into(), app_exists: Some(false) },
                Rule { id: "{3}".into(), name: "Locked".into(), profiles: vec![], app: r"C:\Users\bob\x.exe".into(), app_exists: None },
            ]),
            services: vec![Service { name: "Spooler", state: "running", start: "automatic" }],
            security_log_max_bytes: Some(20_971_520),
            execution_policy: Some("RemoteSigned".into()),
            execution_policy_source: "local",
            wdac_policies: 2,
            ..Default::default()
        };
        let t: Vec<String> = records(&f, 0).iter().map(|r| format!("{} {}", r.kind, r.fields.iter().map(|(k, v)| format!("{k}={}", v.text())).collect::<Vec<_>>().join(" "))).collect();
        assert_eq!(t, [
            "UAC enabled=yes admin_prompt=5 local_accounts_full_rights_remotely=no",
            "BOOT secure_boot=yes memory_integrity_configured=- credential_guard_configured=-",
            "FIREWALL profile=Public enabled=yes inbound_default=block set_by=local",
            "FWRULES inbound_allow_for_a_program=4 program_missing=2 program_could_not_be_checked=1",
            r"FWRULE name={2} profiles=Public program=C:\Users\ann\gone.exe program_exists=no",
            "SERVICE name=Spooler state=running start=automatic",
            "LOGGING security_log_max_mb=20 powershell_script_blocks=- powershell_modules=- powershell_transcripts=- command_line_in_process_events=-",
            "UPDATES wsus_server=- wsus_in_use=-",
            "PRINTING driver_install_admins_only=- no_warning_on_install=-",
            "SCRIPTS smartscreen_policy=- smartscreen_explorer=- powershell_execution_policy=RemoteSigned execution_policy_set_by=local script_host=-",
            "APPCONTROL applocker_rules=0 wdac_policy_files=2 software_restriction_rules=0",
        ]);
        // What comes from WMI, the audit policy, the certificate stores and Office.
        let now = 1_796_593_205;
        let f = Facts {
            vbs_running: Some(vec![2]),
            tpm: Some(Some(Tpm { enabled: Some(true), activated: Some(true), spec: "2.0, 0, 1.59".into() })),
            volumes: Some(vec![Volume { drive: "C:".into(), kind: Some(0), protection: Some(1), conversion: Some(1) }]),
            last_update: Some(("KB5070000".into(), now - 3 * 86_400)),
            updates_listed: Some(7),
            audit: Some(vec![Audit { guid: "0cce9215-69ae-11d9-bed3-505054503030".into(), name: "Logon".into(), success: true, failure: false }]),
            macros: vec![Macro { user_sid: "S-1-5-21-1-2-3-1001".into(), app: "Excel".into(), version: "16.0".into(), value: 1, source: "policy" }],
            roots: vec![Root { store: "group policy", subject: "Corp Root CA".into(), issuer: "Corp Root CA".into(), sha1: "ab".repeat(20), not_after: Some(now), key_on_machine: false }],
            rules: None,
            ..Default::default()
        };
        let t: Vec<String> = records(&f, now).iter().map(|r| format!("{} {}", r.kind, r.fields.iter().map(|(k, v)| format!("{k}={}", v.text())).collect::<Vec<_>>().join(" "))).collect();
        for want in [
            "VBS memory_integrity_running=yes credential_guard_running=no services_running=2",
            "TPM present=yes enabled=yes activated=yes spec=2.0, 0, 1.59",
            "BITLOCKER drive=C: kind=system protection=on status=fully encrypted",
            "UPDATE newest=KB5070000 installed=2026-12-03 days_ago=3 updates_listed=7",
            "AUDIT subcategory=Logon success=yes failure=no id=0cce9215-69ae-11d9-bed3-505054503030",
            "OFFICE user_sid=S-1-5-21-1-2-3-1001 app=Excel 16.0 macros=run all value=1 set_by=policy",
            "ROOTCERT store=group policy subject=Corp Root CA issuer=Corp Root CA expires=2026-12-06 sha1=abababababababababababababababababababab private_key_on_machine=no",
        ] {
            assert!(t.iter().any(|l| l == want), "missing: {want}\n{t:#?}");
        }
    }
}
