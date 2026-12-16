//! `persistence`: everything that starts by itself. Services, Run keys, startup folders,
//! scheduled tasks, WMI event subscriptions, and the registry values and system programs that
//! hook into sign-in, every process or the boot. Windows' own services and tasks run to hundreds
//! and are the same everywhere, so they are counted; everything else gets a line.

use super::{Ctx, Out};
use crate::json::Json;
use crate::model::Record;
use crate::persist::{suspicious, windows_signed, Facts};

pub fn records(f: &Facts) -> Vec<Record> {
    let count = |kind: &str| Json::Int(f.autoruns.iter().filter(|a| a.kind == kind).count() as i64);
    let mut out = vec![Record {
        kind: "PERSISTENCE",
        fields: vec![
            ("services", count("service")),
            ("run_key_entries", count("run key")),
            ("startup_folder_files", count("startup folder")),
            ("task_actions", count("scheduled task")),
            ("wmi_subscriptions", count("wmi subscription")),
            ("active_setup_entries", count("active setup")),
            ("print_monitors_and_processors", Json::Int(f.autoruns.iter().filter(|a| matches!(a.kind, "print monitor" | "print processor")).count() as i64)),
            ("time_providers", count("time provider")),
            ("netsh_helpers", count("netsh helper")),
            ("winsock_providers", count("winsock provider")),
            ("shell_extension_libraries", count("shell extension")),
            ("logon_scripts", count("logon script")),
            ("office_addins", count("office add-in")),
            ("office_addins_loading_at_start", Json::Int(f.autoruns.iter().filter(|a| a.kind == "office add-in" && a.enabled).count() as i64)),
            ("office_startup_files", count("office startup file")),
            ("tasks_with_a_stored_password", Json::Int(f.autoruns.iter().filter(|a| a.stored_password).count() as i64)),
            ("switched_off_in_the_startup_list", Json::Int(f.autoruns.iter().filter(|a| !a.enabled && matches!(a.kind, "run key" | "startup folder")).count() as i64)),
            ("hooks_not_as_shipped", Json::Int(f.hooks.iter().filter(|h| h.odd).count() as i64)),
            ("ran_out_of_time", Json::Bool(f.out_of_time)),
        ],
    }];
    for h in &f.hooks {
        out.push(Record { kind: "HOOK", fields: vec![("what", Json::s(h.what)), ("value", Json::s(h.value.clone())), ("normal", Json::s(h.normal)), ("as_shipped", Json::Bool(!h.odd)), ("where", Json::s(h.location.clone()))] });
    }
    for c in &f.com {
        out.push(Record { kind: "COMOVERRIDE", fields: vec![("scope", Json::s(c.scope.clone())), ("clsid", Json::s(c.clsid.clone())), ("loads", Json::s(c.target.clone())), ("machine_loads", Json::s(c.machine_target.clone())), ("exists", c.exists.map_or(Json::Null, Json::Bool))] });
    }
    for p in &f.places {
        out.push(Record { kind: "PLACE", fields: vec![("what", Json::s(p.what)), ("writable_by", Json::Arr(p.writers.iter().map(|w| Json::s(w.clone())).collect())), ("where", Json::s(p.location.clone()))] });
    }
    for p in &f.ps_profiles {
        out.push(Record { kind: "PSPROFILE", fields: vec![("path", Json::s(p.path.clone())), ("scope", Json::s(p.scope)), ("size", Json::Int(p.size as i64))] });
    }
    for a in &f.autoruns {
        let reasons = suspicious(&a.command);
        let windows = windows_signed(a.signature, a.signer.as_deref());
        // Services, tasks and system libraries that are Windows' own, in order and unremarkable, are only counted.
        let plain = (matches!(a.kind, "service" | "scheduled task" | "active setup" | "shell extension") || (a.kind == "office add-in" && a.signer.as_deref().is_some_and(|s| s.starts_with("Microsoft "))) || crate::persist::SYSTEM_LIBRARIES.iter().any(|l| l.0 == a.kind)) && windows && reasons.is_empty() && a.writers.is_empty() && a.entry_writers.is_empty() && a.folder_writers.is_empty() && a.plantable_prefixes.is_empty();
        if plain {
            continue;
        }
        out.push(Record {
            kind: "AUTORUN",
            fields: vec![
                ("kind", Json::s(a.kind)),
                ("name", Json::s(a.name.clone())),
                ("scope", Json::s(a.scope.clone())),
                ("account", Json::s(a.account.clone())),
                ("enabled", Json::Bool(a.enabled)),
                ("starts", Json::s(a.starts.clone())),
                ("stored_password", Json::Bool(a.stored_password)),
                ("state", Json::s(a.state)),
                ("command", Json::s(a.command.clone())),
                ("target", Json::s(a.target.clone())),
                ("exists", a.exists.map_or(Json::Null, Json::Bool)),
                ("signature", Json::s(a.signature)),
                ("signer", Json::opt(a.signer.clone())),
                ("writable_by", Json::Arr(a.writers.iter().map(|w| Json::s(w.clone())).collect())),
                ("folder_writable_by", Json::Arr(a.folder_writers.iter().map(|w| Json::s(w.clone())).collect())),
                ("settings_changeable_by", Json::Arr(a.entry_writers.iter().map(|w| Json::s(w.clone())).collect())),
                ("note", Json::s(reasons.join("; "))),
                ("where", Json::s(a.location.clone())),
            ],
        });
    }
    out
}

pub fn run(ctx: &Ctx, out: &mut Out) {
    #[cfg(windows)]
    {
        let mut facts = crate::win::persist::collect(ctx.budget, &mut out.errors);
        out.records = records(&facts);
        let admins = crate::win::ident::escalation_context();
        facts.nobody = admins.empty_groups.clone();
        facts.admins = admins.admins.clone();
        facts.privileged = ctx.privileged.to_vec();
        out.records.extend(crate::persist::escalations(&facts).iter().map(|s| crate::escalate::record(s, &admins)));
        out.findings = crate::persist::judge(&facts);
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
    use crate::persist::{Autorun, Hook};

    #[test]
    fn lines() {
        let own = Autorun { kind: "service", name: "EventLog".into(), scope: "machine".into(), command: r"C:\WINDOWS\System32\svchost.exe -k x".into(), target: r"C:\WINDOWS\System32\wevtsvc.dll".into(), exists: Some(true), signature: "catalog", signer: Some("Microsoft Windows".into()), enabled: true, state: "running", ..Default::default() };
        let other = Autorun {
            kind: "run key",
            name: "Updater".into(),
            location: r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            scope: "machine".into(),
            command: "powershell -enc AAAA".into(),
            target: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
            exists: Some(true),
            signature: "catalog",
            signer: Some("Microsoft Windows".into()),
            enabled: true,
            ..Default::default()
        };
        let f = Facts { autoruns: vec![own, other], hooks: vec![Hook { what: "Winlogon Shell", location: r"HKLM\x".into(), value: "explorer.exe".into(), normal: "explorer.exe", odd: false }], out_of_time: false, ..Default::default() };
        let t: Vec<String> = records(&f).iter().map(|r| format!("{} {}", r.kind, r.fields.iter().map(|(k, v)| format!("{k}={}", v.text())).collect::<Vec<_>>().join(" "))).collect();
        assert_eq!(t, [
            "PERSISTENCE services=1 run_key_entries=1 startup_folder_files=0 task_actions=0 wmi_subscriptions=0 active_setup_entries=0 print_monitors_and_processors=0 time_providers=0 netsh_helpers=0 winsock_providers=0 shell_extension_libraries=0 logon_scripts=0 office_addins=0 office_addins_loading_at_start=0 office_startup_files=0 tasks_with_a_stored_password=0 switched_off_in_the_startup_list=0 hooks_not_as_shipped=0 ran_out_of_time=no",
            r"HOOK what=Winlogon Shell value=explorer.exe normal=explorer.exe as_shipped=yes where=HKLM\x",
            r"AUTORUN kind=run key name=Updater scope=machine account= enabled=yes starts= stored_password=no state= command=powershell -enc AAAA target=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe exists=yes signature=catalog signer=Microsoft Windows writable_by= folder_writable_by= settings_changeable_by= note=PowerShell given its commands in encoded form where=HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
        ]);
    }
}
