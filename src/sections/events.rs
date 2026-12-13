//! `events`: what the event logs record in the look-back window that an intruder would cause.

use super::{Ctx, Out};
use crate::events::Facts;
use crate::json::Json;
use crate::model::Record;

pub fn records(f: &Facts) -> Vec<Record> {
    use crate::events::{LOG_BITS, LOG_CODE_INTEGRITY, LOG_DEFENDER, LOG_FIREWALL, LOG_POWERSHELL, LOG_RDP};
    let times = |e: &crate::events::Event| e.get("Times").parse::<i64>().unwrap_or(1);
    let count = |log: &str, id: u32| Json::Int(f.events.iter().filter(|e| e.log == log && e.id == id).map(times).sum());
    let security_read = !f.unread.iter().any(|u| u == "Security");
    let mut out = vec![Record {
        kind: "EVENTS",
        fields: vec![
            ("look_back_days", Json::Int(f.days.into())),
            ("log_cleared", Json::Int(f.events.iter().filter(|e| (e.id == 1102 && e.log == "Security") || (e.id == 104 && e.log == "System")).count() as i64)),
            ("accounts_created", count("Security", 4720)),
            ("accounts_deleted", count("Security", 4726)),
            ("group_additions", count("Security", 4732)),
            ("lockouts", count("Security", 4740)),
            ("services_installed", count("System", 7045)),
            ("failed_signins", count("Security", 4625)),
            ("remote_desktop_signins", if security_read { Json::Int(f.events.iter().filter(|e| e.log == "Security" && e.id == 4624 && e.get("LogonType") == "10").count() as i64) } else { Json::Null }),
            ("remote_desktop_sessions_from_its_own_log", if security_read { Json::Null } else { Json::Int(f.events.iter().filter(|e| e.log == LOG_RDP).count() as i64) }),
            ("network_signins_from_other_machines", Json::Int(f.events.iter().filter(|e| crate::events::from_another_machine(e)).count() as i64)),
            ("security_log_oldest_event", Json::opt(f.oldest.iter().find(|o| o.0 == "Security").map(|o| o.1.clone()))),
            ("system_log_oldest_event", Json::opt(f.oldest.iter().find(|o| o.0 == "System").map(|o| o.1.clone()))),
            ("powershell_log_oldest_event", Json::opt(f.oldest.iter().find(|o| o.0 == LOG_POWERSHELL).map(|o| o.1.clone()))),
            ("defender_log_oldest_event", Json::opt(f.oldest.iter().find(|o| o.0 == LOG_DEFENDER).map(|o| o.1.clone()))),
            ("powershell_blocks_flagged", count(LOG_POWERSHELL, 4104)),
            ("powershell_blocks_set_aside_as_windows_own", Json::Int(f.stock_scripts.into())),
            ("explicit_credentials_elsewhere", count("Security", 4648)),
            ("defender_settings_put_back", count(LOG_DEFENDER, 5013)),
            ("defender_protection_settings_changed", Json::Int(f.events.iter().filter(|e| e.log == LOG_DEFENDER && e.id == 5007 && crate::events::exclusion_added(e.get("New Value")).is_none()).count() as i64)),
            ("firewall_inbound_allow_rules_added", Json::Int(f.events.iter().filter(|e| e.log == LOG_FIREWALL).map(times).sum())),
            ("windows_installer_installs", Json::Int(f.events.iter().filter(|e| e.log == "Application" && e.id == 1033 && e.get("#4") == "0").map(times).sum())),
            ("windows_installer_failures", Json::Int(f.events.iter().filter(|e| e.log == "Application" && e.id == 1033 && e.get("#4") != "0").map(times).sum())),
            ("windows_installer_removals", count("Application", 1034)),
            ("bits_jobs_created", count(LOG_BITS, 3)),
            ("bits_transfers", count(LOG_BITS, 59)),
            ("loads_refused_into_protected_processes", count(LOG_CODE_INTEGRITY, 3033)),
            ("clock_jumps", count("System", 1)),
            ("logs_not_readable", Json::Arr(f.unread.iter().map(|u| Json::s(u.clone())).collect())),
            ("logs_not_on_this_machine", Json::Arr(f.absent.iter().map(|u| Json::s(u.clone())).collect())),
            ("more_than_read", Json::Arr(f.capped.iter().map(|u| Json::s(u.clone())).collect())),
        ],
    }];
    // Failed sign-ins are summed up in the finding; the rest are listed: what it is in words, the
    // facts as a sentence where one reads better, and the named values as the log gives them.
    for e in f.events.iter().filter(|e| !(e.log == "Security" && e.id == 4625) && !crate::events::from_another_machine(e)) {
        let keep = [
            "SubjectUserName", "SubjectDomainName", "TargetUserName", "TargetDomainName", "TargetSid", "MemberSid", "MemberName", "ServiceName", "ImagePath", "AccountName", "StartType", "IpAddress", "LogonType", "Threat Name", "Path", "Channel", "TaskName", "UserContext", "Old Value", "New Value", "SubcategoryGuid",
            "AuditPolicyChanges", "Indicators", "Parts", "Pair", "TargetServerName", "ProcessName", "User", "Address", "Changed Type", "Value", "RuleName", "ApplicationPath", "LocalPorts", "Profiles", "ModifyingApplication", "ModifyingUserName", "jobTitle", "jobOwner", "processPath", "name", "url", "NewTime", "OldTime",
            "FileNameBuffer", "ProcessNameBuffer", "File Name", "Process Name", "FilePath", "TargetUser", "#1", "#2", "#4", "#5", "WorkstationName", "CONSUMER", "ESS", "Namespace", "Times", "First",
        ];
        let detail = e.data.iter().filter(|(k, v)| keep.contains(&k.as_str()) && !v.is_empty() && v != "-" && v != "(NULL)").map(|(k, v)| format!("{k}={}", v.chars().take(600).collect::<String>())).collect::<Vec<_>>().join("; ");
        out.push(Record {
            kind: "EVENT",
            fields: vec![("log", Json::s(e.log)), ("id", Json::Int(e.id.into())), ("time", Json::s(e.time.clone())), ("what", Json::s(crate::events::what(e.log, e.id, e))), ("summary", Json::s(crate::events::summary(e))), ("detail", Json::s(detail)), ("times", Json::Int(times(e))), ("first", Json::opt(Some(e.get("First").to_string()).filter(|x| !x.is_empty())))],
        });
    }
    out
}

pub fn run(ctx: &Ctx, out: &mut Out) {
    #[cfg(windows)]
    {
        let facts = crate::win::events::collect(ctx.opts.days, &mut out.errors);
        out.records = records(&facts);
        out.findings = crate::events::judge(&facts);
    }
    #[cfg(not(windows))]
    {
        let _ = ctx;
        out.errors.push("not Windows: nothing read".into());
    }
}
