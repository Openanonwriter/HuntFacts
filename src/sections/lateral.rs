//! `lateral`: the network settings that decide how easily a sign-in on this machine is captured,
//! passed on or reused elsewhere, and what this machine offers to the network.

use super::{Ctx, Out};
use crate::json::Json;
use crate::lateral::Facts;
use crate::model::Record;

pub fn records(f: &Facts) -> Vec<Record> {
    let num = |v: Option<u32>| v.map_or(Json::Null, |n| Json::Int(n.into()));
    let mut out = vec![Record {
        kind: "NETSETTINGS",
        fields: vec![
            ("domain", Json::s(f.domain.clone())),
            ("windows_build", Json::Int(f.build.into())),
            ("smb_server_signing_required", num(f.smb_server_signing)),
            ("smb_client_signing_required", num(f.smb_client_signing)),
            ("smb1", num(f.smb1)),
            ("llmnr_policy", num(f.llmnr_policy)),
            ("netbios_interfaces", Json::Int(f.netbios.len() as i64)),
            ("netbios_off_on", Json::Int(f.netbios.iter().filter(|(_, v)| *v == Some(2)).count() as i64)),
            ("lm_compatibility_level", num(f.lm_level)),
            ("restrict_anonymous", num(f.restrict_anonymous)),
            ("everyone_includes_anonymous", num(f.everyone_includes_anonymous)),
            ("rdp_denied", num(f.rdp_deny)),
            ("rdp_nla", num(f.rdp_nla)),
            ("laps_configured", Json::Bool(f.laps)),
            ("insecure_guest_logons", num(f.insecure_guest)),
            ("limit_blank_password_use", num(f.blank_passwords_remote)),
            ("no_lm_hash", num(f.no_lm_hash)),
            ("null_session_entries", Json::Int(f.null_session.len() as i64)),
            ("remote_assistance", num(f.remote_assistance)),
            ("rdp_security_layer", num(f.rdp_security_layer)),
            ("winrm_basic", num(f.winrm_basic)),
            ("winrm_unencrypted", num(f.winrm_unencrypted)),
            ("winrm_running", Json::Bool(f.winrm_running)),
            ("winrm_trusted_hosts", Json::s(f.winrm_trusted_hosts.clone())),
            ("winrm_credssp", num(f.winrm_credssp)),
            ("winrm_http_listener", Json::Bool(f.winrm_http_listener)),
            ("winrm_https_listener", Json::Bool(f.winrm_https_listener)),
            ("port_forwarding_rules", Json::Int(f.port_proxy.len() as i64)),
            ("hosts_entries", Json::Int(f.hosts.len() as i64)),
            ("proxies", Json::Int(f.proxies.len() as i64)),
            ("mapped_drives", Json::Int(f.mapped_drives.len() as i64)),
            ("rdp_restricted_admin_value", num(f.rdp_restricted_admin)),
            ("rdp_shadow_policy", num(f.rdp_shadow)),
            ("wifi_networks_saved", Json::Int(f.wifi.iter().filter(|w| !w.adapter.is_empty()).count() as i64)),
            ("wifi_networks_of_adapters_no_longer_here", Json::Int(f.wifi.iter().filter(|w| w.adapter.is_empty()).count() as i64)),
            ("wifi_profiles_not_read", Json::Int(f.wifi_unread as i64)),
            ("wifi_profiles_for_this_machine_as_access_point", Json::Int(f.wifi_hosted as i64)),
            ("connections_open", Json::Int(f.connections.len() as i64)),
            ("connections_to_the_internet", Json::Int(f.connections.iter().filter(|c| crate::events::public_address(&c.remote)).count() as i64)),
            ("ldap_client_signing", num(f.ldap_client_signing)),
            ("kerberos_encryption_types_policy", num(f.kerberos_types)),
            ("ntlm_min_client_security", num(f.ntlm_min_client)),
            ("ntlm_min_server_security", num(f.ntlm_min_server)),
            ("ntlm_outgoing_restriction", num(f.ntlm_restrict_sending)),
        ],
    }];
    for (name, path) in &f.shares {
        out.push(Record { kind: "SHARE", fields: vec![("name", Json::s(name.clone())), ("path", Json::s(path.clone()))] });
    }
    let ssh = &f.ssh;
    out.push(Record {
        kind: "SSH",
        fields: vec![
            ("server_installed", Json::Bool(ssh.server_installed)),
            ("server_state", Json::s(ssh.server_state)),
            ("server_start", Json::s(ssh.server_start)),
            ("other_servers", Json::s(ssh.other_servers.iter().map(|(n, st)| format!("{n} ({st})")).collect::<Vec<_>>().join(", "))),
            ("listening_on_22", Json::Bool(f.listeners.iter().any(|l| l.proto == "tcp" && l.port == 22))),
            ("client_installed", Json::Bool(ssh.client_installed)),
            ("agent", Json::s(if ssh.agent.0.is_empty() { "not installed".to_string() } else { format!("{}, start {}", ssh.agent.0, ssh.agent.1) })),
            ("passwords_accepted", ssh.config.as_ref().map_or(Json::Null, |c| Json::Bool(c.password))),
            ("administrator_keys", ssh.admin_keys.map_or(Json::Null, |n| Json::Int(n as i64))),
            ("users_with_keys", Json::Int(ssh.user_keys.len() as i64)),
        ],
    });
    // The firewall profiles themselves are the hardening section's FIREWALL records.
    for (what, seen) in crate::lateral::in_order(f) {
        out.push(Record { kind: "OK", fields: vec![("what", Json::s(what)), ("seen", Json::s(seen))] });
    }
    for n in &f.networks {
        out.push(Record { kind: "NETWORK", fields: vec![("name", Json::s(n.name.clone())), ("set_as", Json::s(n.category)), ("last_connected", Json::s(n.last.clone()))] });
    }
    for c in &f.ssh_clients {
        out.push(Record {
            kind: "SSHCLIENT",
            fields: vec![("user", Json::s(c.user.clone())), ("has_connected_to", Json::Arr(c.hosts.iter().map(|h| Json::s(h.clone())).collect())), ("hashed_entries", Json::Int(c.hashed as i64)), ("set_up", Json::Arr(c.configured.iter().map(|h| Json::s(h.clone())).collect())), ("protections_off", Json::Arr(c.weak.iter().map(|h| Json::s(h.clone())).collect()))],
        });
    }
    for c in &f.connections {
        out.push(Record {
            kind: "CONNECTION",
            fields: vec![("process", Json::s(c.process.clone())), ("pid", Json::Int(c.pid.into())), ("remote_address", Json::s(c.remote.clone())), ("remote_port", Json::Int(c.remote_port.into())), ("local_port", Json::Int(c.local_port.into())), ("internet", Json::Bool(crate::events::public_address(&c.remote)))],
        });
    }
    for w in &f.wifi {
        out.push(Record {
            kind: "WIFI",
            fields: vec![("name", Json::s(w.name.clone())), ("security", Json::s(w.security())), ("authentication", Json::s(w.authentication.clone())), ("encryption", Json::s(w.encryption.clone())), ("joined_by_itself", Json::Bool(w.auto)), ("hidden_network", Json::Bool(w.hidden)), ("adapter", Json::s(if w.adapter.is_empty() { "(an adapter no longer in this machine)".to_string() } else { w.adapter.clone() }))],
        });
    }
    for a in &f.share_access {
        out.push(Record { kind: "SHAREACCESS", fields: vec![("name", Json::s(a.name.clone())), ("changeable_by", Json::Arr(a.writers.iter().map(|w| Json::s(w.clone())).collect())), ("readable_by", Json::Arr(a.readers.iter().map(|w| Json::s(w.clone())).collect()))] });
    }
    out.push(Record { kind: "PIPES", fields: vec![("listed", Json::Int(f.pipe_counts.listed as i64)), ("permissions_read", Json::Int(f.pipe_counts.opened as i64)), ("single_client_pipes_not_opened", Json::Int(f.pipe_counts.single_instance_not_opened as i64))] });
    for p in &f.weak_pipes {
        out.push(Record { kind: "WEAKPIPE", fields: vec![("name", Json::s(p.name.clone())), ("writable_by", Json::s(p.writers.join(", "))), ("owner", Json::s(p.owner_process.clone()))] });
    }
    for l in &f.listeners {
        let (name, risky) = crate::lateral::port_name(l.port);
        out.push(Record {
            kind: "LISTEN",
            fields: vec![("proto", Json::s(l.proto)), ("address", Json::s(l.addr.clone())), ("port", Json::Int(l.port.into())), ("process", Json::s(l.process.clone())), ("services", Json::s(l.services.join(","))), ("pid", Json::Int(l.pid.into())), ("usually", Json::s(name)), ("open_to_network", Json::Bool(l.open_to_network())), ("firewall", Json::s(if l.proto == "tcp" && l.open_to_network() { crate::lateral::firewall_note(l, &f.fw_rules, &f.fw_profiles) } else { String::new() })), ("should_not_face_a_network", Json::Bool(risky))],
        });
    }
    out
}

pub fn run(ctx: &Ctx, out: &mut Out) {
    let _ = ctx;
    #[cfg(windows)]
    {
        let facts = crate::win::lateral::collect();
        out.records = records(&facts);
        out.findings = crate::lateral::judge(&facts);
    }
    #[cfg(not(windows))]
    out.errors.push("not Windows: nothing read".into());
}
