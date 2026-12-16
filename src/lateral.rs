//! Ways from this machine to others, and from others to this one: the network settings that
//! decide how easily a sign-in is captured, replayed or reused. Registry settings only; the
//! judgement is here and is tested on any machine.

use crate::model::{Finding, Severity};

#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// The domain this machine is joined to; empty for a workgroup machine.
    pub domain: String,
    /// The Windows build number (26100 is Windows 11 24H2); 0 when not known.
    pub build: u32,
    /// The file server requires signed connections (RequireSecuritySignature).
    pub smb_server_signing: Option<u32>,
    pub smb_client_signing: Option<u32>,
    /// SMB version 1 on the server side: Some(1) when turned on explicitly.
    pub smb1: Option<u32>,
    /// Policy EnableMulticast: 0 turns LLMNR off.
    pub llmnr_policy: Option<u32>,
    /// NetBIOS over TCP/IP per network interface: 2 is off.
    pub netbios: Vec<(String, Option<u32>)>,
    /// LmCompatibilityLevel: below 3 the machine still sends the old, crackable answers.
    pub lm_level: Option<u32>,
    pub restrict_anonymous: Option<u32>,
    pub everyone_includes_anonymous: Option<u32>,
    /// fDenyTSConnections: 0 means Remote Desktop accepts connections.
    pub rdp_deny: Option<u32>,
    /// Network Level Authentication for Remote Desktop: 0 is off.
    pub rdp_nla: Option<u32>,
    /// A password-rotation product for the local administrator is configured (Windows LAPS or the older one).
    pub laps: bool,
    /// Shared folders: (name, path).
    pub shares: Vec<(String, String)>,
    /// For each shared folder whose permissions could be read: who below administrator level
    /// may change files through it, and who may read.
    pub share_access: Vec<ShareAccess>,
    /// Everything waiting for connections.
    pub listeners: Vec<Listener>,
    /// LanmanWorkstation AllowInsecureGuestAuth: 1 lets this machine use shares as a guest, unasked.
    pub insecure_guest: Option<u32>,
    /// Lsa LimitBlankPasswordUse: 0 lets accounts without a password sign in over the network.
    pub blank_passwords_remote: Option<u32>,
    /// Lsa NoLMHash: 0 keeps the old, easily cracked form of every password.
    pub no_lm_hash: Option<u32>,
    /// Shares and pipes open to connections without any sign-in (NullSessionShares, NullSessionPipes).
    pub null_session: Vec<String>,
    /// Remote Assistance: fAllowToGetHelp = 1 lets a helper be invited in.
    pub remote_assistance: Option<u32>,
    /// Remote Desktop's weakest accepted protection: SecurityLayer 0 is the old RDP encryption only.
    pub rdp_security_layer: Option<u32>,
    /// Windows Remote Management service settings by policy or locally: (AllowBasic, AllowUnencrypted).
    pub winrm_basic: Option<u32>,
    pub winrm_unencrypted: Option<u32>,
    /// The WinRM service is running.
    pub winrm_running: bool,
    /// WinRM TrustedHosts: machines allowed to authenticate with NTLM. "*" means everybody.
    pub winrm_trusted_hosts: String,
    /// WinRM CredSSP: credential delegation to the remote machine.
    pub winrm_credssp: Option<u32>,
    /// WinRM HTTP listener configured (port 5985).
    pub winrm_http_listener: bool,
    /// WinRM HTTPS listener configured (port 5986).
    pub winrm_https_listener: bool,
    /// Firewall profile defaults: (profile, enabled, default_inbound_action).
    /// default_inbound_action: 0 = allow, 1 = block.
    pub fw_profiles: Vec<FwProfile>,
    /// Port forwarding set with `netsh interface portproxy`: "listen address:port -> target address:port".
    pub port_proxy: Vec<String>,
    /// Entries of the hosts file that are not comments: (address, names).
    pub hosts: Vec<(String, String)>,
    /// Proxy settings: (whose: "machine" or "user S-1-...", what: the proxy server or the script address).
    pub proxies: Vec<(String, String)>,
    /// Network drives users have mapped: (user SID, letter, remote path).
    pub mapped_drives: Vec<(String, String, String)>,
    /// SSH on this machine.
    pub ssh: Ssh,
    /// Networks this machine remembers, with how each is classed.
    pub networks: Vec<Network>,
    /// Enabled inbound allow rules of the firewall. None: they could not be read.
    pub fw_rules: Option<Vec<FwRule>>,
    /// `DisableRestrictedAdmin` under Lsa: 0 means Remote Desktop accepts Restricted Admin sign-ins.
    pub rdp_restricted_admin: Option<u32>,
    /// The shadowing policy: 2 and 4 let sessions be controlled or watched without consent.
    pub rdp_shadow: Option<u32>,
    /// TCP connections open at the moment of the run.
    pub connections: Vec<Connection>,
    /// Each user's SSH client: where it has connected and how it is set.
    pub ssh_clients: Vec<SshClient>,
    /// `LDAPClientIntegrity`: 0 none, 1 signs when the server can (the default), 2 always.
    pub ldap_client_signing: Option<u32>,
    /// Kerberos encryption types allowed by policy, as a bit mask; None when no policy sets them.
    pub kerberos_types: Option<u32>,
    /// Minimum session security for NTLM, as client and as server (bit masks).
    pub ntlm_min_client: Option<u32>,
    pub ntlm_min_server: Option<u32>,
    /// Whether outgoing NTLM is limited: 0 or not set allows all, 1 audits, 2 refuses.
    pub ntlm_restrict_sending: Option<u32>,
    /// Saved Wi-Fi networks, and how many profile files could not be read.
    pub wifi: Vec<Wifi>,
    pub wifi_unread: usize,
    /// Profiles that make this machine itself a Wi-Fi access point (Wi-Fi Direct, mobile hotspot).
    pub wifi_hosted: usize,
    /// Named pipes whose permissions let non-administrators write to them.
    pub weak_pipes: Vec<WeakPipe>,
    /// How many pipes there were and how many were looked at.
    pub pipe_counts: PipeCounts,
}

/// Named pipes: how many exist, how many had their permissions read, and how many were left
/// alone because opening one would take the place of the single client it waits for.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PipeCounts {
    pub listed: usize,
    pub opened: usize,
    pub single_instance_not_opened: usize,
}

/// One of the three firewall profiles: Domain, Private, Public.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FwProfile {
    pub name: &'static str,
    /// Whether the profile is enabled (the firewall is on for this profile).
    pub enabled: bool,
    /// The default action for inbound connections: true = block (safe), false = allow (dangerous).
    pub default_inbound_block: bool,
}

/// A named pipe with permissions that non-administrators can open for writing.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WeakPipe {
    pub name: String,
    /// Who below administrator level can write.
    pub writers: Vec<String>,
    /// The process that created it (if known).
    pub owner_process: String,
}

/// One enabled inbound allow rule, as far as matching a listener needs it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FwRule {
    pub name: String,
    /// 6 TCP, 17 UDP. None: any protocol.
    pub protocol: Option<u32>,
    /// Local ports as (from, to). Empty: any port.
    pub ports: Vec<(u16, u16)>,
    /// A port given by a keyword Windows resolves itself ("RPC", "RPC-EPMap", ...).
    pub port_keyword: bool,
    /// The program's file name, lower case; empty when the rule names none.
    pub app: String,
    /// The Windows service the rule is for, lower case; empty when it names none.
    pub svc: String,
    /// "Domain", "Private", "Public". Empty: every profile.
    pub profiles: Vec<String>,
    /// The rule only lets in some addresses (the local subnet, a list).
    pub limited: bool,
}

/// An enabled inbound allow rule from its stored text
/// (`v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|App=...|Name=...|`).
pub fn fw_rule(text: &str) -> Option<FwRule> {
    let mut r = FwRule::default();
    let (mut action, mut active, mut dir) = ("", "", "");
    for part in text.split('|') {
        let Some((k, v)) = part.split_once('=') else { continue };
        match k {
            "Action" if action.is_empty() => action = v,
            "Active" if active.is_empty() => active = v,
            "Dir" if dir.is_empty() => dir = v,
            "Protocol" => r.protocol = v.parse().ok(),
            "Profile" => r.profiles.push(v.to_string()),
            "Name" if r.name.is_empty() => r.name = v.to_string(),
            "App" if r.app.is_empty() => r.app = v.rsplit('\\').next().unwrap_or(v).to_lowercase(),
            "Svc" if r.svc.is_empty() => r.svc = v.to_lowercase(),
            // A rule for a packaged app: for that app only, which is never one of the listeners named here.
            "PFN" if r.app.is_empty() => r.app = format!("package {}", v.to_lowercase()),
            // A port set named by a keyword in another field (UPnP, Teredo, ...): not "any port".
            k if k.starts_with("TTK") => r.port_keyword = true,
            // Any remote-address field narrows who is let in; "*" does not.
            "RA4" | "RA6" | "RA42" | "RA62" if v != "*" => r.limited = true,
            "LPort" | "LPort2_10" | "LPort2_20" | "LPort2_24" => match v.split_once('-') {
                Some((a, b)) if a.parse::<u16>().is_ok() && b.parse::<u16>().is_ok() => r.ports.push((a.parse().unwrap(), b.parse().unwrap())),
                _ => match v.parse::<u16>() {
                    Ok(p) => r.ports.push((p, p)),
                    Err(_) => r.port_keyword = true,
                },
            },
            _ => {}
        }
    }
    (action == "Allow" && active == "TRUE" && dir == "In").then_some(r)
}

/// How the firewall's own rules treat one TCP listener.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Reach {
    /// Rules that let it in.
    pub rules: usize,
    /// Profiles on which some rule lets it in from any address. "every profile" when a rule names none.
    pub open_profiles: Vec<String>,
    /// Only rules limited to some addresses let it in.
    pub limited_only: bool,
}

pub fn reach(l: &Listener, rules: &[FwRule]) -> Reach {
    let mut out = Reach::default();
    let process = l.process.to_lowercase();
    let mut any_open = false;
    let hosted: Vec<String> = l.services.iter().map(|s| s.to_lowercase()).collect();
    for r in rules.iter().filter(|r| r.protocol.is_none_or(|p| p == 6)) {
        // A rule made for one Windows service does not open another service's port. Where the
        // services living in the listener's process are known and the rule's is not among them,
        // the rule is for something else.
        if !r.svc.is_empty() && !hosted.is_empty() && !hosted.contains(&r.svc) {
            continue;
        }
        let by_port = r.ports.iter().any(|(a, b)| (*a..=*b).contains(&l.port));
        // A rule for a service with no port at all covers whatever that service listens on, when
        // the process hosts that service and no other (so the listener can only be its).
        let by_service = !r.svc.is_empty() && hosted.len() == 1 && hosted[0] == r.svc && r.ports.is_empty() && !r.port_keyword;
        // A rule for the program with no port at all covers whatever the program listens on. Not
        // so for the shared hosts (System, svchost.exe): there a rule is for one service or one
        // keyworded set of ports, and which service owns this listener is not known here. Both
        // mistakes were made on a real PC: a UPnP rule read as opening file sharing, and
        // per-service rules read as opening every svchost port.
        let shared_host = matches!(process.as_str(), "system" | "svchost.exe");
        let by_app = !r.app.is_empty() && r.app == process && r.ports.is_empty() && !r.port_keyword && r.svc.is_empty() && !shared_host;
        // A rule naming a port and another program does not cover this one.
        let other_app = !r.app.is_empty() && r.app != process && r.app != "system" && process != "system";
        // A rule that names nothing at all lets everything in.
        let everything = r.app.is_empty() && r.ports.is_empty() && !r.port_keyword && r.svc.is_empty();
        if !(everything || by_app || by_service || by_port && !other_app) {
            continue;
        }
        out.rules += 1;
        if r.limited {
            continue;
        }
        any_open = true;
        if r.profiles.is_empty() {
            out.open_profiles = vec!["every profile".into()];
        } else if out.open_profiles != ["every profile"] {
            for p in &r.profiles {
                if !out.open_profiles.contains(p) {
                    out.open_profiles.push(p.clone());
                }
            }
        }
    }
    out.open_profiles.sort();
    out.limited_only = out.rules > 0 && !any_open;
    out
}

/// What the firewall does with one TCP listener, in words: the stored allow rules, then what the
/// profiles themselves do (a profile that is off, or that allows by default, lets it in whatever
/// the rules say; with every profile on and blocking, no rule means no way in). Empty when the
/// rules could not be read. Block rules are not weighed.
pub fn firewall_note(l: &Listener, rules: &Option<Vec<FwRule>>, profiles: &[FwProfile]) -> String {
    let Some(rules) = rules else { return String::new() };
    let r = reach(l, rules);
    let off: Vec<&str> = profiles.iter().filter(|p| !p.enabled).map(|p| p.name).collect();
    let allow: Vec<&str> = profiles.iter().filter(|p| p.enabled && !p.default_inbound_block).map(|p| p.name).collect();
    let mut text = if r.rules == 0 {
        if !profiles.is_empty() && off.is_empty() && allow.is_empty() { "no allow rule found, so blocked by the profiles' default".to_string() } else { "no allow rule found".to_string() }
    } else if r.limited_only {
        "let in from some addresses only".to_string()
    } else {
        format!("let in on {}", r.open_profiles.join(", "))
    };
    if !off.is_empty() {
        text.push_str(&format!("; the firewall is OFF on {}: reachable there whatever the rules say", off.join(", ")));
    }
    if !allow.is_empty() {
        text.push_str(&format!("; {} allows inbound by default: reachable there whatever the rules say", allow.join(", ")));
    }
    text
}

fn reach_text(l: &Listener, rules: &Option<Vec<FwRule>>, profiles: &[FwProfile]) -> String {
    match firewall_note(l, rules, profiles).as_str() {
        "" => String::new(),
        note => format!(" [firewall: {note}]"),
    }
}

#[derive(Clone, Debug, Default)]
pub struct ShareAccess {
    pub name: String,
    pub writers: Vec<String>,
    pub readers: Vec<String>,
}

/// A program waiting for connections on a port.
#[derive(Clone, Debug, Default)]
pub struct Listener {
    /// "tcp" or "udp"
    pub proto: &'static str,
    /// The address it listens on: "0.0.0.0" and "::" mean every network address.
    pub addr: String,
    pub port: u16,
    pub pid: u32,
    /// The program's file name, when it could be told.
    pub process: String,
    /// The Windows services that live in that process (a shared `svchost.exe` says little by itself).
    pub services: Vec<String>,
}

/// SSH on this machine: Windows' own OpenSSH server, other makers' servers, and who may come in by key.
#[derive(Clone, Debug, Default)]
pub struct Ssh {
    /// The OpenSSH server (`sshd`) is installed as a service.
    pub server_installed: bool,
    /// "running", "stopped", ... ; empty when not installed.
    pub server_state: &'static str,
    /// "automatic", "manual", "disabled"; empty when not installed.
    pub server_start: &'static str,
    /// Other makers' SSH servers found as services: (name, state).
    pub other_servers: Vec<(String, &'static str)>,
    /// The OpenSSH client (`ssh.exe`) is there.
    pub client_installed: bool,
    /// The key agent service: (state, start). It keeps private keys unlocked while it runs.
    pub agent: (&'static str, &'static str),
    /// The server's settings, when its configuration file could be read.
    pub config: Option<SshConfig>,
    /// The configuration file is there (it is written when the server first starts).
    pub config_exists: bool,
    /// Keys that let their holder sign in as any administrator (administrators_authorized_keys). None: no such file.
    pub admin_keys: Option<usize>,
    /// Keys accepted for each user: (profile folder, count).
    pub user_keys: Vec<(String, usize)>,
}

/// What `sshd_config` says, with OpenSSH's own defaults where it says nothing.
#[derive(Clone, Debug, PartialEq)]
pub struct SshConfig {
    pub ports: Vec<u16>,
    pub password: bool,
    pub empty_passwords: bool,
    pub pubkey: bool,
    /// AllowUsers or AllowGroups is set: only those named may sign in.
    pub limited_to: Vec<String>,
}

/// Read the settings that matter from the text of `sshd_config`. As in OpenSSH, the first
/// value given for a keyword counts, and `Match` blocks (settings for some users only) are not followed.
pub fn parse_sshd_config(text: &str) -> SshConfig {
    let mut c = SshConfig { ports: Vec::new(), password: true, empty_passwords: false, pubkey: true, limited_to: Vec::new() };
    let mut seen: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once(|ch: char| ch.is_whitespace() || ch == '=').map_or((line, ""), |(k, v)| (k, v.trim().trim_start_matches('=').trim()));
        let key = key.to_lowercase();
        if key == "match" {
            break;
        }
        let yes = value.eq_ignore_ascii_case("yes");
        match key.as_str() {
            // Port may be given several times; every one counts.
            "port" => c.ports.extend(value.parse::<u16>()),
            "allowusers" | "allowgroups" => c.limited_to.push(format!("{} {value}", if key == "allowusers" { "users" } else { "groups" })),
            _ if seen.contains(&key) => {}
            "passwordauthentication" => c.password = yes,
            "permitemptypasswords" => c.empty_passwords = yes,
            "pubkeyauthentication" => c.pubkey = yes,
            _ => {}
        }
        seen.push(key);
    }
    if c.ports.is_empty() {
        c.ports.push(22);
    }
    c
}

/// How many keys an `authorized_keys` file accepts: its lines that are not empty or comments.
pub fn count_keys(text: &str) -> usize {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).count()
}

/// Things that were checked and are as they should be, for the report to say so outright.
pub fn in_order(f: &Facts) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let ssh = &f.ssh;
    let on_22: Vec<&Listener> = f.listeners.iter().filter(|l| l.proto == "tcp" && l.port == 22).collect();
    if !ssh.server_installed && ssh.other_servers.is_empty() && on_22.is_empty() {
        out.push(("SSH server", format!("none installed and nothing listens on port 22 (the SSH client is {}; the key agent is {})", if ssh.client_installed { "installed" } else { "not installed" }, if ssh.agent.0.is_empty() { "not installed".to_string() } else { format!("{}, start {}", ssh.agent.0, ssh.agent.1) })));
    }
    if f.smb_server_signing == Some(1) || (f.smb_server_signing.is_none() && f.build >= 26100) {
        out.push(("File sharing", "connections must be signed".into()));
    }
    if f.smb1 != Some(1) {
        out.push(("SMB 1", "not turned on".into()));
    }
    if f.rdp_deny == Some(1) {
        out.push(("Remote Desktop", "does not accept connections".into()));
    } else if f.rdp_deny == Some(0) && f.rdp_nla != Some(0) {
        out.push(("Remote Desktop sign-in", "asks for a sign-in before showing the logon screen (Network Level Authentication)".into()));
    }
    if f.lm_level.is_none_or(|n| n >= 3) {
        out.push(("Old LM / NTLMv1 answers", "not sent".into()));
    }
    if f.port_proxy.is_empty() {
        out.push(("Port forwarding", "none set".into()));
    }
    if f.hosts.is_empty() {
        out.push(("Hosts file", "no entries of its own".into()));
    }
    if f.proxies.is_empty() {
        out.push(("Proxy", "none set for the machine or the signed-in users".into()));
    }
    if !f.winrm_running && f.winrm_basic != Some(1) && f.winrm_unencrypted != Some(1) {
        out.push(("Windows Remote Management", "not running".into()));
    }
    if f.fw_profiles.iter().all(|p| p.enabled && p.default_inbound_block) && !f.fw_profiles.is_empty() {
        out.push(("Firewall profiles", "all on, default inbound action is Block".into()));
    }
    if let Some(n) = latest(&f.networks) {
        out.push(("Active network profile", format!("\"{}\" set as {} (last connected {})", n.name, n.category, if n.last.is_empty() { "unknown" } else { &n.last })));
    }
    out
}

/// One line of the hosts file: (address, names). None for comments and empty lines.
pub fn hosts_line(line: &str) -> Option<(String, String)> {
    let line = line.split('#').next().unwrap_or("").trim();
    let (addr, names) = line.split_once(char::is_whitespace)?;
    let names = names.split_whitespace().collect::<Vec<_>>().join(" ");
    (!names.is_empty()).then(|| (addr.to_string(), names))
}

/// A hosts entry that turns a security or update service away: its name belongs to Microsoft's
/// update and Defender services or to an antivirus maker, or it sends a name to nowhere.
pub fn hosts_blocks_security(names: &str) -> bool {
    let n = names.to_lowercase();
    ["windowsupdate", "update.microsoft", "microsoft.com", "wdcp.", "wd.microsoft", "defender", "smartscreen", "virustotal", "malwarebytes", "threatdown", "avg.com", "avast", "kaspersky", "eset.", "sophos", "bitdefender", "crowdstrike", "sentinelone", "symantec", "mcafee", "trendmicro"].iter().any(|w| n.contains(w))
}

/// A TCP connection that is open now, with the program holding it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Connection {
    pub remote: String,
    pub remote_port: u16,
    pub local_port: u16,
    pub pid: u32,
    pub process: String,
}

/// Programs that come with Windows and run code or fetch files for whoever asks. Second: true
/// for the ones that have no everyday reason to talk to the internet at all.
pub fn launcher(process: &str) -> Option<bool> {
    let p = process.to_lowercase();
    let p = p.strip_suffix(".exe").unwrap_or(&p);
    match p {
        "mshta" | "rundll32" | "regsvr32" | "certutil" | "bitsadmin" | "wscript" | "cscript" | "msbuild" | "installutil" | "regasm" | "regsvcs" | "wmic" | "cmstp" | "odbcconf" | "forfiles" => Some(true),
        "powershell" | "pwsh" | "cmd" | "msiexec" => Some(false),
        _ => None,
    }
}

/// What one user's SSH client remembers: the machines it has connected to and how it is set.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SshClient {
    /// The profile folder's name.
    pub user: String,
    /// Machines named in `known_hosts`, as written there (a name, an address, or `[name]:port`).
    pub hosts: Vec<String>,
    /// Entries whose names are stored hashed: counted, the names cannot be read back.
    pub hashed: usize,
    /// Connections set up in `config`, as "alias -> user@host:port".
    pub configured: Vec<String>,
    /// Settings in `config` that switch a protection off, each with the hosts it applies to.
    pub weak: Vec<String>,
}

/// The machines in a `known_hosts` file, and how many entries are hashed. Keys are not kept.
pub fn parse_known_hosts(text: &str) -> (Vec<String>, usize) {
    let (mut hosts, mut hashed) = (Vec::new(), 0);
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let mut words = line.split_whitespace();
        // An optional marker (@cert-authority, @revoked) comes before the names.
        let Some(names) = words.next().filter(|w| !w.starts_with('@')).or_else(|| words.next()) else { continue };
        if names.starts_with("|1|") {
            hashed += 1;
            continue;
        }
        hosts.extend(names.split(',').filter(|n| !n.is_empty()).map(str::to_string));
    }
    hosts.sort();
    hosts.dedup();
    (hosts, hashed)
}

/// The connections an SSH `config` file sets up and the protections it switches off.
pub fn parse_ssh_config(text: &str) -> (Vec<String>, Vec<String>) {
    // One block per `Host` line; settings before the first apply to every host.
    let mut blocks: Vec<(String, Vec<(String, String)>)> = vec![("*".into(), Vec::new())];
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (key, value) = match line.split_once(|c: char| c.is_whitespace() || c == '=') {
            Some((k, v)) => (k.to_lowercase(), v.trim().trim_start_matches('=').trim().trim_matches('"').to_string()),
            None => continue,
        };
        if key == "host" || key == "match" {
            blocks.push((if key == "match" { format!("match {value}") } else { value }, Vec::new()));
        } else if let Some(b) = blocks.last_mut() {
            b.1.push((key, value));
        }
    }
    let (mut configured, mut weak) = (Vec::new(), Vec::new());
    for (pattern, settings) in &blocks {
        let get = |name: &str| settings.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
        let scope = if pattern == "*" { "every host".to_string() } else { format!("host {pattern}") };
        if let Some(host) = get("hostname") {
            configured.push(format!("{pattern} -> {}{host}{}{}", get("user").map(|u| format!("{u}@")).unwrap_or_default(), get("port").map(|p| format!(":{p}")).unwrap_or_default(), get("proxyjump").map(|j| format!(" through {j}")).unwrap_or_default()));
        }
        if get("stricthostkeychecking").is_some_and(|v| matches!(v.to_lowercase().as_str(), "no" | "off")) {
            weak.push(format!("StrictHostKeyChecking off for {scope}: a machine that answers in place of the real one is accepted without a question"));
        }
        if get("userknownhostsfile").is_some_and(|v| matches!(v.to_lowercase().as_str(), "/dev/null" | "nul")) {
            weak.push(format!("known hosts are thrown away for {scope}: a changed machine key is never noticed"));
        }
        if get("forwardagent").is_some_and(|v| v.eq_ignore_ascii_case("yes")) {
            weak.push(format!("ForwardAgent on for {scope}: whoever controls that machine can use this user's keys while the session lasts"));
        }
    }
    (configured, weak)
}

/// A Wi-Fi network this machine has saved, from its profile file. The key is never read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Wifi {
    pub name: String,
    /// The adapter the profile belongs to, by its connection name ("Wi-Fi"); empty when the
    /// adapter is no longer in this machine, in which case the profile is a leftover.
    pub adapter: String,
    /// As the profile says: open, shared, WPA, WPAPSK, WPA2, WPA2PSK, WPA3, WPA3SAE, OWE, ...
    pub authentication: String,
    /// none, WEP, TKIP, AES, GCMP256
    pub encryption: String,
    /// Joined by itself whenever it is in range.
    pub auto: bool,
    /// The network does not announce its name, so this machine calls out for it by name.
    pub hidden: bool,
}

impl Wifi {
    /// No password and no encryption: anybody in range can read the traffic and answer as the network.
    pub fn open(&self) -> bool {
        self.authentication.eq_ignore_ascii_case("open") && self.encryption.eq_ignore_ascii_case("none")
    }

    /// Encryption that was broken long ago: WEP, and WPA with TKIP.
    pub fn old(&self) -> bool {
        let (a, e) = (self.authentication.to_lowercase(), self.encryption.to_lowercase());
        e == "wep" || e == "tkip" || a == "shared" || a == "wpa" || a == "wpapsk"
    }

    /// The security in words a person uses.
    pub fn security(&self) -> String {
        if self.open() {
            return "open, no password".into();
        }
        let kind = match self.authentication.to_lowercase().as_str() {
            "open" | "shared" if self.encryption.eq_ignore_ascii_case("wep") => "WEP",
            "owe" => "open with encryption (OWE)",
            "wpapsk" => "WPA with a password",
            "wpa" => "WPA with a sign-in",
            "wpa2psk" => "WPA2 with a password",
            "wpa2" => "WPA2 with a sign-in",
            "wpa3sae" => "WPA3 with a password",
            "wpa3" | "wpa3ent" | "wpa3ent192" => "WPA3 with a sign-in",
            _ => return format!("{} / {}", self.authentication, self.encryption),
        };
        if self.encryption.eq_ignore_ascii_case("tkip") { format!("{kind}, TKIP") } else { kind.to_string() }
    }
}

/// Reads one saved network from its profile file. The first `authEncryption` is the one
/// Windows uses first. The element that holds the key is not looked at.
pub fn parse_wifi(xml: &str) -> Option<Wifi> {
    let tag = |name: &str, from: &str| -> Option<String> {
        let open = format!("<{name}>");
        let start = from.find(&open)? + open.len();
        let end = from[start..].find(&format!("</{name}>"))?;
        Some(from[start..start + end].trim().replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'"))
    };
    let body = &xml[xml.find("<WLANProfile")?..];
    Some(Wifi {
        name: tag("name", body)?,
        adapter: String::new(),
        authentication: tag("authentication", body).unwrap_or_default(),
        encryption: tag("encryption", body).unwrap_or_default(),
        auto: tag("connectionMode", body).is_some_and(|m| m.eq_ignore_ascii_case("auto")),
        hidden: tag("nonBroadcast", body).is_some_and(|m| m.eq_ignore_ascii_case("true")),
    })
}

/// A network this machine has been on, as Windows remembers it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Network {
    pub name: String,
    /// "Public", "Private" or "Domain".
    pub category: &'static str,
    /// When it was last connected to, as "2026-12-08 20:12" (local time, as stored); empty when not stored.
    pub last: String,
}

/// The network connected to most recently, by the stored time.
pub fn latest(nets: &[Network]) -> Option<&Network> {
    nets.iter().filter(|n| !n.last.is_empty()).max_by(|a, b| a.last.cmp(&b.last))
}

impl Listener {
    /// "svchost.exe (TermService)", "System", or "an unnamed process".
    pub fn label(&self) -> String {
        match (self.process.is_empty(), self.services.is_empty()) {
            (true, _) => "an unnamed process".into(),
            (false, true) => self.process.clone(),
            (false, false) => format!("{} ({}{})", self.process, self.services.iter().take(4).cloned().collect::<Vec<_>>().join(", "), if self.services.len() > 4 { ", ..." } else { "" }),
        }
    }

    /// Reachable from other machines as far as the program is concerned (the firewall decides the rest).
    pub fn open_to_network(&self) -> bool {
        !(self.addr.starts_with("127.") || self.addr == "::1")
    }
}

/// What usually listens on a port, and whether it should never face a network unasked:
/// remote control, databases and management interfaces that have no or weak sign-in by default.
pub fn port_name(port: u16) -> (&'static str, bool) {
    match port {
        21 => ("FTP", true),
        22 => ("SSH", false),
        23 => ("Telnet", true),
        80 | 8080 | 8000 | 8888 => ("web server", false),
        135 => ("Windows RPC", false),
        139 => ("NetBIOS file sharing", false),
        443 | 8443 => ("web server (TLS)", false),
        445 => ("Windows file sharing (SMB)", false),
        1433 => ("Microsoft SQL Server", true),
        1883 => ("MQTT", true),
        2375 => ("Docker control without sign-in", true),
        3306 => ("MySQL", true),
        3389 => ("Remote Desktop", false),
        5040 | 7680 => ("Windows service", false),
        5357 => ("Windows device discovery", false),
        5432 => ("PostgreSQL", true),
        5555 => ("Android debug bridge", true),
        5900..=5903 => ("VNC remote control", true),
        5985 => ("Windows Remote Management", false),
        5986 => ("Windows Remote Management (TLS)", false),
        6379 => ("Redis", true),
        9200 => ("Elasticsearch", true),
        11211 => ("memcached", true),
        11434 => ("Ollama model server (no sign-in)", true),
        27017 => ("MongoDB", true),
        49152..=65535 => ("dynamic port", false),
        _ => ("", false),
    }
}

fn finding(id: &'static str, severity: Severity, title: &str, evidence: String, why: &'static str, fix: &'static str, attack: &'static str) -> Finding {
    Finding { id, severity, title: title.into(), evidence, why, fix, attack, section: "lateral", shared: "" }
}

fn shown(v: Option<u32>) -> String {
    v.map_or("not set".into(), |n| n.to_string())
}

/// Shares Windows makes by itself.
pub fn default_share(name: &str) -> bool {
    let n = name.to_uppercase();
    matches!(n.as_str(), "ADMIN$" | "IPC$" | "PRINT$" | "NETLOGON" | "SYSVOL") || (n.len() == 2 && n.ends_with('$'))
}

pub fn judge(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    if f.lm_level.is_some_and(|n| n < 3) {
        out.push(finding(
            "HF-LAT-OLD-NTLM",
            Severity::High,
            "This machine still answers sign-in challenges in the old LM / NTLMv1 form",
            format!("LmCompatibilityLevel={}", shown(f.lm_level)),
            "Those answers can be cracked to the password hash in hours with public tools, and whoever makes this machine connect to them (a link, a printer bug) gets one.",
            "Set LmCompatibilityLevel to 5 (send NTLMv2 only, refuse LM and NTLM) under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa, or by policy: Network security: LAN Manager authentication level.",
            "T1557.001",
        ));
    }
    // From Windows 11 24H2 signing is required unless set otherwise, so "not set" is only a
    // finding on older builds. An explicit 0 is one everywhere.
    if f.smb_server_signing == Some(0) || (f.smb_server_signing.is_none() && f.build < 26100) {
        out.push(finding(
            "HF-LAT-SMB-SIGNING-NOT-REQUIRED",
            Severity::Medium,
            "File sharing on this machine does not require signed connections",
            format!("LanmanServer RequireSecuritySignature={}", shown(f.smb_server_signing)),
            "An attacker on the network who captures or provokes a sign-in from an administrator can pass it on to this machine and act as that administrator here (NTLM relay). Requiring signing stops it. Windows 11 24H2 requires it by default; earlier versions and upgraded machines do not.",
            "Set-SmbServerConfiguration -RequireSecuritySignature $true, or the policy Microsoft network server: Digitally sign communications (always).",
            "T1557.001",
        ));
    }
    if f.smb1 == Some(1) {
        out.push(finding(
            "HF-LAT-SMB1",
            Severity::Medium,
            "The old file sharing protocol SMB 1 is turned on",
            "LanmanServer SMB1=1".into(),
            "SMB 1 has no protection against tampering and is what the WannaCry and NotPetya worms spread through.",
            "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol, after checking that no old device (scanner, NAS) depends on it.",
            "T1210",
        ));
    }
    let netbios_on: Vec<&str> = f.netbios.iter().filter(|(_, v)| *v != Some(2)).map(|(n, _)| n.as_str()).collect();
    let mut names = Vec::new();
    if f.llmnr_policy != Some(0) {
        names.push(format!("LLMNR on (policy EnableMulticast {})", shown(f.llmnr_policy)));
    }
    if !netbios_on.is_empty() {
        names.push(format!("NetBIOS name lookups on for {} of {} network interface(s)", netbios_on.len(), f.netbios.len()));
    }
    if !names.is_empty() {
        out.push(finding(
            "HF-LAT-NAME-POISONING",
            Severity::Low,
            "Name lookups that any machine on the network can answer are on",
            names.join("; "),
            "When a name is mistyped or DNS has no answer, Windows asks the whole local network. Any machine can answer \"that is me\" and receive this user's sign-in attempt, to crack or pass on. It is Windows' default and the first thing an intruder on a network uses.",
            "Turn off LLMNR by policy (Computer Configuration > Administrative Templates > Network > DNS Client > Turn off multicast name resolution) and NetBIOS over TCP/IP on each adapter or by DHCP option, after checking nothing old depends on them.",
            "T1557.001",
        ));
    }
    if f.everyone_includes_anonymous == Some(1) || f.restrict_anonymous == Some(0) && !f.domain.is_empty() {
        out.push(finding(
            "HF-LAT-ANONYMOUS",
            if f.everyone_includes_anonymous == Some(1) { Severity::Medium } else { Severity::Low },
            "Connections without any sign-in are given more than they should be",
            format!("EveryoneIncludesAnonymous={}, RestrictAnonymous={}", shown(f.everyone_includes_anonymous), shown(f.restrict_anonymous)),
            "Somebody on the network with no account can list users and shares, or (with EveryoneIncludesAnonymous) read whatever Everyone can.",
            "Set EveryoneIncludesAnonymous to 0 and RestrictAnonymous to 1 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa.",
            "T1087",
        ));
    }
    if !f.port_proxy.is_empty() {
        out.push(finding(
            "HF-LAT-PORT-PROXY",
            Severity::Medium,
            "This machine forwards connections on to another address",
            f.port_proxy.join(" | "),
            "A port-forwarding rule makes this machine a stepping stone: what connects to it on one port is passed to another machine, past whatever keeps the two apart. Windows has none by default. Some development tools (WSL, containers) add them; intruders add them to reach inside a network.",
            "netsh interface portproxy show all lists them; netsh interface portproxy delete v4tov4 listenport=<port> listenaddress=<address> removes one. Find out what added each before removing it.",
            "T1090.001",
        ));
    }
    let turned: Vec<String> = f.hosts.iter().filter(|(_, n)| hosts_blocks_security(n)).map(|(a, n)| format!("{n} -> {a}")).collect();
    if !turned.is_empty() {
        out.push(finding(
            "HF-LAT-HOSTS-SECURITY",
            Severity::Medium,
            "The hosts file redirects update or security services",
            turned.join(" | "),
            "An entry in the hosts file overrides DNS for that name on this machine. Pointing Windows Update, Defender or an antivirus maker's servers somewhere else stops updates and cloud checks quietly; malware does it to stay undetected.",
            "Open C:\\Windows\\System32\\drivers\\etc\\hosts as administrator and remove the entries nobody can explain.",
            "T1565.001",
        ));
    }
    let other: Vec<String> = f.hosts.iter().filter(|(_, n)| !hosts_blocks_security(n)).map(|(a, n)| format!("{n} -> {a}")).collect();
    if !other.is_empty() {
        let more = other.len().saturating_sub(15);
        out.push(finding("HF-LAT-HOSTS-ENTRIES", Severity::Info, "The hosts file has entries of its own", format!("{}{}", other.iter().take(15).cloned().collect::<Vec<_>>().join(" | "), if more > 0 { format!(" | and {more} more") } else { String::new() }), "Each entry overrides DNS for a name on this machine. Developers and ad blockers add them; so does anything that wants a name to lead somewhere else.", "Nothing to fix by itself: check that each is known.", "T1565.001"));
    }
    if !f.proxies.is_empty() {
        out.push(finding("HF-LAT-PROXY", Severity::Info, "Web traffic is sent through a proxy", f.proxies.iter().map(|(who, what)| format!("{what} [{who}]")).collect::<Vec<_>>().join(" | "), "Whatever is named here sees and can change the web traffic of that user or of the machine. A company proxy is normal; one nobody set up is how traffic is watched or redirected.", "Check that the proxy is the organisation's own: Settings > Network & internet > Proxy.", "T1090"));
    }
    if !f.mapped_drives.is_empty() {
        out.push(finding("HF-LAT-MAPPED-DRIVES", Severity::Info, "Network drives users have mapped", f.mapped_drives.iter().map(|(sid, letter, path)| format!("{letter}: -> {path} [user {sid}]")).collect::<Vec<_>>().join(" | "), "Each is a file server this machine's users reach with their sign-in, and where ransomware running as the user reaches too.", "Nothing to fix by itself: remove mappings that are no longer needed.", "T1021.002"));
    }
    // SSH: is a server on the box, is it running, and who may come in.
    let ssh = &f.ssh;
    let on_22: Vec<String> = f.listeners.iter().filter(|l| l.proto == "tcp" && l.port == 22).map(|l| format!("{} on {}", l.label(), if l.open_to_network() { l.addr.as_str() } else { "this machine only (loopback)" })).collect();
    // Something on port 22 that is no SSH service this tool knows: say what is known, no more.
    let unknown_only = !ssh.server_installed && ssh.other_servers.is_empty();
    if ssh.server_installed || !ssh.other_servers.is_empty() || !on_22.is_empty() {
        let running = ssh.server_state == "running" || ssh.other_servers.iter().any(|o| o.1 == "running") || !on_22.is_empty();
        let mut seen = Vec::new();
        if ssh.server_installed {
            seen.push(format!("OpenSSH server (sshd): {}, start {}", ssh.server_state, ssh.server_start));
        }
        seen.extend(ssh.other_servers.iter().map(|(n, st)| format!("{n}: {st}")));
        seen.push(if on_22.is_empty() { "nothing listens on port 22 now".to_string() } else { format!("listening on port 22: {}", on_22.join(", ")) });
        if let Some(c) = &ssh.config {
            seen.push(format!("configured port(s) {}, passwords {}, keys {}{}{}", c.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(" and "), if c.password { "accepted" } else { "refused" }, if c.pubkey { "accepted" } else { "refused" }, if c.empty_passwords { ", EMPTY PASSWORDS ACCEPTED" } else { "" }, if c.limited_to.is_empty() { ", for any account that may sign in locally".to_string() } else { format!(", limited to {}", c.limited_to.join(" and ")) }));
        } else if ssh.server_installed && ssh.config_exists {
            seen.push("its configuration file could not be read (administrator needed), so OpenSSH's defaults are assumed: port 22, passwords and keys accepted".into());
        } else if ssh.server_installed {
            seen.push("it has no configuration file yet (one is written when the server first starts); OpenSSH's defaults would apply: port 22, passwords and keys accepted".into());
        }
        if let Some(n) = ssh.admin_keys {
            seen.push(format!("{n} key(s) accepted for every administrator (administrators_authorized_keys)"));
        }
        seen.extend(ssh.user_keys.iter().map(|(p, n)| format!("{n} key(s) accepted for the user of {p}")));
        let empty = ssh.config.as_ref().is_some_and(|c| c.empty_passwords);
        let passwords = ssh.config.as_ref().is_none_or(|c| c.password);
        if unknown_only {
            seen.push("no SSH service this tool knows is installed, so what it is and how it signs people in is not known".into());
        }
        out.push(finding(
            "HF-LAT-SSH-SERVER",
            if empty && running { Severity::High } else if running && passwords { Severity::Low } else { Severity::Info },
            if unknown_only { "A program is listening on the SSH port (22)" } else if running { "An SSH server is running on this machine" } else { "An SSH server is installed on this machine (not running now)" },
            seen.join(" | "),
            "SSH gives a command line on this machine to whoever has an accepted password or key, and it is the remote way in that security tools watch least on Windows. With passwords accepted and no lockout, they can be guessed without limit. Every key listed is somebody who can sign in without a password. The listening-programs finding says whether the firewall lets the port in.",
            "If it is not used: Stop-Service sshd; Set-Service sshd -StartupType Disabled, or remove the OpenSSH Server feature. If it is: set PasswordAuthentication no in C:\\ProgramData\\ssh\\sshd_config and use keys, name who may sign in with AllowUsers, and check every accepted key belongs to somebody who should have it.",
            "T1021.004",
        ));
    }
    if f.blank_passwords_remote == Some(0) {
        out.push(finding(
            "HF-LAT-BLANK-PASSWORDS-REMOTE",
            Severity::Medium,
            "Accounts without a password may sign in over the network",
            "LimitBlankPasswordUse=0".into(),
            "Windows normally lets an account with an empty password sign in at the keyboard only. With this off, such an account opens the machine to anybody on the network who knows its name.",
            "Set LimitBlankPasswordUse to 1 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa (policy: Accounts: Limit local account use of blank passwords to console logon only), and give every account a password.",
            "T1078.003",
        ));
    }
    if f.no_lm_hash == Some(0) {
        out.push(finding(
            "HF-LAT-LM-HASHES-STORED",
            Severity::Medium,
            "Windows keeps the old LM form of passwords",
            "NoLMHash=0".into(),
            "The LM form of a password is cracked in seconds. Whoever reads the account database (see the ways up) then has the passwords themselves, not just hashes, for every account whose password was set while this was on.",
            "Set NoLMHash to 1 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa, then change the passwords: the old form stays until each password is next changed.",
            "T1003.002",
        ));
    }
    if f.insecure_guest == Some(1) {
        out.push(finding(
            "HF-LAT-INSECURE-GUEST",
            Severity::Medium,
            "This machine connects to file shares as a guest when asked to",
            "LanmanWorkstation AllowInsecureGuestAuth=1".into(),
            "A guest connection has no sign-in and no protection against tampering, so a machine posing as a file server can hand this one whatever files it likes: the way ransomware has been pushed through cheap network storage.",
            "Set AllowInsecureGuestAuth to 0 (policy: Lanman Workstation > Enable insecure guest logons: Disabled) and give the storage device real accounts.",
            "T1557",
        ));
    }
    if !f.null_session.is_empty() {
        out.push(finding(
            "HF-LAT-NULL-SESSION",
            Severity::Low,
            "Shares or pipes are open to connections without any sign-in",
            f.null_session.join(" | "),
            "What is listed here answers to anybody on the network, with no account at all. Windows ships with these lists empty on a workstation.",
            "Empty NullSessionShares and NullSessionPipes under HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters unless a product documents that it needs an entry.",
            "T1135",
        ));
    }
    if f.winrm_basic == Some(1) || f.winrm_unencrypted == Some(1) {
        out.push(finding(
            "HF-LAT-WINRM-WEAK",
            if f.winrm_running { Severity::Medium } else { Severity::Low },
            "Windows Remote Management accepts passwords in a form that can be read off the network",
            format!("AllowBasic={}, AllowUnencryptedTraffic={}; the service is {}", shown(f.winrm_basic), shown(f.winrm_unencrypted), if f.winrm_running { "running" } else { "not running" }),
            "Basic sign-in sends the password itself, and unencrypted traffic sends everything else in the clear. Together they give an administrator's password to whoever listens on the network.",
            "Set both to 0 (winrm set winrm/config/service/auth @{Basic=\"false\"} and winrm set winrm/config/service @{AllowUnencrypted=\"false\"}), or by policy under Windows Remote Management (WinRM) > WinRM Service.",
            "T1021.006",
        ));
    }
    if !f.winrm_trusted_hosts.is_empty() && f.winrm_trusted_hosts != "0" {
        let wild = f.winrm_trusted_hosts == "*";
        out.push(finding(
            "HF-LAT-WINRM-TRUSTED-HOSTS",
            if wild && f.winrm_running { Severity::Medium } else { Severity::Low },
            if wild { "WinRM trusts every machine for NTLM authentication" } else { "WinRM's TrustedHosts list lets NTLM be used toward named machines" },
            format!("TrustedHosts={}; the service is {}", f.winrm_trusted_hosts, if f.winrm_running { "running" } else { "not running" }),
            "When a machine is in TrustedHosts, PowerShell Remoting sends the user's NTLM answer to it without checking its identity first. With \"*\" any machine on the network can ask and get it. The answer itself is not the password, but it is enough for relay.",
            "Remove TrustedHosts entries that are no longer needed: Set-Item WSMan:\\localhost\\Client\\TrustedHosts '' . Use Kerberos (domain machines) or HTTPS listeners with certificates instead of NTLM.",
            "T1021.006",
        ));
    }
    if f.winrm_credssp == Some(1) {
        out.push(finding(
            "HF-LAT-WINRM-CREDSSP",
            if f.winrm_running { Severity::Medium } else { Severity::Low },
            "WinRM CredSSP delegation is enabled: this machine sends the user's whole credential to remote machines",
            format!("AllowCredSSP=1; the service is {}", if f.winrm_running { "running" } else { "not running" }),
            "With CredSSP the remote machine gets the user's full credential, not just an answer to one challenge. If that machine is compromised, the attacker has the credential and can use it anywhere.",
            "Disable CredSSP (Disable-WSManCredSSP -Role Client) and use Kerberos constrained delegation or Resource-Based Constrained Delegation instead.",
            "T1021.006",
        ));
    }
    // A firewall profile that is off or that allows by default is the hardening section's finding
    // (HF-HARD-FIREWALL-OFF, HF-HARD-FIREWALL-ALLOWS-INBOUND). Here the profiles only decide
    // what is said about each listener.
    if f.rdp_deny == Some(0) && f.rdp_security_layer == Some(0) {
        out.push(finding(
            "HF-LAT-RDP-OLD-ENCRYPTION",
            Severity::Low,
            "Remote Desktop accepts the old RDP encryption without TLS",
            "SecurityLayer=0".into(),
            "Without TLS the client cannot check which machine it is talking to, so a machine in between can sit in the middle of the session and read the password typed into it.",
            "Set the security layer to Negotiate or SSL (policy: Remote Desktop Session Host > Security > Require use of specific security layer).",
            "T1557",
        ));
    }
    if f.remote_assistance == Some(1) {
        out.push(finding(
            "HF-LAT-REMOTE-ASSISTANCE",
            Severity::Info,
            "Remote Assistance invitations are allowed",
            "fAllowToGetHelp=1".into(),
            "A user can invite somebody to see and control the screen. It needs the user's action each time; on machines where nobody uses it, it is one more way in for a convincing caller.",
            "Turn it off where it is not used: System Properties > Remote > Allow Remote Assistance connections to this computer.",
            "T1219",
        ));
    }
    if f.rdp_deny == Some(0) {
        if f.rdp_nla == Some(0) {
            out.push(finding(
                "HF-LAT-RDP-NO-NLA",
                Severity::Medium,
                "Remote Desktop is on and does not ask for a sign-in before showing the logon screen",
                "fDenyTSConnections=0, UserAuthentication=0".into(),
                "Without Network Level Authentication anybody who reaches the port gets a full logon session to attack, which is what the BlueKeep class of holes needed.",
                "System Properties > Remote > Allow connections only from computers running Remote Desktop with Network Level Authentication.",
                "T1021.001",
            ));
        } else {
            out.push(finding(
                "HF-LAT-RDP-ON",
                Severity::Info,
                "Remote Desktop accepts connections",
                format!("fDenyTSConnections=0, Network Level Authentication {}", if f.rdp_nla == Some(1) { "on" } else { "not set (on by default)" }),
                "Every account allowed to sign in this way is a way onto the machine from the network. The identity section lists who holds that right.",
                "Turn it off if it is not used; otherwise keep the list of allowed users short and the port away from the internet.",
                "T1021.001",
            ));
        }
    }
    // Remote Desktop's quieter switches. Neither is set on a stock Windows.
    if f.rdp_restricted_admin == Some(0) {
        out.push(finding(
            "HF-LAT-RDP-RESTRICTED-ADMIN",
            if f.rdp_deny == Some(0) { Severity::Medium } else { Severity::Low },
            "Remote Desktop accepts sign-ins that prove an administrator's password hash instead of the password",
            format!("DisableRestrictedAdmin=0 (Restricted Admin mode accepted); Remote Desktop is {}", if f.rdp_deny == Some(0) { "on" } else { "off at present" }),
            "Restricted Admin mode was made so that an administrator's password is not left on the machine they connect to. Its other side is that the sign-in can be made with the password's hash alone, so anybody who has taken an administrator's hash from another machine can open a Remote Desktop session here without knowing the password. Windows does not accept the mode unless this value is set; intruders set it to move from machine to machine.",
            "Find out who set it. Delete the value DisableRestrictedAdmin under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa (or set it to 1) unless your administrators use Restricted Admin on purpose; Remote Credential Guard gives the protection without this side.",
            "T1550.002",
        ));
    }
    if matches!(f.rdp_shadow, Some(2 | 4)) {
        out.push(finding(
            "HF-LAT-RDP-SHADOW-NO-CONSENT",
            Severity::Medium,
            "Other people's sessions on this machine can be watched or taken over without their consent",
            format!("Shadow={} ({})", f.rdp_shadow.unwrap_or(0), if f.rdp_shadow == Some(2) { "full control without the user's permission" } else { "view without the user's permission" }),
            "Session shadowing lets an administrator look at or control another signed-in user's desktop. With the consent prompt switched off the user sees nothing, and whoever holds an administrator account on this machine can watch what is typed and shown, or act as that user.",
            "Set the policy \"Set rules for remote control of Remote Desktop Services user sessions\" to a choice that asks the user's permission, or to no remote control.",
            "T1563.002",
        ));
    }
    // Connections open now to addresses on the internet, by the program holding them.
    let outward: Vec<&Connection> = f.connections.iter().filter(|c| crate::events::public_address(&c.remote)).collect();
    let by_launcher: Vec<&&Connection> = outward.iter().filter(|c| launcher(&c.process).is_some()).collect();
    if !by_launcher.is_empty() {
        let mut items: Vec<String> = by_launcher.iter().map(|c| format!("{} (process {}) to {} port {}", c.process, c.pid, c.remote, c.remote_port)).collect();
        items.sort();
        items.dedup();
        out.push(finding(
            "HF-LAT-CONNECTION-LAUNCHER",
            if by_launcher.iter().any(|c| launcher(&c.process) == Some(true)) { Severity::Medium } else { Severity::Low },
            "A Windows script host or launcher holds a connection to an internet address",
            items.join(" | "),
            "These programs come with Windows and run code or fetch files for whoever asks, which is why intruders use them to download tools and to talk to their own servers: the traffic comes from a program every machine has and that Windows trusts. An administrator's own script does the same, and a PowerShell or command window with a tool running in it shows here too; mshta, rundll32, regsvr32, certutil and the like have next to no everyday reason to be connected to the internet.",
            "Find out what started the program (its parent is in the processes section) and what it is talking to. If nobody can say, end the process and look at what else that address has been used for.",
            "T1218",
        ));
    }
    if !outward.is_empty() {
        let mut programs: std::collections::BTreeMap<&str, (usize, std::collections::BTreeSet<&str>, std::collections::BTreeSet<u16>)> = std::collections::BTreeMap::new();
        for c in &outward {
            let e = programs.entry(if c.process.is_empty() { "(a process that had ended)" } else { c.process.as_str() }).or_default();
            e.0 += 1;
            e.1.insert(c.remote.as_str());
            e.2.insert(c.remote_port);
        }
        let mut items: Vec<(usize, String)> = programs.iter().map(|(name, (n, addresses, ports))| (*n, format!("{name}: {n} connection(s) to {} address(es), port(s) {}", addresses.len(), ports.iter().take(6).map(u16::to_string).collect::<Vec<_>>().join(", ") + if ports.len() > 6 { ", ..." } else { "" }))).collect();
        items.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        out.push(finding(
            "HF-LAT-CONNECTIONS",
            Severity::Info,
            "Programs connected to the internet at the moment of the run",
            items.into_iter().map(|x| x.1).collect::<Vec<_>>().join(" | "),
            "What was talking to the outside while this report was made: one moment, not a history. A program you do not know, or one that has no reason to be online, is worth a look; the CONNECTION lines have each address.",
            "Nothing to fix by itself.",
            "",
        ));
    }
    // Where each user's SSH client has been, and settings that switch its checks off.
    let weak: Vec<String> = f.ssh_clients.iter().flat_map(|c| c.weak.iter().map(move |w| format!("{}: {w}", c.user))).collect();
    if !weak.is_empty() {
        out.push(finding(
            "HF-LAT-SSH-CLIENT-WEAK",
            Severity::Low,
            "An SSH client setting switches off a protection",
            weak.join(" | "),
            "SSH protects a connection by remembering each machine's key and refusing a machine whose key has changed. With that check off, somebody between this machine and the other can answer in its place and take the password or the session. A forwarded agent lends this user's keys to the machine connected to.",
            "Remove the setting from the user's .ssh\\config, or limit it to the hosts that need it.",
            "T1557",
        ));
    }
    let targets: Vec<String> = f.ssh_clients.iter().filter(|c| !c.hosts.is_empty() || c.hashed > 0 || !c.configured.is_empty()).map(|c| {
        let mut parts = Vec::new();
        if !c.hosts.is_empty() {
            parts.push(format!("has connected to {}{}", c.hosts.iter().take(25).cloned().collect::<Vec<_>>().join(", "), if c.hosts.len() > 25 { format!(" and {} more (see the SSHCLIENT line)", c.hosts.len() - 25) } else { String::new() }));
        }
        if c.hashed > 0 {
            parts.push(format!("{} more whose names are stored hashed", c.hashed));
        }
        if !c.configured.is_empty() {
            parts.push(format!("set up: {}", c.configured.join(", ")));
        }
        format!("{}: {}", c.user, parts.join("; "))
    }).collect();
    if !targets.is_empty() {
        out.push(finding(
            "HF-LAT-SSH-TARGETS",
            Severity::Info,
            "Machines this machine's users have connected to with SSH",
            targets.join(" | "),
            "The list of servers a user's SSH client remembers is a map of where that user can go from here, and the first thing an intruder reads after taking the account. The credentials section says which private keys lie beside it and whether they have a passphrase.",
            "Nothing to fix by itself. Setting HashKnownHosts yes keeps the names from being read; keys should have a passphrase.",
            "T1021.004",
        ));
    }
    // The sign-in protocols' own protections. Each is as Windows ships it unless somebody changed it.
    if f.ldap_client_signing == Some(0) {
        out.push(finding(
            "HF-LAT-LDAP-SIGNING-OFF",
            Severity::Medium,
            "This machine never signs its directory (LDAP) traffic",
            "LDAPClientIntegrity=0".into(),
            "Windows signs LDAP traffic when the server can, by default. Set to none, what this machine asks a domain controller and what it is told can be changed on the way by a machine in between, and a relayed sign-in can be used to make changes in the directory in this machine's or user's name.",
            "Set \"Network security: LDAP client signing requirements\" to Negotiate signing or Require signing.",
            "T1557",
        ));
    }
    if let Some(types) = f.kerberos_types.filter(|t| t & 0x7 != 0) {
        let old: Vec<&str> = [(0x1, "DES-CBC-CRC"), (0x2, "DES-CBC-MD5"), (0x4, "RC4")].iter().filter(|(bit, _)| types & bit != 0).map(|(_, n)| *n).collect();
        out.push(finding(
            "HF-LAT-KERBEROS-OLD-ENCRYPTION",
            if types & 0x3 != 0 { Severity::Medium } else { Severity::Low },
            "A policy lets Kerberos use encryption that can be broken",
            format!("SupportedEncryptionTypes={types:#x}: allows {}", old.join(", ")),
            "A Kerberos ticket protected with DES or RC4 can be taken off the network and its password guessed offline far faster than one protected with AES; asking for such tickets on purpose is a standard way to get service account passwords.",
            "Set \"Network security: Configure encryption types allowed for Kerberos\" to the AES types only, once every server and service account in the domain supports them.",
            "T1558.003",
        ));
    }
    let weak_ntlm: Vec<String> = [("as a client (NtlmMinClientSec)", f.ntlm_min_client), ("as a server (NtlmMinServerSec)", f.ntlm_min_server)].iter().filter_map(|(what, v)| v.filter(|v| v & 0x2000_0000 == 0).map(|v| format!("{what} = {v:#x}"))).collect();
    if !weak_ntlm.is_empty() {
        out.push(finding(
            "HF-LAT-NTLM-SESSION-WEAK",
            Severity::Low,
            "NTLM sessions are allowed without 128-bit encryption",
            weak_ntlm.join(" | "),
            "Windows asks for 128-bit encryption of NTLM sessions by default. With the requirement removed, a session can be negotiated down to encryption that is quickly broken.",
            "Set \"Network security: Minimum session security for NTLM SSP based clients\" and \"... servers\" to require NTLMv2 session security and 128-bit encryption.",
            "T1557.001",
        ));
    }
    // Saved Wi-Fi networks of adapters this machine still has.
    let live: Vec<&Wifi> = f.wifi.iter().filter(|w| !w.adapter.is_empty()).collect();
    let item = |w: &&Wifi| format!("\"{}\" ({}{})", w.name, w.security(), if w.hidden { ", hidden network: this machine calls for it by name" } else { "" });
    let auto_open: Vec<String> = live.iter().filter(|w| w.open() && w.auto).map(item).collect();
    if !auto_open.is_empty() {
        out.push(finding(
            "HF-LAT-WIFI-OPEN-AUTO",
            Severity::Medium,
            "This machine joins open Wi-Fi network(s) by itself when one with the same name is in range",
            auto_open.join(" | "),
            "An open network has no password, so nothing proves which network is answering to its name. Anybody can broadcast the same name, and this machine joins without asking; from then on its traffic and its name lookups pass through that person's equipment, which is the first step to capturing sign-ins.",
            "Forget the network, or switch off \"connect automatically\" for it (Settings > Network & internet > Wi-Fi > Manage known networks; or: netsh wlan set profileparameter name=\"<name>\" connectionmode=manual).",
            "T1557.004",
        ));
    }
    let weak: Vec<String> = live.iter().filter(|w| w.old() || (w.open() && !w.auto)).map(|w| format!("{}{}", item(w), if w.auto { ", joined by itself" } else { ", joined when asked" })).collect();
    if !weak.is_empty() {
        out.push(finding(
            "HF-LAT-WIFI-WEAK",
            Severity::Low,
            "Saved Wi-Fi network(s) with broken or no encryption",
            weak.join(" | "),
            "WEP, and WPA with TKIP, were broken years ago: traffic on such a network can be read and its key recovered by anybody in range. An open network has no encryption at all. These are joined only when somebody chooses them, unless marked as joined by itself.",
            "Forget the ones no longer used. For your own network, change the access point to WPA2 or WPA3.",
            "T1557",
        ));
    }
    if !live.is_empty() {
        let mut names: Vec<String> = live.iter().map(|w| format!("{}{}", item(w), if w.auto { "" } else { ", joined when asked" })).collect();
        names.sort();
        out.push(finding(
            "HF-LAT-WIFI-SAVED",
            Severity::Info,
            "Wi-Fi networks this machine has saved",
            names.join(" | "),
            "Every network listed is one this machine has been on and (unless marked otherwise) will join again by itself. A name nobody recognises is worth a question: where was the machine, or who added it.",
            "Nothing to fix by itself. Forget networks that are no longer used.",
            "",
        ));
    }
    if !f.domain.is_empty() && !f.laps {
        out.push(finding(
            "HF-LAT-NO-LAPS",
            Severity::Low,
            "No rotation of the local administrator's password is configured on this domain machine",
            format!("joined to {}; no Windows LAPS or legacy LAPS policy found", f.domain),
            "Domain machines installed from one image usually share one local administrator password. Whoever gets it from one machine signs in to all the others.",
            "Turn on Windows LAPS (built into Windows 10/11 and Server 2019 and later) for the domain or Entra ID.",
            "T1078.003",
        ));
    }
    let tcp: Vec<&Listener> = f.listeners.iter().filter(|l| l.proto == "tcp" && l.open_to_network()).collect();
    // One line per port and program, in port order, with every address it listens on.
    let lines = |risky: bool| -> Vec<String> {
        let mut groups: Vec<(u16, String, u32, Vec<&str>)> = Vec::new();
        for l in tcp.iter().filter(|l| port_name(l.port).1 == risky && (risky || l.port < 49152)) {
            match groups.iter_mut().find(|g| g.0 == l.port && g.2 == l.pid) {
                Some(g) => g.3.push(&l.addr),
                None => groups.push((l.port, l.label(), l.pid, vec![&l.addr])),
            }
        }
        groups.sort_by_key(|g| (g.0, g.2));
        groups
            .iter()
            .map(|(port, process, pid, addrs)| {
                let name = port_name(*port).0;
                let everywhere = addrs.iter().all(|a| *a == "0.0.0.0" || *a == "::");
                let sample = tcp.iter().find(|l| l.port == *port && l.pid == *pid).map(|l| (**l).clone()).unwrap_or_default();
                format!("tcp {port}{} by {} (process {pid}) on {}{}", if name.is_empty() { String::new() } else { format!(" ({name})") }, process, if everywhere { "every address".to_string() } else { addrs.join(", ") }, reach_text(&sample, &f.fw_rules, &f.fw_profiles))
            })
            .collect()
    };
    let risky = lines(true);
    if !risky.is_empty() {
        out.push(finding(
            "HF-LAT-RISKY-LISTENER",
            Severity::Medium,
            "A service that should not face a network is listening for connections from other machines",
            risky.join(" | "),
            "Remote control tools, databases and management interfaces often have no sign-in, or a weak one, out of the box. Listening on a network address means any machine that can reach this one can talk to it, unless the firewall stops it. Where the firewall's rules could be read, each line says what they do with the port.",
            "Make it listen on 127.0.0.1 only if it is used from this machine alone; otherwise set a strong sign-in and limit the firewall rule to the addresses that need it.",
            "T1021",
        ));
    }
    // Dynamic ports are Windows' own callbacks: counted, not listed.
    let open = lines(false);
    if !open.is_empty() {
        out.push(finding(
            "HF-LAT-LISTENERS",
            Severity::Info,
            "Programs waiting for connections from the network",
            format!("{}{}", open.join(" | "), match tcp.iter().filter(|l| l.port >= 49152 && !port_name(l.port).1).count() { 0 => String::new(), n => format!(" | and {n} on dynamic ports (LISTEN lines in the report)") }),
            "Each is a way onto this machine for whoever can reach it and get past its sign-in. Where the firewall's rules could be read, each line says whether a stored allow rule lets it in and on which network profiles, and what the profiles do by default when no rule does. Rules are matched by port, program and service; block rules and rules that name their ports by a keyword are not weighed, and nothing was tested from outside.",
            "Stop or uninstall what is not needed. For what stays, limit its firewall rule to the Private or Domain profile or to the addresses that need it.",
            "T1046",
        ));
    }
    // Remote entry points the firewall lets in on public networks (a cafe, a hotel, a direct internet line).
    if let Some(rules) = &f.fw_rules {
        let mut public: Vec<String> = Vec::new();
        for l in tcp.iter().filter(|l| matches!(l.port, 22 | 135 | 139 | 445 | 3389 | 5985 | 5986) || port_name(l.port).1) {
            let r = reach(l, rules);
            if r.open_profiles.iter().any(|p| p == "Public" || p == "every profile") {
                let line = format!("tcp {} ({}) by {}", l.port, port_name(l.port).0, l.label());
                if !public.contains(&line) {
                    public.push(line);
                }
            }
        }
        if !public.is_empty() {
            // Whether that profile is the one in force now: the network last connected to.
            if let Some(n) = latest(&f.networks) {
                public.push(format!("the network last connected to, \"{}\" ({}), is set as {}{}", n.name, n.last, n.category, if n.category == "Public" { ": these rules are in force on it" } else { "" }));
            }
            out.push(finding(
                "HF-LAT-PUBLIC-EXPOSURE",
                Severity::Medium,
                "Remote access or file sharing is let through the firewall on public networks",
                public.join(" | "),
                "The Public profile applies on networks Windows does not know: a hotel, a cafe, a line straight to the internet. A rule that lets Remote Desktop, file sharing or remote management in there, from any address, offers the machine's sign-in to everybody on that network. This reads the rules as stored; it does not test the port from outside.",
                "Limit the rule to the Private or Domain profile, or to the addresses that need it: Windows Defender Firewall with Advanced Security > Inbound Rules > the rule > Advanced / Scope. For Remote Desktop: Set-NetFirewallRule -DisplayGroup \"Remote Desktop\" -Profile Private,Domain. Check first that the network you use it on is not itself set as Public (Get-NetConnectionProfile).",
                "T1133",
            ));
        }
    }
    let wide: Vec<String> = f.share_access.iter().filter(|a| !a.writers.is_empty() && !default_share(&a.name)).map(|a| format!("{} (changeable by {})", a.name, a.writers.join(", "))).collect();
    if !wide.is_empty() {
        out.push(finding(
            "HF-LAT-SHARE-WRITABLE",
            Severity::Medium,
            "Shared folder(s) that accounts without administrator rights may change",
            wide.join(" | "),
            "Whoever may write to a share from the network can leave programs and shortcuts there for others to open, and can overwrite what is there. With Everyone or Guests on the list, no account is needed at all where guest access is on.",
            "Give write access only to the groups that need it (Get-SmbShareAccess, Revoke-SmbShareAccess), and check the folder's own permissions too: the tighter of the two applies.",
            "T1080",
        ));
    }
    let wide_pipes: Vec<String> = f.weak_pipes.iter().filter(|p| p.writers.iter().any(|w| {
        let sid = crate::escalate::sid_of(w);
        sid == "S-1-1-0" || sid == "S-1-5-7" // Everyone, Anonymous
    })).map(|p| {
        let owner = if p.owner_process.is_empty() { String::new() } else { format!(" by {}", p.owner_process) };
        format!("\\\\.\\pipe\\{}{} (writable by {})", p.name, owner, p.writers.join(", "))
    }).collect();
    if !wide_pipes.is_empty() {
        out.push(finding(
            "HF-LAT-WEAK-PIPES",
            Severity::Low,
            "Named pipe(s) that Everyone or anonymous connections can write to",
            wide_pipes.join(" | "),
            "A named pipe is how programs on the same machine talk to each other. When a service creates a pipe that everyone can write to, an attacker who can run code on the machine may be able to impersonate the service's account (a token-impersonation attack). Many Windows services set tight permissions by default; a pipe open to any user is unusual. Pipes made for a single client are not opened (the PIPES line counts them): reading their permissions would take the place of the client they wait for.",
            "Find out what creates each pipe (the owner column) and whether it checks who is at the other end. Where it does not, ask the maker for a fix, or restrict who can connect.",
            "T1134.001",
        ));
    }
    let extra: Vec<String> = f.shares.iter().filter(|(n, _)| !default_share(n)).map(|(n, p)| format!("{n} -> {p}")).collect();
    if !extra.is_empty() {
        out.push(finding(
            "HF-LAT-SHARES",
            Severity::Info,
            "Folders this machine shares on the network",
            extra.join(" | "),
            "Each share is a door from the network. Who may use each one was not read.",
            "Check each with Get-SmbShareAccess; remove shares that are not needed and never give Everyone write access.",
            "T1135",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_pointed_out() {
        let tight = Facts { smb_server_signing: Some(1), llmnr_policy: Some(0), netbios: vec![("a".into(), Some(2))], lm_level: Some(5), rdp_deny: Some(1), shares: vec![("C$".into(), r"C:\".into()), ("ADMIN$".into(), r"C:\Windows".into())], ..Default::default() };
        assert!(judge(&tight).is_empty(), "{:?}", judge(&tight));
        // A stock workgroup Windows 10: the defaults, nothing set.
        let stock = Facts { netbios: vec![("a".into(), Some(0))], rdp_deny: Some(1), ..Default::default() };
        assert_eq!(judge(&stock).iter().map(|x| (x.id, x.severity)).collect::<Vec<_>>(), [("HF-LAT-SMB-SIGNING-NOT-REQUIRED", Severity::Medium), ("HF-LAT-NAME-POISONING", Severity::Low)]);
        // The same on Windows 11 24H2 and later: signing is the default there.
        let newer = Facts { build: 26100, ..stock.clone() };
        assert_eq!(judge(&newer).iter().map(|x| x.id).collect::<Vec<_>>(), ["HF-LAT-NAME-POISONING"]);
        assert!(judge(&Facts { smb_server_signing: Some(0), ..newer }).iter().any(|x| x.id == "HF-LAT-SMB-SIGNING-NOT-REQUIRED"));
        let bad = Facts { domain: "corp.example".into(), lm_level: Some(1), smb1: Some(1), everyone_includes_anonymous: Some(1), rdp_deny: Some(0), rdp_nla: Some(0), shares: vec![("Scans".into(), r"D:\Scans".into())], ..stock };
        assert_eq!(
            judge(&bad).iter().map(|x| x.id).collect::<Vec<_>>(),
            ["HF-LAT-OLD-NTLM", "HF-LAT-SMB-SIGNING-NOT-REQUIRED", "HF-LAT-SMB1", "HF-LAT-NAME-POISONING", "HF-LAT-ANONYMOUS", "HF-LAT-RDP-NO-NLA", "HF-LAT-NO-LAPS", "HF-LAT-SHARES"]
        );
        assert!(default_share("d$") && !default_share("Data$") && !default_share("Scans"));
        // Port forwarding, the hosts file, proxies and mapped drives.
        assert_eq!(hosts_line("127.0.0.1   localhost   # the usual"), Some(("127.0.0.1".into(), "localhost".into())));
        assert_eq!((hosts_line("# 102.54.94.97 rhino.acme.com"), hosts_line("   "), hosts_line("10.1.2.3")), (None, None, None));
        let net2 = Facts { port_proxy: vec!["0.0.0.0:8443 -> 10.0.0.5:3389".into()], hosts: vec![("0.0.0.0".into(), "www.windowsupdate.com update.microsoft.com".into()), ("10.0.0.9".into(), "nas.home".into())], proxies: vec![("user S-1-5-21-1-2-3-1001".into(), "proxy 10.0.0.2:8080".into())], mapped_drives: vec![("S-1-5-21-1-2-3-1001".into(), "Z".into(), r"\\nas\share".into())], ..tight.clone() };
        assert_eq!(judge(&net2).iter().map(|x| (x.id, x.severity)).collect::<Vec<_>>(), [("HF-LAT-PORT-PROXY", Severity::Medium), ("HF-LAT-HOSTS-SECURITY", Severity::Medium), ("HF-LAT-HOSTS-ENTRIES", Severity::Info), ("HF-LAT-PROXY", Severity::Info), ("HF-LAT-MAPPED-DRIVES", Severity::Info)]);
        assert!(in_order(&tight).iter().any(|x| x.0 == "Port forwarding") && !in_order(&net2).iter().any(|x| matches!(x.0, "Port forwarding" | "Hosts file" | "Proxy")));
        // SSH: nothing installed is said to be in order; a running server is reported with who may come in.
        assert!(in_order(&tight).iter().any(|x| x.0 == "SSH server" && x.1.starts_with("none installed and nothing listens on port 22")));
        let c = parse_sshd_config("# comment\nPort 2222\nPort 22\nPasswordAuthentication no\nPasswordAuthentication yes\nPermitEmptyPasswords=yes\nAllowUsers ann bob\nMatch Group administrators\n  PasswordAuthentication yes\n");
        assert_eq!(c, SshConfig { ports: vec![2222, 22], password: false, empty_passwords: true, pubkey: true, limited_to: vec!["users ann bob".into()] });
        assert_eq!(parse_sshd_config(""), SshConfig { ports: vec![22], password: true, empty_passwords: false, pubkey: true, limited_to: vec![] });
        assert_eq!(count_keys("# mine\nssh-ed25519 AAAA ann@pc\n\nssh-rsa BBBB old\n"), 2);
        let with = |ssh: Ssh| Facts { ssh, ..tight.clone() };
        let stopped = judge(&with(Ssh { server_installed: true, server_state: "stopped", server_start: "manual", ..Default::default() }));
        assert_eq!((stopped[0].id, stopped[0].severity, stopped[0].title.as_str()), ("HF-LAT-SSH-SERVER", Severity::Info, "An SSH server is installed on this machine (not running now)"));
        // As first seen on a real PC: installed, never started, so no configuration file yet.
        assert!(stopped[0].evidence.ends_with("it has no configuration file yet (one is written when the server first starts); OpenSSH's defaults would apply: port 22, passwords and keys accepted"), "{}", stopped[0].evidence);
        let running = judge(&with(Ssh { server_installed: true, server_state: "running", server_start: "automatic", config: Some(parse_sshd_config("")), admin_keys: Some(2), user_keys: vec![(r"C:\Users\ann".into(), 1)], ..Default::default() }));
        assert_eq!((running[0].severity, running[0].evidence.as_str()), (Severity::Low, r"OpenSSH server (sshd): running, start automatic | nothing listens on port 22 now | configured port(s) 22, passwords accepted, keys accepted, for any account that may sign in locally | 2 key(s) accepted for every administrator (administrators_authorized_keys) | 1 key(s) accepted for the user of C:\Users\ann"));
        let keys_only = judge(&with(Ssh { server_installed: true, server_state: "running", server_start: "automatic", config: Some(parse_sshd_config("PasswordAuthentication no")), ..Default::default() }));
        assert_eq!(keys_only[0].severity, Severity::Info);
        let empty = judge(&with(Ssh { server_installed: true, server_state: "running", server_start: "automatic", config: Some(parse_sshd_config("PermitEmptyPasswords yes")), ..Default::default() }));
        assert_eq!(empty[0].severity, Severity::High);
        // Something else answering on port 22 is an SSH server too, whatever it is called.
        let odd = Facts { listeners: vec![Listener { proto: "tcp", addr: "0.0.0.0".into(), port: 22, pid: 9, process: "bvssh.exe".into(), services: vec![] }], ..tight.clone() };
        let hit = judge(&odd).into_iter().find(|x| x.id == "HF-LAT-SSH-SERVER").unwrap();
        assert_eq!((hit.title.as_str(), hit.evidence.as_str()), ("A program is listening on the SSH port (22)", "listening on port 22: bvssh.exe on 0.0.0.0 | no SSH service this tool knows is installed, so what it is and how it signs people in is not known"));
        assert!(!in_order(&odd).iter().any(|x| x.0 == "SSH server"));
        // The second round of settings: quiet when not set or set safely, each named when not.
        let safe = Facts { insecure_guest: Some(0), blank_passwords_remote: Some(1), no_lm_hash: Some(1), remote_assistance: Some(0), rdp_security_layer: Some(2), winrm_basic: Some(0), winrm_unencrypted: Some(0), ..tight.clone() };
        assert!(judge(&safe).is_empty(), "{:?}", judge(&safe).iter().map(|x| x.id).collect::<Vec<_>>());
        let weak = Facts { insecure_guest: Some(1), blank_passwords_remote: Some(0), no_lm_hash: Some(0), null_session: vec!["share: Public".into()], remote_assistance: Some(1), rdp_deny: Some(0), rdp_nla: Some(1), rdp_security_layer: Some(0), winrm_basic: Some(1), winrm_running: true, ..tight.clone() };
        assert_eq!(judge(&weak).iter().map(|x| (x.id, x.severity)).collect::<Vec<_>>(), [
            ("HF-LAT-BLANK-PASSWORDS-REMOTE", Severity::Medium),
            ("HF-LAT-LM-HASHES-STORED", Severity::Medium),
            ("HF-LAT-INSECURE-GUEST", Severity::Medium),
            ("HF-LAT-NULL-SESSION", Severity::Low),
            ("HF-LAT-WINRM-WEAK", Severity::Medium),
            ("HF-LAT-RDP-OLD-ENCRYPTION", Severity::Low),
            ("HF-LAT-REMOTE-ASSISTANCE", Severity::Info),
            ("HF-LAT-RDP-ON", Severity::Info),
        ]);
        // Listeners: a database on every address is pointed out, the same on loopback is not.
        let l = |addr: &str, port: u16, process: &str| Listener { proto: "tcp", addr: addr.into(), port, pid: 4, process: process.into(), services: vec![] };
        let net = Facts { listeners: vec![l("0.0.0.0", 445, "System"), l("0.0.0.0", 6379, "redis-server.exe"), l("127.0.0.1", 5432, "postgres.exe"), l("::", 11434, "ollama.exe"), l("0.0.0.0", 49670, "services.exe")], share_access: vec![ShareAccess { name: "Scans".into(), writers: vec!["Everyone (S-1-1-0)".into()], readers: vec![] }, ShareAccess { name: "C$".into(), writers: vec!["x".into()], readers: vec![] }], ..tight.clone() };
        let got = judge(&net);
        assert_eq!(got.iter().map(|x| x.id).collect::<Vec<_>>(), ["HF-LAT-RISKY-LISTENER", "HF-LAT-LISTENERS", "HF-LAT-SHARE-WRITABLE"]);
        assert_eq!(got[0].evidence, "tcp 6379 (Redis) by redis-server.exe (process 4) on every address | tcp 11434 (Ollama model server (no sign-in)) by ollama.exe (process 4) on every address");
        assert_eq!(got[1].evidence, "tcp 445 (Windows file sharing (SMB)) by System (process 4) on every address | and 1 on dynamic ports (LISTEN lines in the report)");
        assert_eq!(got[2].evidence, "Scans (changeable by Everyone (S-1-1-0))");
        // The firewall's rules, matched to listeners.
        let rdp = fw_rule(r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|App=%SystemRoot%\system32\svchost.exe|Svc=termservice|Name=@FirewallAPI.dll,-28775|EmbedCtxt=@FirewallAPI.dll,-28752|").unwrap();
        assert_eq!((rdp.protocol, rdp.ports.clone(), rdp.app.as_str(), rdp.profiles.len(), rdp.limited), (Some(6), vec![(3389, 3389)], "svchost.exe", 0, false));
        assert!(fw_rule("v2.31|Action=Block|Active=TRUE|Dir=In|LPort=1|").is_none() && fw_rule("v2.31|Action=Allow|Active=FALSE|Dir=In|").is_none() && fw_rule("v2.31|Action=Allow|Active=TRUE|Dir=Out|").is_none());
        let smb = fw_rule("v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|Profile=Domain|LPort=445|RA4=LocalSubnet|App=System|Name=x|").unwrap();
        let game = fw_rule(r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Public|App=C:\Games\game.exe|Name=Game|").unwrap();
        let udp = fw_rule("v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=3389|Name=u|").unwrap();
        let rules = vec![rdp, smb, game, udp];
        assert_eq!(reach(&l("0.0.0.0", 3389, "svchost.exe"), &rules), Reach { rules: 1, open_profiles: vec!["every profile".into()], limited_only: false });
        assert_eq!(reach(&l("0.0.0.0", 445, "System"), &rules), Reach { rules: 1, open_profiles: vec![], limited_only: true });
        assert_eq!(reach(&l("0.0.0.0", 27015, "game.exe"), &rules).open_profiles, ["Public"]);
        assert_eq!(reach(&l("0.0.0.0", 6379, "redis-server.exe"), &rules).rules, 0);
        // A rule for port 3389 and svchost does not cover another program on that port.
        assert_eq!(reach(&l("0.0.0.0", 3389, "other.exe"), &rules).rules, 0);
        // Seen on a real PC: a UPnP rule for System on the Public profile and a per-service
        // svchost rule, neither with a port. Neither opens file sharing or another service's port.
        let upnp = fw_rule("v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Public|App=System|Name=@FirewallAPI.dll,-32762|TTK2_27=UPnP|").unwrap();
        let persvc = fw_rule(r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=%SystemRoot%\system32\svchost.exe|Svc=dosvc|Name=x|").unwrap();
        assert!(upnp.port_keyword && persvc.svc == "dosvc");
        let more = vec![upnp, persvc];
        assert_eq!(reach(&l("0.0.0.0", 445, "System"), &more).rules, 0);
        assert_eq!(reach(&l("0.0.0.0", 5040, "svchost.exe"), &more).rules, 0);
        let exposed = Facts { listeners: vec![l("0.0.0.0", 3389, "svchost.exe"), l("0.0.0.0", 445, "System")], fw_rules: Some(rules), ..tight.clone() };
        let got = judge(&exposed);
        assert_eq!(got.iter().map(|x| x.id).collect::<Vec<_>>(), ["HF-LAT-LISTENERS", "HF-LAT-PUBLIC-EXPOSURE"]);
        assert_eq!(got[0].evidence, "tcp 445 (Windows file sharing (SMB)) by System (process 4) on every address [firewall: let in from some addresses only] | tcp 3389 (Remote Desktop) by svchost.exe (process 4) on every address [firewall: let in on every profile]");
        assert_eq!(got[1].evidence, "tcp 3389 (Remote Desktop) by svchost.exe");
        // With the service named and the network known.
        let mut named = exposed.clone();
        named.listeners[0].services = vec!["TermService".into()];
        named.networks = vec![Network { name: "Home".into(), category: "Private", last: "2026-12-01 10:00".into() }, Network { name: "Cafe".into(), category: "Public", last: "2026-12-08 20:12".into() }];
        assert_eq!(judge(&named)[1].evidence, "tcp 3389 (Remote Desktop) by svchost.exe (TermService) | the network last connected to, \"Cafe\" (2026-12-08 20:12), is set as Public: these rules are in force on it");
        // WinRM TrustedHosts: "*" is Medium when running, Low when not.
        let winrm_wild = Facts { winrm_trusted_hosts: "*".into(), winrm_running: true, ..tight.clone() };
        let hit = judge(&winrm_wild).into_iter().find(|x| x.id == "HF-LAT-WINRM-TRUSTED-HOSTS").unwrap();
        assert_eq!(hit.severity, Severity::Medium);
        let winrm_named = Facts { winrm_trusted_hosts: "server1,server2".into(), winrm_running: false, ..tight.clone() };
        let hit = judge(&winrm_named).into_iter().find(|x| x.id == "HF-LAT-WINRM-TRUSTED-HOSTS").unwrap();
        assert_eq!(hit.severity, Severity::Low);
        assert!(judge(&tight).iter().all(|x| x.id != "HF-LAT-WINRM-TRUSTED-HOSTS"));
        // WinRM CredSSP: Medium when running.
        let credssp = Facts { winrm_credssp: Some(1), winrm_running: true, ..tight.clone() };
        assert!(judge(&credssp).iter().any(|x| x.id == "HF-LAT-WINRM-CREDSSP" && x.severity == Severity::Medium));
        assert!(judge(&Facts { winrm_credssp: Some(0), ..tight.clone() }).iter().all(|x| x.id != "HF-LAT-WINRM-CREDSSP"));
        // Firewall profiles. A profile that is off or allows by default is the hardening
        // section's finding, not a second one here; here they decide what a listener's line says.
        let prof = |name: &'static str, enabled: bool, block: bool| FwProfile { name, enabled, default_inbound_block: block };
        let all_on = vec![prof("Domain", true, true), prof("Private", true, true), prof("Public", true, true)];
        let fw_off = Facts { fw_profiles: vec![prof("Private", true, true), prof("Public", false, true)], ..tight.clone() };
        let fw_allow = Facts { fw_profiles: vec![prof("Private", true, false)], ..tight.clone() };
        assert!(judge(&fw_off).is_empty() && judge(&fw_allow).is_empty());
        assert!(in_order(&Facts { fw_profiles: all_on.clone(), ..tight.clone() }).iter().any(|x| x.0 == "Firewall profiles"));
        assert!(!in_order(&fw_off).iter().any(|x| x.0 == "Firewall profiles") && !in_order(&fw_allow).iter().any(|x| x.0 == "Firewall profiles"));
        let rdp_rule = Some(vec![fw_rule(r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|LPort=3389|App=%SystemRoot%\system32\svchost.exe|Svc=termservice|Name=r|").unwrap()]);
        let redis = l("0.0.0.0", 6379, "redis-server.exe");
        // No rule, every profile on and blocking: not reachable, and the line says so.
        assert_eq!(firewall_note(&redis, &rdp_rule, &all_on), "no allow rule found, so blocked by the profiles' default");
        // Profiles not known: only what the rules say.
        assert_eq!(firewall_note(&redis, &rdp_rule, &[]), "no allow rule found");
        // A profile that is off, or allows by default, opens the port there whatever the rules say.
        assert_eq!(firewall_note(&redis, &rdp_rule, &fw_off.fw_profiles), "no allow rule found; the firewall is OFF on Public: reachable there whatever the rules say");
        assert_eq!(firewall_note(&redis, &rdp_rule, &fw_allow.fw_profiles), "no allow rule found; Private allows inbound by default: reachable there whatever the rules say");
        assert_eq!(firewall_note(&l("0.0.0.0", 3389, "svchost.exe"), &rdp_rule, &all_on), "let in on Private");
        assert_eq!(firewall_note(&redis, &None, &all_on), "");
        // Services behind a shared svchost.exe: a rule for one service does not open another's
        // port, and a rule for a service with no port covers that service when it is alone in its process.
        let hosted = |port: u16, services: &[&str]| Listener { services: services.iter().map(|s| s.to_string()).collect(), ..l("0.0.0.0", port, "svchost.exe") };
        let svc_rules = vec![
            fw_rule(r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|App=%SystemRoot%\system32\svchost.exe|Svc=CDPSvc|Name=cdp|").unwrap(),
            fw_rule(r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=7680|App=%SystemRoot%\system32\svchost.exe|Svc=dosvc|Name=do|").unwrap(),
        ];
        assert_eq!(reach(&hosted(5040, &["CDPSvc"]), &svc_rules).open_profiles, ["Private"]);
        assert_eq!(reach(&hosted(5040, &["CDPSvc", "Other"]), &svc_rules).rules, 0);
        assert_eq!(reach(&hosted(7680, &["DoSvc"]), &svc_rules).open_profiles, ["every profile"]);
        // Port 7680 held by another service: the delivery-optimisation rule is not for it.
        assert_eq!(reach(&hosted(7680, &["Other"]), &svc_rules).rules, 0);
    }

    #[test]
    fn saved_wifi_networks_and_remote_desktop_switches() {
        // Profile files as Windows writes them (seen on a real PC), with a made-up key.
        let profile = |name: &str, mode: &str, auth: &str, enc: &str, extra: &str| {
            format!("<?xml version=\"1.0\"?>\r\n<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\r\n\t<name>{name}</name>\r\n\t<SSIDConfig>\r\n\t\t<SSID>\r\n\t\t\t<hex>41</hex>\r\n\t\t\t<name>{name}</name>\r\n\t\t</SSID>{extra}\r\n\t</SSIDConfig>\r\n\t<connectionType>ESS</connectionType>\r\n\t<connectionMode>{mode}</connectionMode>\r\n\t<MSM>\r\n\t\t<security>\r\n\t\t\t<authEncryption>\r\n\t\t\t\t<authentication>{auth}</authentication>\r\n\t\t\t\t<encryption>{enc}</encryption>\r\n\t\t\t\t<useOneX>false</useOneX>\r\n\t\t\t</authEncryption>\r\n\t\t\t<sharedKey>\r\n\t\t\t\t<keyType>passPhrase</keyType>\r\n\t\t\t\t<protected>true</protected>\r\n\t\t\t\t<keyMaterial>01000000D08C9DDF0115D1118C7A00C0SECRETKEY</keyMaterial>\r\n\t\t\t</sharedKey>\r\n\t\t</security>\r\n\t</MSM>\r\n</WLANProfile>\r\n")
        };
        let read = |xml: String, adapter: &str| Wifi { adapter: adapter.into(), ..parse_wifi(&xml).expect("a profile") };
        let cafe = read(profile("Cafe &amp; Bar", "auto", "open", "none", ""), "Wi-Fi");
        assert_eq!(cafe, Wifi { name: "Cafe & Bar".into(), adapter: "Wi-Fi".into(), authentication: "open".into(), encryption: "none".into(), auto: true, hidden: false });
        let home = read(profile("Home", "auto", "WPA3SAE", "AES", ""), "Wi-Fi");
        // The key is in the file and in nothing this tool keeps.
        assert!(!format!("{home:?}").contains("SECRETKEY") && profile("Home", "auto", "WPA3SAE", "AES", "").contains("SECRETKEY"));
        let hotel = read(profile("Hotel", "manual", "open", "none", ""), "Wi-Fi");
        let old = read(profile("Workshop", "auto", "open", "WEP", "\r\n\t\t<nonBroadcast>true</nonBroadcast>"), "Wi-Fi");
        let tkip = read(profile("Shed", "manual", "WPAPSK", "TKIP", ""), "Wi-Fi");
        let gone = read(profile("Old open", "auto", "open", "none", ""), "");
        assert_eq!([&cafe, &home, &hotel, &old, &tkip].map(|w| w.security()), ["open, no password", "WPA3 with a password", "open, no password", "WEP", "WPA with a password, TKIP"]);
        assert_eq!((old.hidden, old.open(), old.old(), home.old(), parse_wifi("<WLANAPProfile><name>x</name></WLANAPProfile>"), parse_wifi("not xml")), (true, false, true, false, None, None));
        let f = Facts { rdp_deny: Some(1), wifi: vec![cafe, home.clone(), hotel, old, tkip, gone.clone()], ..Default::default() };
        let found = judge(&f);
        let got: Vec<(&str, Severity, &str)> = found.iter().filter(|x| x.id.starts_with("HF-LAT-WIFI")).map(|x| (x.id, x.severity, x.evidence.as_str())).collect();
        assert_eq!(
            got,
            [
                ("HF-LAT-WIFI-OPEN-AUTO", Severity::Medium, "\"Cafe & Bar\" (open, no password)"),
                ("HF-LAT-WIFI-WEAK", Severity::Low, "\"Hotel\" (open, no password), joined when asked | \"Workshop\" (WEP, hidden network: this machine calls for it by name), joined by itself | \"Shed\" (WPA with a password, TKIP), joined when asked"),
                ("HF-LAT-WIFI-SAVED", Severity::Info, "\"Cafe & Bar\" (open, no password) | \"Home\" (WPA3 with a password) | \"Hotel\" (open, no password), joined when asked | \"Shed\" (WPA with a password, TKIP), joined when asked | \"Workshop\" (WEP, hidden network: this machine calls for it by name)"),
            ]
        );
        // Networks of an adapter that is gone are never joined: listed in the records, no finding.
        assert!(!judge(&Facts { rdp_deny: Some(1), wifi: vec![gone], ..Default::default() }).iter().any(|x| x.id.starts_with("HF-LAT-WIFI")));
        assert!(!judge(&Facts { rdp_deny: Some(1), wifi: vec![home], ..Default::default() }).iter().any(|x| matches!(x.id, "HF-LAT-WIFI-OPEN-AUTO" | "HF-LAT-WIFI-WEAK")));
        // Remote Desktop's two quiet switches: not set says nothing; set says so, more with Remote Desktop on.
        let rdp = |deny: u32, restricted: Option<u32>, shadow: Option<u32>| judge(&Facts { rdp_deny: Some(deny), rdp_nla: Some(1), rdp_restricted_admin: restricted, rdp_shadow: shadow, ..Default::default() }).iter().filter(|x| matches!(x.id, "HF-LAT-RDP-RESTRICTED-ADMIN" | "HF-LAT-RDP-SHADOW-NO-CONSENT")).map(|x| (x.id, x.severity)).collect::<Vec<_>>();
        assert_eq!(rdp(0, None, None), []);
        assert_eq!(rdp(0, Some(1), Some(1)), []);
        assert_eq!(rdp(0, Some(0), Some(3)), [("HF-LAT-RDP-RESTRICTED-ADMIN", Severity::Medium)]);
        assert_eq!(rdp(1, Some(0), Some(2)), [("HF-LAT-RDP-RESTRICTED-ADMIN", Severity::Low), ("HF-LAT-RDP-SHADOW-NO-CONSENT", Severity::Medium)]);
        assert_eq!(rdp(1, None, Some(4)), [("HF-LAT-RDP-SHADOW-NO-CONSENT", Severity::Medium)]);
    }

    #[test]
    fn connections_ssh_clients_and_protocol_settings() {
        let c = |process: &str, pid: u32, remote: &str, port: u16| Connection { remote: remote.into(), remote_port: port, local_port: 50000, pid, process: process.into() };
        assert_eq!([launcher("mshta.exe"), launcher("PowerShell.EXE"), launcher("cmd"), launcher("chrome.exe"), launcher("")], [Some(true), Some(false), Some(false), None, None]);
        // A browser and a mail program online is a list; a file server on the local network is not on it.
        let usual = Facts { rdp_deny: Some(1), connections: vec![c("browser.exe", 10, "203.0.113.5", 443), c("browser.exe", 10, "203.0.113.5", 443), c("browser.exe", 10, "2001:db8::7", 443), c("mail.exe", 11, "198.51.100.2", 993), c("System", 4, "192.168.1.20", 445)], ..Default::default() };
        let got = judge(&usual);
        let net: Vec<(&str, Severity, &str)> = got.iter().filter(|x| x.id.starts_with("HF-LAT-CONNECTION")).map(|x| (x.id, x.severity, x.evidence.as_str())).collect();
        assert_eq!(net, [("HF-LAT-CONNECTIONS", Severity::Info, "browser.exe: 3 connection(s) to 2 address(es), port(s) 443 | mail.exe: 1 connection(s) to 1 address(es), port(s) 993")]);
        // A command window online is worth a look; mshta online is worse.
        let shell = judge(&Facts { rdp_deny: Some(1), connections: vec![c("powershell.exe", 20, "203.0.113.5", 443)], ..Default::default() });
        assert_eq!(shell.iter().find(|x| x.id == "HF-LAT-CONNECTION-LAUNCHER").map(|x| (x.severity, x.attack, x.evidence.as_str())), Some((Severity::Low, "T1218", "powershell.exe (process 20) to 203.0.113.5 port 443")));
        let odd = judge(&Facts { rdp_deny: Some(1), connections: vec![c("powershell.exe", 20, "203.0.113.5", 443), c("mshta.exe", 21, "203.0.113.6", 80), c("rundll32.exe", 22, "10.1.2.3", 445)], ..Default::default() });
        assert_eq!(odd.iter().find(|x| x.id == "HF-LAT-CONNECTION-LAUNCHER").map(|x| (x.severity, x.evidence.as_str())), Some((Severity::Medium, "mshta.exe (process 21) to 203.0.113.6 port 80 | powershell.exe (process 20) to 203.0.113.5 port 443")));
        assert!(!judge(&Facts { rdp_deny: Some(1), connections: vec![c("rundll32.exe", 22, "10.1.2.3", 445)], ..Default::default() }).iter().any(|x| x.id.starts_with("HF-LAT-CONNECTION")));

        // known_hosts as OpenSSH writes it: names, addresses, a port, two key types for one host, a hashed entry, a marker.
        let (hosts, hashed) = parse_known_hosts("# a comment\ngit.example.org,192.0.2.10 ssh-ed25519 AAAAC3Nza\ngit.example.org ecdsa-sha2-nistp256 AAAAE2Vj\n[backup.example.org]:2222 ssh-rsa AAAAB3Nz\n|1|c2FsdA==|aGFzaA== ssh-ed25519 AAAAC3Nza\n@cert-authority *.example.net ssh-ed25519 AAAAC3Nza\n\n");
        assert_eq!((hosts, hashed), (vec!["*.example.net".to_string(), "192.0.2.10".into(), "[backup.example.org]:2222".into(), "git.example.org".into()], 1));
        let (configured, weak) = parse_ssh_config("# mine\nForwardAgent no\n\nHost jump\n    HostName bastion.example.org\n    User ann\n    Port 2222\n\nHost lab-*\n  StrictHostKeyChecking no\n  UserKnownHostsFile=/dev/null\n\nHost db\n  hostname=10.1.2.9\n  ProxyJump jump\n  ForwardAgent yes\n");
        assert_eq!(configured, ["jump -> ann@bastion.example.org:2222", "db -> 10.1.2.9 through jump"]);
        assert_eq!(weak.iter().map(|w| w.split(':').next().unwrap()).collect::<Vec<_>>(), ["StrictHostKeyChecking off for host lab-*", "known hosts are thrown away for host lab-*", "ForwardAgent on for host db"]);
        assert_eq!(parse_ssh_config("StrictHostKeyChecking off\n").1[0].split(':').next(), Some("StrictHostKeyChecking off for every host"));
        assert_eq!(parse_ssh_config("Host a\n  StrictHostKeyChecking accept-new\n  ForwardAgent no\n"), (vec![], vec![]));
        let client = SshClient { user: "ann".into(), hosts: vec!["192.0.2.10".into(), "git.example.org".into()], hashed: 1, configured, weak };
        let got = judge(&Facts { rdp_deny: Some(1), ssh_clients: vec![client, SshClient { user: "bob".into(), ..Default::default() }], ..Default::default() });
        let ssh: Vec<(&str, Severity)> = got.iter().filter(|x| x.id.starts_with("HF-LAT-SSH-")).map(|x| (x.id, x.severity)).collect();
        assert_eq!(ssh, [("HF-LAT-SSH-CLIENT-WEAK", Severity::Low), ("HF-LAT-SSH-TARGETS", Severity::Info)]);
        assert_eq!(got.iter().find(|x| x.id == "HF-LAT-SSH-TARGETS").unwrap().evidence, "ann: has connected to 192.0.2.10, git.example.org; 1 more whose names are stored hashed; set up: jump -> ann@bastion.example.org:2222, db -> 10.1.2.9 through jump");

        // Protocol settings: as Windows ships them (seen on a real PC: LDAP 1, NTLM 0x20000000, no Kerberos policy) says nothing.
        let ids = |f: Facts| judge(&f).iter().filter(|x| matches!(x.id, "HF-LAT-LDAP-SIGNING-OFF" | "HF-LAT-KERBEROS-OLD-ENCRYPTION" | "HF-LAT-NTLM-SESSION-WEAK")).map(|x| (x.id, x.severity, x.evidence.clone())).collect::<Vec<_>>();
        assert_eq!(ids(Facts { rdp_deny: Some(1), ldap_client_signing: Some(1), ntlm_min_client: Some(0x2000_0000), ntlm_min_server: Some(0x2000_0000), ..Default::default() }), []);
        assert_eq!(ids(Facts { rdp_deny: Some(1), ldap_client_signing: Some(2), kerberos_types: Some(0x18), ntlm_min_client: Some(0x2008_0000), ..Default::default() }), []);
        assert_eq!(
            ids(Facts { rdp_deny: Some(1), ldap_client_signing: Some(0), kerberos_types: Some(0x1c), ntlm_min_client: Some(0), ntlm_min_server: Some(0x2000_0000), ..Default::default() }),
            [
                ("HF-LAT-LDAP-SIGNING-OFF", Severity::Medium, "LDAPClientIntegrity=0".to_string()),
                ("HF-LAT-KERBEROS-OLD-ENCRYPTION", Severity::Low, "SupportedEncryptionTypes=0x1c: allows RC4".to_string()),
                ("HF-LAT-NTLM-SESSION-WEAK", Severity::Low, "as a client (NtlmMinClientSec) = 0x0".to_string()),
            ]
        );
        assert_eq!(ids(Facts { rdp_deny: Some(1), kerberos_types: Some(0x1f), ..Default::default() })[0].1, Severity::Medium);
    }
}
