//! The network settings `crate::lateral` judges. Registry reads only.

use super::reg::{Key, Root, Value, View};
use crate::lateral::Facts;

fn key(path: &str) -> Option<Key> {
    Key::open(Root::Machine, path, View::Native64).ok().flatten()
}

fn num(path: &str, name: &str) -> Option<u32> {
    key(path)?.dword(name)
}

pub fn collect() -> Facts {
    let services = r"SYSTEM\CurrentControlSet\Services";
    let lsa = r"SYSTEM\CurrentControlSet\Control\Lsa";
    let ts = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
    let mut f = Facts {
        build: super::sys::os().ok().and_then(|o| o.build).and_then(|b| b.parse().ok()).unwrap_or(0),
        domain: key(&format!(r"{services}\Tcpip\Parameters")).and_then(|k| k.string("Domain")).unwrap_or_default(),
        smb_server_signing: num(&format!(r"{services}\LanmanServer\Parameters"), "RequireSecuritySignature"),
        smb_client_signing: num(&format!(r"{services}\LanmanWorkstation\Parameters"), "RequireSecuritySignature"),
        smb1: num(&format!(r"{services}\LanmanServer\Parameters"), "SMB1"),
        llmnr_policy: num(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast"),
        lm_level: num(lsa, "LmCompatibilityLevel"),
        restrict_anonymous: num(lsa, "RestrictAnonymous"),
        everyone_includes_anonymous: num(lsa, "EveryoneIncludesAnonymous"),
        rdp_deny: num(ts, "fDenyTSConnections"),
        // Policy first, then the machine's own setting.
        rdp_nla: num(r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "UserAuthentication").or_else(|| num(&format!(r"{ts}\WinStations\RDP-Tcp"), "UserAuthentication")),
        insecure_guest: num(r"SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation", "AllowInsecureGuestAuth").or_else(|| num(&format!(r"{services}\LanmanWorkstation\Parameters"), "AllowInsecureGuestAuth")),
        blank_passwords_remote: num(lsa, "LimitBlankPasswordUse"),
        no_lm_hash: num(lsa, "NoLMHash"),
        remote_assistance: num(r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "fAllowToGetHelp").or_else(|| num(r"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp")),
        rdp_security_layer: num(r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "SecurityLayer").or_else(|| num(&format!(r"{ts}\WinStations\RDP-Tcp"), "SecurityLayer")),
        winrm_basic: num(r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service", "AllowBasic").or_else(|| num(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service", "auth_basic")),
        winrm_unencrypted: num(r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service", "AllowUnencryptedTraffic").or_else(|| num(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service", "allow_unencrypted")),
        winrm_running: super::svc::state("WinRM") == "running",
        laps: [r"SOFTWARE\Microsoft\Policies\LAPS", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS", r"SOFTWARE\Policies\Microsoft\Windows\LAPS"].iter().any(|p| key(p).is_some_and(|k| !k.values().unwrap_or_default().is_empty()))
            || num(r"SOFTWARE\Policies\Microsoft Services\AdmPwd", "AdmPwdEnabled") == Some(1),
        ..Default::default()
    };
    // WinRM settings: TrustedHosts and CredSSP from policy and local config.
    f.winrm_trusted_hosts = key(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Client")
        .and_then(|k| k.string("trusted_hosts"))
        .or_else(|| key(r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Client").and_then(|k| k.string("TrustedHosts")))
        .unwrap_or_default();
    f.winrm_credssp = num(r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service", "AllowCredSSP")
        .or_else(|| num(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service", "allow_credssp"));
    // WinRM listeners: HTTP on 5985, HTTPS on 5986.
    let winrm_listener = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener";
    if let Some(k) = key(winrm_listener) {
        for sub in k.subkeys().unwrap_or_default() {
            let lower = sub.to_lowercase();
            if lower.contains("http") && !lower.contains("https") {
                f.winrm_http_listener = true;
            } else if lower.contains("https") {
                f.winrm_https_listener = true;
            }
        }
    }
    // The firewall profiles as the hardening section reads them (policy first, then the local
    // setting), so both sections say the same. Not set means on, and blocking by default.
    f.fw_profiles = super::harden::profiles().into_iter().map(|p| crate::lateral::FwProfile { name: p.name, enabled: p.enabled != Some(0), default_inbound_block: p.default_inbound != Some(0) }).collect();
    if let Some(k) = key(&format!(r"{services}\LanmanServer\Parameters")) {
        for (name, label) in [("NullSessionShares", "share"), ("NullSessionPipes", "pipe")] {
            if let Ok(Some(Value::Multi(list))) = k.value(name) {
                f.null_session.extend(list.iter().filter(|x| !x.trim().is_empty()).map(|x| format!("{label}: {x}")));
            }
        }
    }
    let interfaces = format!(r"{services}\NetBT\Parameters\Interfaces");
    if let Some(k) = key(&interfaces) {
        for name in k.subkeys().unwrap_or_default() {
            f.netbios.push((name.clone(), num(&format!(r"{interfaces}\{name}"), "NetbiosOptions")));
        }
    }
    // Shares made by hand are stored here; the administrative ones (C$, ADMIN$) are made at start and are not.
    if let Some(k) = key(&format!(r"{services}\LanmanServer\Shares")) {
        for (name, value) in k.values().unwrap_or_default() {
            if let Value::Multi(lines) = value {
                let path = lines.iter().find_map(|l| l.strip_prefix("Path=")).unwrap_or("").to_string();
                f.shares.push((name, path));
            }
        }
    }
    for (name, _) in &f.shares {
        if let Ok(sec) = super::acl::read_share(name) {
            let names = |v: Vec<crate::perm::Writer>| v.into_iter().map(|w| super::acl::display(&w.sid)).collect();
            f.share_access.push(crate::lateral::ShareAccess { name: name.clone(), writers: names(crate::perm::putters(&sec)), readers: names(crate::perm::readers(&sec)) });
        }
    }
    // Networks Windows remembers: name, class (0 public, 1 private, 2 domain), last connection
    // as a 16-byte date (year, month, weekday, day, hour, minute, ...; two bytes each).
    let nets = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles";
    if let Some(k) = key(nets) {
        for id in k.subkeys().unwrap_or_default() {
            let Some(p) = key(&format!(r"{nets}\{id}")) else { continue };
            let last = match p.value("DateLastConnected") {
                Ok(Some(Value::Binary(b))) if b.len() >= 12 => {
                    let w = |i: usize| u16::from_le_bytes([b[i * 2], b[i * 2 + 1]]);
                    format!("{:04}-{:02}-{:02} {:02}:{:02}", w(0), w(1), w(3), w(4), w(5))
                }
                _ => String::new(),
            };
            f.networks.push(crate::lateral::Network { name: p.string("ProfileName").unwrap_or_default(), category: match p.dword("Category") { Some(1) => "Private", Some(2) => "Domain", _ => "Public" }, last });
        }
    }
    // Port forwarding rules: value "address/port" = "address/port" under each kind.
    for kind in ["v4tov4", "v4tov6", "v6tov4", "v6tov6"] {
        if let Some(k) = key(&format!(r"{services}\PortProxy\{kind}\tcp")) {
            for (name, value) in k.values().unwrap_or_default() {
                if let Value::Str(target) = value {
                    f.port_proxy.push(format!("{} -> {} ({kind})", name.replace('/', ":"), target.replace('/', ":")));
                }
            }
        }
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    if let Some(text) = super::persist::read_text(std::path::Path::new(&format!(r"{root}\System32\drivers\etc\hosts"))) {
        f.hosts = text.lines().filter_map(crate::lateral::hosts_line).filter(|(a, n)| !(matches!(a.as_str(), "127.0.0.1" | "::1") && n.eq_ignore_ascii_case("localhost"))).collect();
    }
    // Proxy settings of the machine (policy) and of each signed-in user; mapped drives per user.
    let inet = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let mut proxy = |k: &Key, who: String| {
        if k.dword("ProxyEnable") == Some(1) {
            if let Some(server) = k.string("ProxyServer").filter(|x| !x.is_empty()) {
                f.proxies.push((who.clone(), format!("proxy {server}")));
            }
        }
        if let Some(script) = k.string("AutoConfigURL").filter(|x| !x.is_empty()) {
            // Only the site: the rest of an address can carry a token.
            f.proxies.push((who, format!("configuration script from {}", crate::downloads::site(&script).unwrap_or_else(|| "(an address that is not a web address)".into()))));
        }
    };
    if let Some(k) = key(r"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings") {
        proxy(&k, "machine policy".into());
    }
    if let Ok(Some(users)) = Key::open(Root::Users, "", View::Native64) {
        for sid in users.subkeys().unwrap_or_default().into_iter().filter(|x| (x.starts_with("S-1-5-21-") || x.starts_with("S-1-12-1-")) && !x.ends_with("_Classes")) {
            if let Ok(Some(k)) = Key::open(Root::Users, &format!("{sid}\\{inet}"), View::Native64) {
                proxy(&k, format!("user {sid}"));
            }
            if let Ok(Some(net)) = Key::open(Root::Users, &format!("{sid}\\Network"), View::Native64) {
                for letter in net.subkeys().unwrap_or_default() {
                    if let Some(path) = Key::open(Root::Users, &format!("{sid}\\Network\\{letter}"), View::Native64).ok().flatten().and_then(|k| k.string("RemotePath")) {
                        f.mapped_drives.push((sid.clone(), letter.to_uppercase(), path));
                    }
                }
            }
        }
    }
    f.ssh = ssh();
    f.listeners = listeners();
    // The local rules and those set by policy.
    let mut rules = Vec::new();
    let mut read = false;
    for path in [format!(r"{services}\SharedAccess\Parameters\FirewallPolicy\FirewallRules"), r"SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules".to_string()] {
        if let Some(k) = key(&path) {
            read = true;
            for (_, value) in k.values().unwrap_or_default() {
                if let Value::Str(text) | Value::Expand(text) = value {
                    rules.extend(crate::lateral::fw_rule(&text));
                }
            }
        }
    }
    f.fw_rules = read.then_some(rules);
    (f.weak_pipes, f.pipe_counts) = weak_pipes();
    f.rdp_restricted_admin = num(lsa, "DisableRestrictedAdmin");
    f.rdp_shadow = num(r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "Shadow");
    (f.wifi, f.wifi_unread, f.wifi_hosted) = wifi();
    f.connections = connections();
    f.ssh_clients = ssh_clients();
    // Policy first, then the machine's own setting.
    f.ldap_client_signing = num(r"SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\LDAP", "LDAPClientIntegrity").or_else(|| num(&format!(r"{services}\LDAP"), "LDAPClientIntegrity"));
    f.kerberos_types = num(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters", "SupportedEncryptionTypes");
    f.ntlm_min_client = num(&format!(r"{lsa}\MSV1_0"), "NtlmMinClientSec");
    f.ntlm_min_server = num(&format!(r"{lsa}\MSV1_0"), "NtlmMinServerSec");
    f.ntlm_restrict_sending = num(&format!(r"{lsa}\MSV1_0"), "RestrictSendingNTLMTraffic");
    f
}

/// SSH on this machine: services, the server's settings and the accepted keys. Key files are
/// read only to count their lines; nothing of a key is kept.
fn ssh() -> crate::lateral::Ssh {
    use std::path::Path;
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let read = |p: &str| super::persist::read_text(Path::new(p)).filter(|_| std::fs::metadata(p).is_ok_and(|m| m.len() < 1024 * 1024));
    let mut s = crate::lateral::Ssh {
        server_installed: super::svc::start("sshd").is_some(),
        client_installed: Path::new(&format!(r"{root}\System32\OpenSSH\ssh.exe")).is_file(),
        ..Default::default()
    };
    if s.server_installed {
        (s.server_state, s.server_start) = (super::svc::state("sshd"), super::svc::start("sshd").unwrap_or("unknown"));
        s.config_exists = Path::new(&format!(r"{data}\ssh\sshd_config")).is_file();
        s.config = read(&format!(r"{data}\ssh\sshd_config")).map(|t| crate::lateral::parse_sshd_config(&t));
    }
    if let Some(start) = super::svc::start("ssh-agent") {
        s.agent = (super::svc::state("ssh-agent"), start);
    }
    // Other makers' SSH servers, by the service names they use.
    for name in ["BvSshServer", "FreeSSHDService", "cygsshd", "OpenSSHd", "MobaSSH", "copSSHD", "SolarWinds SFTP Server", "TectiaServer"] {
        if super::svc::start(name).is_some() {
            s.other_servers.push((name.to_string(), super::svc::state(name)));
        }
    }
    s.admin_keys = read(&format!(r"{data}\ssh\administrators_authorized_keys")).map(|t| crate::lateral::count_keys(&t));
    let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    if let Some(list) = key(base) {
        for sid in list.subkeys().unwrap_or_default().into_iter().filter(|x| x.starts_with("S-1-5-21-") || x.starts_with("S-1-12-1-")) {
            let Some(profile) = key(&format!("{base}\\{sid}")).and_then(|k| k.string("ProfileImagePath")) else { continue };
            let profile = crate::harden::expand(&profile, &|n| std::env::var(n).ok());
            if let Some(n) = read(&format!(r"{profile}\.ssh\authorized_keys")).map(|t| crate::lateral::count_keys(&t)).filter(|n| *n > 0) {
                s.user_keys.push((profile, n));
            }
        }
    }
    s
}

/// One named pipe as the pipe file system lists it, without opening the pipe.
pub(crate) struct PipeEntry {
    pub(crate) name: String,
    /// How many instances the server allows at once; u32::MAX is "no limit".
    pub(crate) max_instances: u32,
}

/// Every named pipe with its instance limit, read from the pipe directory itself. Listing the
/// directory connects to nothing.
pub(crate) fn pipe_list() -> Option<Vec<PipeEntry>> {
    let root = super::wide(r"\\.\pipe\");
    let mut out = Vec::new();
    // SAFETY: the directory handle is checked and closed once. The buffer is 8-byte aligned and
    // as long as the size passed; every entry read lies inside the part the call filled, and an
    // entry whose name would run past it ends the walk.
    unsafe {
        let h = CreateFileW(root.as_ptr(), 0x8000_0000, 3, std::ptr::null(), 3, 0, std::ptr::null_mut()); // GENERIC_READ, share read+write, OPEN_EXISTING
        if h.is_null() || h == INVALID_HANDLE {
            return None;
        }
        let mut buf: Vec<u64> = vec![0; 8 * 1024];
        let bytes = buf.len() * 8;
        let mut restart = 1u8;
        loop {
            let mut iosb = [0usize; 2];
            // FileDirectoryInformation = 1
            let status = NtQueryDirectoryFile(h, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), iosb.as_mut_ptr(), buf.as_mut_ptr().cast(), bytes as u32, 1, 0, std::ptr::null(), restart);
            restart = 0;
            if status != 0 {
                break; // STATUS_NO_MORE_FILES, or an error: what was listed so far stands
            }
            let filled = iosb[1].min(bytes);
            let b = std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), filled);
            let mut at = 0usize;
            // An entry: next offset (0), ..., current instances (40), instance limit (48), name length in bytes (60), name (64).
            while at + 64 <= b.len() {
                let next = u32_at(b, at) as usize;
                let name_len = u32_at(b, at + 60) as usize;
                if at + 64 + name_len > b.len() {
                    break;
                }
                let name: Vec<u16> = b[at + 64..at + 64 + name_len].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                out.push(PipeEntry { name: String::from_utf16_lossy(&name), max_instances: u32_at(b, at + 48) });
                if next == 0 {
                    break;
                }
                at += next;
            }
        }
        CloseHandle(h);
    }
    Some(out)
}

/// Named pipes whose permissions let accounts below administrator level write to them.
///
/// Reading a pipe's permissions means opening it (once: see `acl::read_pipe`), and to the pipe's server an open is a client
/// connecting. A server that takes many clients does not notice one more that leaves at once. A
/// pipe made for exactly one client (an instance limit of 1: how a program waits for the one
/// helper process it just started) would be taken by this tool, and the helper it was waiting

/// The TCP connections open now, with the process holding each. Connections of this machine
/// to itself are left out. One moment's picture: Windows' own table, no packet is looked at.
pub(crate) fn connections() -> Vec<crate::lateral::Connection> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    // TCP_TABLE_OWNER_PID_CONNECTIONS = 4: the same rows as the listener table.
    let read = |family: u32| -> Vec<u8> {
        let mut size = 0u32;
        unsafe { GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, family, 4, 0) };
        for _ in 0..4 {
            let mut buf = vec![0u8; size as usize + 1024];
            size = buf.len() as u32;
            // SAFETY: the buffer is `size` bytes long and the call writes at most that.
            if unsafe { GetExtendedTcpTable(buf.as_mut_ptr(), &mut size, 0, family, 4, 0) } == 0 {
                return buf;
            }
        }
        Vec::new()
    };
    let names = process_names();
    let mut out = Vec::new();
    let mut push = |remote: std::net::IpAddr, remote_port: u16, local_port: u16, pid: u32| {
        if !remote.is_loopback() && !remote.is_unspecified() {
            out.push(crate::lateral::Connection { remote: remote.to_string(), remote_port, local_port, pid, process: names.get(&pid).cloned().unwrap_or_default() });
        }
    };
    let t = read(2);
    for i in 0..u32_at(&t, 0) as usize {
        let r = 4 + i * 24;
        push(Ipv4Addr::from(u32_at(&t, r + 12).to_le_bytes()).into(), port_at(&t, r + 16), port_at(&t, r + 8), u32_at(&t, r + 20));
    }
    let t = read(23);
    for i in 0..u32_at(&t, 0) as usize {
        let r = 4 + i * 56;
        let Some(a) = t.get(r + 24..r + 40) else { break };
        let address = Ipv6Addr::from(<[u8; 16]>::try_from(a).unwrap());
        // An IPv4 address written the IPv6 way is shown as the IPv4 address it is.
        push(address.to_ipv4_mapped().map_or(address.into(), Into::into), port_at(&t, r + 44), port_at(&t, r + 20), u32_at(&t, r + 52));
    }
    out.sort_by(|a, b| (&a.process, &a.remote, a.remote_port, a.local_port).cmp(&(&b.process, &b.remote, b.remote_port, b.local_port)));
    out
}

/// What each user's SSH client remembers: `known_hosts` and `config` in the profile's `.ssh`
/// folder. Another user's folder needs administrator and is skipped without it.
pub(crate) fn ssh_clients() -> Vec<crate::lateral::SshClient> {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let mut out = Vec::new();
    let Ok(users) = std::fs::read_dir(format!(r"{drive}\Users")) else { return out };
    let read = |p: std::path::PathBuf| std::fs::metadata(&p).ok().filter(|m| m.is_file() && m.len() < 4 * 1024 * 1024).and_then(|_| std::fs::read(&p).ok()).map(|b| String::from_utf8_lossy(&b).into_owned());
    for user in users.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) {
        let folder = user.path().join(".ssh");
        let (hosts, hashed) = read(folder.join("known_hosts")).map(|t| crate::lateral::parse_known_hosts(&t)).unwrap_or_default();
        let (configured, weak) = read(folder.join("config")).map(|t| crate::lateral::parse_ssh_config(&t)).unwrap_or_default();
        if !hosts.is_empty() || hashed > 0 || !configured.is_empty() || !weak.is_empty() {
            out.push(crate::lateral::SshClient { user: user.file_name().to_string_lossy().into_owned(), hosts, hashed, configured, weak });
        }
    }
    out.sort_by(|a, b| a.user.to_lowercase().cmp(&b.user.to_lowercase()));
    out
}

/// The network adapters Windows has at present, by their id ("{...}", lower case). An adapter
/// that was removed or is disabled is not among them.
pub(crate) fn present_adapters() -> Vec<String> {
    let mut size = 0u32;
    // The first call says how much room the list needs (error 111, buffer too small).
    if unsafe { GetAdaptersInfo(std::ptr::null_mut(), &mut size) } != 111 || size == 0 {
        return Vec::new();
    }
    // Pointer-aligned room: each entry starts with a pointer to the next.
    let mut buf = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>()) + 1];
    if unsafe { GetAdaptersInfo(buf.as_mut_ptr().cast(), &mut size) } != 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut entry = buf.as_ptr().cast::<u8>();
    while !entry.is_null() {
        // An entry: the next entry's address, a number, then the adapter's id as text (260 bytes).
        let name = unsafe { std::slice::from_raw_parts(entry.add(std::mem::size_of::<usize>() + 4), 260) };
        out.push(name.iter().take_while(|c| **c != 0).map(|c| (*c as char).to_ascii_lowercase()).collect());
        entry = unsafe { *entry.cast::<*const u8>() };
    }
    out
}

/// The Wi-Fi networks saved on this machine, from the profile files the wireless service keeps
/// (readable by every user; the key in them is encrypted and is not looked at). Second: how
/// many profile files or folders could not be read. Third: profiles for this machine acting as
/// an access point.
pub(crate) fn wifi() -> (Vec<crate::lateral::Wifi>, usize, usize) {
    let data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let Ok(adapters) = std::fs::read_dir(format!(r"{data}\Microsoft\Wlansvc\Profiles\Interfaces")) else { return (Vec::new(), 0, 0) };
    let present = present_adapters();
    let (mut out, mut unread, mut hosted) = (Vec::new(), 0, 0);
    for adapter in adapters.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) {
        let id = adapter.file_name().to_string_lossy().to_lowercase();
        // The adapter's name as the user sees it ("Wi-Fi"); none for one that is gone.
        let name = if present.contains(&id) { key(&format!(r"SYSTEM\CurrentControlSet\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{id}\Connection")).and_then(|k| k.string("Name")).unwrap_or_else(|| id.clone()) } else { String::new() };
        let Ok(files) = std::fs::read_dir(adapter.path()) else {
            unread += 1;
            continue;
        };
        for file in files.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("xml"))) {
            let text = super::persist::read_text(&file);
            // A profile for this machine acting as an access point is not a network it joins.
            if text.as_deref().is_some_and(|t| t.contains("<WLANAPProfile")) {
                hosted += 1;
                continue;
            }
            match text.and_then(|t| crate::lateral::parse_wifi(&t)) {
                Some(w) => out.push(crate::lateral::Wifi { adapter: name.clone(), ..w }),
                None => unread += 1,
            }
        }
    }
    out.sort_by(|a, b| (a.adapter.is_empty(), a.name.to_lowercase()).cmp(&(b.adapter.is_empty(), b.name.to_lowercase())));
    (out, unread, hosted)
}

/// for would find it gone. So those are counted and not opened.
fn weak_pipes() -> (Vec<crate::lateral::WeakPipe>, crate::lateral::PipeCounts) {
    let mut counts = crate::lateral::PipeCounts::default();
    let Some(list) = pipe_list() else { return (Vec::new(), counts) };
    counts.listed = list.len();
    let names = process_names();
    let services = super::svc::by_pid();
    let mut out = Vec::new();
    for p in list {
        if p.name.is_empty() || is_stock_pipe(&p.name) {
            continue;
        }
        if p.max_instances == 1 {
            counts.single_instance_not_opened += 1;
            continue;
        }
        counts.opened += 1;
        // One open answers both questions: who may write, and which process serves it.
        if let Ok((sec, server)) = super::acl::read_pipe(&p.name) {
            let ws = crate::perm::pipe_writers(&sec);
            if !ws.is_empty() {
                out.push(crate::lateral::WeakPipe { name: p.name, writers: ws.iter().map(|w| super::acl::display(&w.sid)).collect(), owner_process: pipe_owner(server, &names, &services) });
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    (out, counts)
}

/// "program.exe (Service1, Service2) (pid 123)" for the process serving a pipe.
fn pipe_owner(pid: Option<u32>, names: &std::collections::HashMap<u32, String>, services: &std::collections::HashMap<u32, Vec<String>>) -> String {
    let Some(pid) = pid else { return String::new() };
    // Without administrator rights the process list still names every process; a process that
    // ended in between has no name, and then only its id is given.
    let proc = names.get(&pid).cloned().filter(|n| !n.is_empty()).unwrap_or_else(|| "a process that is no longer listed".to_string());
    match services.get(&pid) {
        Some(svcs) if !svcs.is_empty() => format!("{proc} ({}) (pid {pid})", svcs.join(", ")),
        _ => format!("{proc} (pid {pid})"),
    }
}

fn is_stock_pipe(name: &str) -> bool {
    let n = name.to_lowercase();
    // Windows' own core pipes (always present, always accessible): skip to focus on third-party ones.
    n == "lsass" || n.starts_with("ntsvcs") || n.starts_with("wkssvc") || n.starts_with("srvsvc")
        || n.starts_with("epmapper") || n.starts_with("winreg") || n.starts_with("samr")
        || n.starts_with("spoolss") || n.starts_with("netlogon") || n.starts_with("browser")
        || n.starts_with("atsvc") || n.starts_with("eventlog") || n.starts_with("protected_storage")
        || n.starts_with("scerpc") || n.starts_with("ipc$")
}

const INVALID_HANDLE: *mut std::ffi::c_void = -1isize as *mut std::ffi::c_void;

#[link(name = "ntdll")]
extern "system" {
    /// Lists a directory by handle; used for the pipe directory, whose entries carry the instance limit.
    fn NtQueryDirectoryFile(file: *mut std::ffi::c_void, event: *mut std::ffi::c_void, apc: *mut std::ffi::c_void, apc_context: *mut std::ffi::c_void, io_status: *mut usize, info: *mut u8, length: u32, class: i32, single_entry: u8, name: *const std::ffi::c_void, restart: u8) -> i32;
}

// Declared here so no further crate features are needed: the address tables and the process list.
#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(table: *mut u8, size: *mut u32, order: i32, family: u32, class: i32, reserved: u32) -> u32;
    fn GetExtendedUdpTable(table: *mut u8, size: *mut u32, order: i32, family: u32, class: i32, reserved: u32) -> u32;
    fn GetAdaptersInfo(info: *mut u8, size: *mut u32) -> u32;
}
#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut std::ffi::c_void;
    fn Process32FirstW(snapshot: *mut std::ffi::c_void, entry: *mut ProcessEntry) -> i32;
    fn Process32NextW(snapshot: *mut std::ffi::c_void, entry: *mut ProcessEntry) -> i32;
    fn CloseHandle(h: *mut std::ffi::c_void) -> i32;
    fn CreateFileW(name: *const u16, access: u32, share: u32, security: *const u8, disposition: u32, flags: u32, template: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
}

#[repr(C)]
struct ProcessEntry {
    size: u32,
    usage: u32,
    pid: u32,
    heap: usize,
    module: u32,
    threads: u32,
    parent: u32,
    priority: i32,
    flags: u32,
    exe: [u16; 260],
}

/// Process id to program file name, from the system's process list. No process is opened.
fn process_names() -> std::collections::HashMap<u32, String> {
    let mut out = std::collections::HashMap::new();
    // SAFETY: the entry is a correctly sized, zeroed buffer of the layout the calls fill; the
    // snapshot handle is closed once.
    unsafe {
        let snap = CreateToolhelp32Snapshot(2, 0); // TH32CS_SNAPPROCESS
        if snap.is_null() || snap as isize == -1 {
            return out;
        }
        let mut e: ProcessEntry = std::mem::zeroed();
        e.size = std::mem::size_of::<ProcessEntry>() as u32;
        let mut ok = Process32FirstW(snap, &mut e);
        while ok != 0 {
            out.insert(e.pid, super::from_wide(&e.exe));
            ok = Process32NextW(snap, &mut e);
        }
        CloseHandle(snap);
    }
    out
}

/// One of the four tables (TCP listeners or UDP, IPv4 or IPv6) as raw bytes.
fn table(udp: bool, family: u32) -> Vec<u8> {
    let mut size = 0u32;
    // TCP_TABLE_OWNER_PID_LISTENER = 3, UDP_TABLE_OWNER_PID = 1.
    let call = |buf: *mut u8, size: &mut u32| unsafe { if udp { GetExtendedUdpTable(buf, size, 0, family, 1, 0) } else { GetExtendedTcpTable(buf, size, 0, family, 3, 0) } };
    call(std::ptr::null_mut(), &mut size);
    for _ in 0..4 {
        let mut buf = vec![0u8; size as usize + 1024];
        size = buf.len() as u32;
        // SAFETY: the buffer is `size` bytes long and the call writes at most that.
        if call(buf.as_mut_ptr(), &mut size) == 0 {
            return buf;
        }
    }
    Vec::new()
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}

fn port_at(b: &[u8], at: usize) -> u16 {
    // Stored in network order in the low two bytes.
    b.get(at..at + 2).map_or(0, |x| u16::from_be_bytes([x[0], x[1]]))
}

fn listeners() -> Vec<crate::lateral::Listener> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let names = process_names();
    let services = super::svc::by_pid();
    let mut out = Vec::new();
    let mut push = |proto: &'static str, addr: String, port: u16, pid: u32| out.push(crate::lateral::Listener { proto, addr, port, pid, process: names.get(&pid).cloned().unwrap_or_default(), services: services.get(&pid).cloned().unwrap_or_default() });
    // Rows: TCP v4 = state, local addr, local port, remote addr, remote port, pid (24 bytes).
    let t = table(false, 2);
    for i in 0..u32_at(&t, 0) as usize {
        let r = 4 + i * 24;
        push("tcp", Ipv4Addr::from(u32_at(&t, r + 4).to_le_bytes()).to_string(), port_at(&t, r + 8), u32_at(&t, r + 20));
    }
    // TCP v6 = local addr (16), scope, local port, remote addr (16), scope, remote port, state, pid (56 bytes).
    let t = table(false, 23);
    for i in 0..u32_at(&t, 0) as usize {
        let r = 4 + i * 56;
        let Some(a) = t.get(r..r + 16) else { break };
        push("tcp", Ipv6Addr::from(<[u8; 16]>::try_from(a).unwrap()).to_string(), port_at(&t, r + 20), u32_at(&t, r + 52));
    }
    // UDP v4 = local addr, local port, pid (12 bytes).
    let t = table(true, 2);
    for i in 0..u32_at(&t, 0) as usize {
        let r = 4 + i * 12;
        push("udp", Ipv4Addr::from(u32_at(&t, r).to_le_bytes()).to_string(), port_at(&t, r + 4), u32_at(&t, r + 8));
    }
    // UDP v6 = local addr (16), scope, local port, pid (28 bytes).
    let t = table(true, 23);
    for i in 0..u32_at(&t, 0) as usize {
        let r = 4 + i * 28;
        let Some(a) = t.get(r..r + 16) else { break };
        push("udp", Ipv6Addr::from(<[u8; 16]>::try_from(a).unwrap()).to_string(), port_at(&t, r + 20), u32_at(&t, r + 24));
    }
    out.sort_by(|a, b| (a.proto, a.port, &a.addr).cmp(&(b.proto, b.port, &b.addr)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine() {
        // Pipes come and go by the second: the directory is listed before and after the tool's own reading.
        let before: std::collections::BTreeSet<String> = pipe_list().expect("the pipe directory").into_iter().map(|p| p.name).collect();
        let f = collect();
        // Every Windows has at least one network interface entry for NetBIOS, and the Remote Desktop switch.
        assert!(f.rdp_deny.is_some(), "{f:?}");
        // Windows always listens for RPC on TCP 135, as a named process.
        let rpc = f.listeners.iter().find(|l| l.proto == "tcp" && l.port == 135).expect("TCP 135");
        assert!(!rpc.process.is_empty() && rpc.pid > 0, "{rpc:?}");
        // The pipe directory lists Windows' own pipes with their instance limits, without opening one.
        let pipes = pipe_list().expect("the pipe directory");
        let lsass = pipes.iter().find(|p| p.name.eq_ignore_ascii_case("lsass")).expect("the lsass pipe");
        assert!(lsass.max_instances > 1, "lsass takes many clients: {}", lsass.max_instances);
        assert!(pipes.len() > 20 && pipes.iter().all(|p| !p.name.is_empty() && !p.name.contains('\0')), "{}", pipes.len());
        // Every pipe that was there both before and after is among the ones the tool counted.
        let steady = pipes.iter().filter(|p| before.contains(&p.name)).count();
        assert!(f.pipe_counts.listed >= steady && steady > 20, "counted {}, {} were there throughout", f.pipe_counts.listed, steady);
    }
}
