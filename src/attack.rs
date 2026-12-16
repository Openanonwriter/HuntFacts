//! The findings by MITRE ATT&CK technique: which of an attacker's methods this machine is open
//! to, or shows signs of, and which findings say so. For a defender this is the bridge to
//! detection rules and to the reports other tools write, which are organised the same way.
//!
//! The id is what matters; MITRE renames techniques now and then, and the names here are the
//! ones in use when this was written.

use crate::json::Json;
use crate::model::{Finding, Severity};

/// The technique's name, or "" for an id this table does not have.
pub fn name(id: &str) -> &'static str {
    match id {
        "T1003" => "OS Credential Dumping",
        "T1003.001" => "OS Credential Dumping: LSASS Memory",
        "T1003.002" => "OS Credential Dumping: Security Account Manager",
        "T1003.003" => "OS Credential Dumping: NTDS",
        "T1003.006" => "OS Credential Dumping: DCSync",
        "T1006" => "Direct Volume Access",
        "T1014" => "Rootkit",
        "T1021" => "Remote Services",
        "T1021.001" => "Remote Services: Remote Desktop Protocol",
        "T1021.002" => "Remote Services: SMB/Windows Admin Shares",
        "T1021.004" => "Remote Services: SSH",
        "T1021.006" => "Remote Services: Windows Remote Management",
        "T1036" => "Masquerading",
        "T1036.001" => "Masquerading: Invalid Code Signature",
        "T1036.005" => "Masquerading: Match Legitimate Name or Location",
        "T1036.007" => "Masquerading: Double File Extension",
        "T1046" => "Network Service Discovery",
        "T1053.005" => "Scheduled Task/Job: Scheduled Task",
        "T1059" => "Command and Scripting Interpreter",
        "T1071" => "Application Layer Protocol",
        "T1059.001" => "Command and Scripting Interpreter: PowerShell",
        "T1068" => "Exploitation for Privilege Escalation",
        "T1070" => "Indicator Removal",
        "T1070.001" => "Indicator Removal: Clear Windows Event Logs",
        "T1055" => "Process Injection",
        "T1197" => "BITS Jobs",
        "T1531" => "Account Access Removal",
        "T1070.004" => "Indicator Removal: File Deletion",
        "T1078" => "Valid Accounts",
        "T1078.001" => "Valid Accounts: Default Accounts",
        "T1078.002" => "Valid Accounts: Domain Accounts",
        "T1078.003" => "Valid Accounts: Local Accounts",
        "T1078.004" => "Valid Accounts: Cloud Accounts",
        "T1080" => "Taint Shared Content",
        "T1087" => "Account Discovery",
        "T1090" => "Proxy",
        "T1090.001" => "Proxy: Internal Proxy",
        "T1098" => "Account Manipulation",
        "T1105" => "Ingress Tool Transfer",
        "T1110" => "Brute Force",
        "T1112" => "Modify Registry",
        "T1133" => "External Remote Services",
        "T1134" => "Access Token Manipulation",
        "T1134.001" => "Access Token Manipulation: Token Impersonation/Theft",
        "T1135" => "Network Share Discovery",
        "T1136.001" => "Create Account: Local Account",
        "T1137" => "Office Application Startup",
        "T1137.006" => "Office Application Startup: Add-ins",
        "T1176" => "Browser Extensions",
        "T1176.002" => "Software Extensions: IDE Extensions",
        "T1187" => "Forced Authentication",
        "T1190" => "Exploit Public-Facing Application",
        "T1204" => "User Execution",
        "T1218" => "System Binary Proxy Execution",
        "T1490" => "Inhibit System Recovery",
        "T1204.002" => "User Execution: Malicious File",
        "T1210" => "Exploitation of Remote Services",
        "T1219" => "Remote Access Software",
        "T1528" => "Steal Application Access Token",
        "T1542" => "Pre-OS Boot",
        "T1543.003" => "Create or Modify System Process: Windows Service",
        "T1037.001" => "Boot or Logon Initialization Scripts: Logon Script (Windows)",
        "T1546" => "Event Triggered Execution",
        "T1546.002" => "Event Triggered Execution: Screensaver",
        "T1546.003" => "Event Triggered Execution: WMI Event Subscription",
        "T1546.007" => "Event Triggered Execution: Netsh Helper DLL",
        "T1546.013" => "Event Triggered Execution: PowerShell Profile",
        "T1546.015" => "Event Triggered Execution: Component Object Model Hijacking",
        "T1547" => "Boot or Logon Autostart Execution",
        "T1547.001" => "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
        "T1547.003" => "Boot or Logon Autostart Execution: Time Providers",
        "T1547.010" => "Boot or Logon Autostart Execution: Port Monitors",
        "T1547.012" => "Boot or Logon Autostart Execution: Print Processors",
        "T1548.002" => "Abuse Elevation Control Mechanism: Bypass User Account Control",
        "T1550.002" => "Use Alternate Authentication Material: Pass the Hash",
        "T1552.001" => "Unsecured Credentials: Credentials In Files",
        "T1552.002" => "Unsecured Credentials: Credentials in Registry",
        "T1552.006" => "Unsecured Credentials: Group Policy Preferences",
        "T1553.004" => "Subvert Trust Controls: Install Root Certificate",
        "T1553.005" => "Subvert Trust Controls: Mark-of-the-Web Bypass",
        "T1557" => "Adversary-in-the-Middle",
        "T1557.004" => "Adversary-in-the-Middle: Evil Twin",
        "T1557.001" => "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay",
        "T1558.003" => "Steal or Forge Kerberos Tickets: Kerberoasting",
        "T1562.001" => "Impair Defenses: Disable or Modify Tools",
        "T1562.002" => "Impair Defenses: Disable Windows Event Logging",
        "T1562.004" => "Impair Defenses: Disable or Modify System Firewall",
        "T1563.002" => "Remote Service Session Hijacking: RDP Hijacking",
        "T1564.004" => "Hide Artifacts: NTFS File Attributes",
        "T1565.001" => "Data Manipulation: Stored Data Manipulation",
        "T1571" => "Non-Standard Port",
        "T1574" => "Hijack Execution Flow",
        "T1574.001" => "Hijack Execution Flow: DLL Search Order Hijacking",
        "T1574.007" => "Hijack Execution Flow: Path Interception by PATH Environment Variable",
        "T1574.009" => "Hijack Execution Flow: Path Interception by Unquoted Path",
        "T1574.010" => "Hijack Execution Flow: Services File Permissions Weakness",
        "T1574.011" => "Hijack Execution Flow: Services Registry Permissions Weakness",
        "T1574.012" => "Hijack Execution Flow: COR_PROFILER",
        _ => "",
    }
}

/// One technique and the findings that point at it.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub id: &'static str,
    pub name: &'static str,
    /// The worst of its findings.
    pub worst: Severity,
    /// Finding ids, each once, worst first.
    pub findings: Vec<&'static str>,
}

/// The techniques the findings name, the one with the worst finding first.
pub fn summary(findings: &[Finding]) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    // Worst first, so each row's list starts with its worst finding.
    let mut sorted: Vec<&Finding> = findings.iter().filter(|f| !f.attack.is_empty()).collect();
    sorted.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.id.cmp(b.id)));
    for f in sorted {
        match rows.iter_mut().find(|r| r.id == f.attack) {
            Some(r) => {
                if !r.findings.contains(&f.id) {
                    r.findings.push(f.id);
                }
            }
            None => rows.push(Row { id: f.attack, name: name(f.attack), worst: f.severity, findings: vec![f.id] }),
        }
    }
    rows.sort_by(|a, b| b.worst.cmp(&a.worst).then(a.id.cmp(b.id)));
    rows
}

impl Row {
    pub fn line(&self) -> String {
        format!("ATTACK\ttechnique={}\tname={}\tworst={}\tfindings={}", self.id, self.name, self.worst.name(), self.findings.join(","))
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![("technique", Json::s(self.id)), ("name", Json::s(self.name)), ("worst", Json::s(self.worst.name())), ("findings", Json::Arr(self.findings.iter().map(|f| Json::s(*f)).collect()))])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &'static str, severity: Severity, attack: &'static str) -> Finding {
        Finding { id, severity, title: "t".into(), evidence: "e".into(), why: "", fix: "", attack, section: "s", shared: "" }
    }

    #[test]
    fn grouped_worst_first() {
        let f = vec![
            finding("HF-A", Severity::Low, "T1562.001"),
            finding("HF-B", Severity::High, "T1562.001"),
            finding("HF-B", Severity::High, "T1562.001"),
            finding("HF-C", Severity::Medium, "T1021.001"),
            finding("HF-D", Severity::Critical, ""),
            finding("HF-E", Severity::Info, "T9999"),
        ];
        let rows = summary(&f);
        assert_eq!(rows.iter().map(|r| (r.id, r.worst, r.findings.clone())).collect::<Vec<_>>(), [
            ("T1562.001", Severity::High, vec!["HF-B", "HF-A"]),
            ("T1021.001", Severity::Medium, vec!["HF-C"]),
            ("T9999", Severity::Info, vec!["HF-E"]),
        ]);
        assert_eq!(rows[0].line(), "ATTACK\ttechnique=T1562.001\tname=Impair Defenses: Disable or Modify Tools\tworst=High\tfindings=HF-B,HF-A");
        assert_eq!(rows[2].name, "");
        assert!(summary(&[]).is_empty());
    }

    /// Every technique id a check names has its name here: a new check with a new id fails this
    /// until the table has it.
    #[test]
    fn every_technique_named() {
        let sources = [
            include_str!("browser.rs"), include_str!("creds.rs"), include_str!("defence.rs"), include_str!("downloads.rs"), include_str!("drivers.rs"), include_str!("env.rs"),
            include_str!("events.rs"), include_str!("exes.rs"), include_str!("harden.rs"), include_str!("identity.rs"), include_str!("ioc.rs"), include_str!("joined.rs"),
            include_str!("lateral.rs"), include_str!("persist.rs"), include_str!("procs.rs"), include_str!("software.rs"),
        ];
        let mut seen = 0;
        for src in sources {
            for part in src.split("\"T1").skip(1) {
                let rest = part.split('"').next().unwrap();
                if rest.len() <= 8 && rest.chars().all(|c| c.is_ascii_digit() || c == '.') {
                    let id = format!("T1{rest}");
                    if id != "T1562.00" {
                        assert_ne!(name(&id), "", "no name for {id}");
                        seen += 1;
                    }
                }
            }
        }
        assert!(seen >= 100, "{seen}");
    }
}
