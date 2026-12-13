//! Findings that need two sections at once: the same file or program turning up in two places
//! that mean little apart and much together. They are made after every section has run, from
//! the records the sections wrote, so a section that did not run contributes nothing.

use crate::json::Json;
use crate::model::{Finding, Record, SectionOut, Severity};

fn field<'a>(r: &'a Record, name: &str) -> &'a Json {
    r.fields.iter().find(|(k, _)| *k == name).map(|(_, v)| v).unwrap_or(&Json::Null)
}

fn text(r: &Record, name: &str) -> String {
    match field(r, name) {
        Json::Null => String::new(),
        v => v.text(),
    }
}

/// A path as stored, made comparable: quotes off, lower case.
fn norm(path: &str) -> String {
    path.trim().trim_matches('"').to_lowercase()
}

fn finding(id: &'static str, severity: Severity, title: &str, evidence: Vec<String>, why: &'static str, fix: &'static str, attack: &'static str) -> Finding {
    let mut e = evidence;
    e.sort();
    e.dedup();
    Finding { id, severity, title: title.into(), evidence: e.join(" | "), why, fix, attack, section: "joined", shared: "" }
}

pub fn judge(sections: &[SectionOut]) -> Vec<Finding> {
    let of = |kind: &str| -> Vec<&Record> { sections.iter().flat_map(|s| s.records.iter()).filter(|r| r.kind == kind).collect() };
    let unsigned = |r: &Record| matches!(text(r, "signature").as_str(), "unsigned" | "untrusted");
    let mut out = Vec::new();

    let downloads = of("DOWNLOAD");
    let autoruns = of("AUTORUN");
    let processes = of("PROCESS");
    // What starts by itself, by its program file.
    let starts = |path: &str| -> Option<String> { autoruns.iter().find(|a| text(a, "enabled") != "no" && norm(&text(a, "target")) == path).map(|a| format!("{} {}", text(a, "kind"), text(a, "name"))) };
    let running = |path: &str| -> Vec<String> { processes.iter().filter(|p| norm(&text(p, "path")) == path).map(|p| text(p, "pid")).collect() };

    // 1. A program that arrived lately and is already set to start by itself.
    let mut arrived_and_starts = Vec::new();
    // 2. A program that arrived lately without a trusted signature and is running now.
    let mut arrived_and_runs = Vec::new();
    for d in downloads.iter().filter(|d| matches!(text(d, "kind").as_str(), "program" | "installer" | "script")) {
        let path = norm(&text(d, "path"));
        let from = match text(d, "from").as_str() {
            "" => String::new(),
            site => format!(", from {site}"),
        };
        if let Some(what) = starts(&path) {
            arrived_and_starts.push(format!("{} (arrived {}{from}; {}; started by {what})", text(d, "path"), text(d, "when"), text(d, "signature")));
        }
        let pids = running(&path);
        if !pids.is_empty() && unsigned(d) {
            arrived_and_runs.push(format!("{} (arrived {}{from}; unsigned; running as process {})", text(d, "path"), text(d, "when"), pids.join(", ")));
        }
    }
    if !arrived_and_starts.is_empty() {
        out.push(finding(
            "HF-JOIN-ARRIVED-AND-STARTS",
            Severity::High,
            "A program that arrived lately is already set to start by itself",
            arrived_and_starts,
            "Arriving and being made to start at every boot or sign-in within the look-back window is the shape of an intrusion taking hold: the download or dropped file, then the service, task or Run entry that keeps it. Installers leave the same trace when something was installed on purpose from a download folder.",
            "Establish whether somebody installed it. If nobody did: do not delete it yet; note its SHA-256, what started it and when, then remove the entry that starts it (the persistence section names it).",
            "T1547",
        ));
    }
    if !arrived_and_runs.is_empty() {
        out.push(finding(
            "HF-JOIN-ARRIVED-AND-RUNNING",
            Severity::Medium,
            "An unsigned program that arrived lately is running now",
            arrived_and_runs,
            "Something without a trusted signature reached this machine within the look-back window and is executing at this moment. A tool somebody just downloaded and started looks like this; so does malware in its first hours.",
            "Ask whoever is signed in. If it is not theirs, its parent process (processes section) says what started it.",
            "T1204.002",
        ));
    }

    // 3. Defender is told not to look at a folder or file that holds something which starts
    // by itself or runs now, without a trusted signature.
    let exclusions: Vec<String> = of("EXCLUSION").iter().filter(|e| text(e, "kind").to_lowercase().contains("path")).map(|e| norm(&text(e, "value"))).filter(|v| v.len() > 3).collect();
    let inside = |path: &str| exclusions.iter().find(|x| path == x.as_str() || path.starts_with(&format!("{}\\", x.trim_end_matches('\\')))).cloned();
    let mut hidden = Vec::new();
    for a in autoruns.iter().filter(|a| unsigned(a)) {
        if let Some(x) = inside(&norm(&text(a, "target"))) {
            hidden.push(format!("{} (unsigned; started by {} {}; under the exclusion {x})", text(a, "target"), text(a, "kind"), text(a, "name")));
        }
    }
    for p in processes.iter().filter(|p| unsigned(p)) {
        if let Some(x) = inside(&norm(&text(p, "path"))) {
            hidden.push(format!("{} (unsigned; running as process {}; under the exclusion {x})", text(p, "path"), text(p, "pid")));
        }
    }
    if !hidden.is_empty() {
        out.push(finding(
            "HF-JOIN-EXCLUDED-AND-ACTIVE",
            Severity::High,
            "An unsigned program runs or starts by itself from a place Defender is told not to scan",
            hidden,
            "An exclusion by itself is a blind spot; an unsigned program by itself is common. Together they are how malware is kept safe from the antivirus: first the exclusion, then the program inside it.",
            "Check who added the exclusion and when (the events section lists additions), and what the program is. Remove the exclusion unless a product documents that it needs it.",
            "T1562.001",
        ));
    }

    // 4. A file Defender called malware that still runs or still starts by itself.
    let mut flagged_alive = Vec::new();
    for e in of("EVENT").iter().filter(|e| matches!(text(e, "id").as_str(), "1116" | "1117")) {
        let detail = text(e, "detail");
        let threat = detail.split("; ").find_map(|p| p.strip_prefix("Threat Name=")).unwrap_or("a threat").to_string();
        let Some(raw) = detail.split("; ").find_map(|p| p.strip_prefix("Path=")) else { continue };
        let path = norm(raw.split(" process:_").next().unwrap_or("").trim_start_matches("file:_").trim_start_matches("containerfile:_"));
        if path.is_empty() {
            continue;
        }
        if let Some(what) = starts(&path) {
            flagged_alive.push(format!("{path} ({threat}, {}; still started by {what})", text(e, "time").get(..19).unwrap_or("")));
        }
        let pids = running(&path);
        if !pids.is_empty() {
            flagged_alive.push(format!("{path} ({threat}, {}; running now as process {})", text(e, "time").get(..19).unwrap_or(""), pids.join(", ")));
        }
    }
    if !flagged_alive.is_empty() {
        out.push(finding(
            "HF-JOIN-DETECTED-STILL-ACTIVE",
            Severity::High,
            "A file Defender flagged is still running or still set to start",
            flagged_alive,
            "Defender named this file as malware or as behaving like it, and the file is active all the same: it was allowed, restored, put back by something else, or protection was off when it returned. If it is a tool of your own that Defender misjudges, this is the place that says so plainly.",
            "Decide which it is. A known tool: allowlist it deliberately by name and hash. Anything else: treat the machine as compromised and find what keeps bringing the file back.",
            "T1562.001",
        ));
    }

    // 5. An unsigned program from a user-writable folder that accepts connections from the network.
    let mut listening = Vec::new();
    for l in of("LISTEN").iter().filter(|l| text(l, "proto") == "tcp" && text(l, "open_to_network") == "yes") {
        let pid = text(l, "pid");
        if let Some(p) = processes.iter().find(|p| text(p, "pid") == pid && unsigned(p) && crate::procs::user_place(&text(p, "path"))) {
            listening.push(format!("{} (unsigned; process {pid}; listening on tcp {} on {}{})", text(p, "path"), text(l, "port"), text(l, "address"), match text(l, "firewall").as_str() { "" => String::new(), fw => format!("; firewall: {fw}") }));
        }
    }
    if !listening.is_empty() {
        out.push(finding(
            "HF-JOIN-UNSIGNED-LISTENER",
            Severity::Medium,
            "An unsigned program from a user-writable folder is waiting for connections from the network",
            listening,
            "A program nobody vouches for, in a folder anything can write to, that other machines can connect to: a development server looks like this, and so does a backdoor.",
            "Find out what it is. If it should run, make it listen on 127.0.0.1 only, or limit its firewall rule.",
            "T1571",
        ));
    }

    // 5b. An unsigned program from a user-writable folder that is connected to the internet now.
    let mut talking: Vec<String> = Vec::new();
    for c in of("CONNECTION").iter().filter(|c| text(c, "internet") == "yes") {
        let pid = text(c, "pid");
        if let Some(p) = processes.iter().find(|p| text(p, "pid") == pid && unsigned(p) && crate::procs::user_place(&text(p, "path"))) {
            talking.push(format!("{} (unsigned; process {pid}) to {} port {}", text(p, "path"), text(c, "remote_address"), text(c, "remote_port")));
        }
    }
    talking.sort();
    talking.dedup();
    if !talking.is_empty() {
        out.push(finding(
            "HF-JOIN-UNSIGNED-CONNECTED",
            Severity::Medium,
            "An unsigned program from a user-writable folder is connected to the internet",
            talking,
            "A program nobody vouches for, in a folder anything can write to, holding a connection to an outside address: a tool somebody downloaded and ran looks like this, and so does an implant talking to whoever controls it.",
            "Find out what the program is and whose address that is. If nobody can say, end the process, keep the file for examination and look at how it arrived (the downloads section and the timeline).",
            "T1071",
        ));
    }

    // 6. Protection lowered soon after Defender flagged something. Each fact is in the events
    //    section by itself; the order and the gap between them is what matters.
    const SOON: u64 = 3600;
    let detections: Vec<&Record> = of("EVENT").into_iter().filter(|e| matches!(text(e, "id").as_str(), "1116" | "1117")).collect();
    let stamp = |e: &Record| crate::clock::parse_iso(&text(e, "time"));
    let mut flagged_at: Vec<(u64, String)> = detections
        .iter()
        .filter_map(|e| {
            let detail = text(e, "detail");
            let threat = detail.split("; ").find_map(|p| p.strip_prefix("Threat Name=")).unwrap_or("something").to_string();
            Some((stamp(e)?, threat))
        })
        .collect();
    flagged_at.sort();
    let mut lowered = Vec::new();
    for e in of("EVENT") {
        let detail = text(e, "detail");
        let what = match text(e, "id").as_str() {
            "5001" => "real-time protection was switched off".to_string(),
            "5010" => "scanning for spyware and unwanted software was switched off".to_string(),
            "5012" => "scanning for viruses was switched off".to_string(),
            // Not Defender's own "TemporaryPaths" entries: it makes those itself while cleaning up.
            "5007" if detail.contains(r"\Exclusions\") && !detail.contains(r"\Exclusions\TemporaryPaths\") => match crate::events::exclusion_added(detail.trim_start_matches("New Value=")) {
                Some(x) => format!("an exclusion was added ({x})"),
                None => continue,
            },
            _ => continue,
        };
        let Some(t) = stamp(e) else { continue };
        // The last detection before it, if that was within the hour.
        if let Some((d, threat)) = flagged_at.iter().rev().find(|(d, _)| *d <= t) {
            if t - d <= SOON {
                lowered.push(format!("{} {what}, {} minute(s) after Defender flagged {threat} at {}", crate::clock::iso(t), (t - d) / 60, crate::clock::iso(*d)));
            }
        }
    }
    if !lowered.is_empty() {
        lowered.sort();
        lowered.dedup();
        let more = lowered.len().saturating_sub(10);
        lowered.truncate(10);
        if more > 0 {
            lowered.push(format!("and {more} more (the TIMELINE part of the report has every one)"));
        }
        out.push(Finding {
            id: "HF-JOIN-DEFENCE-LOWERED-AFTER-DETECTION",
            severity: Severity::High,
            title: "Defender's protection was lowered within an hour of Defender flagging something".into(),
            evidence: lowered.join(" | "),
            why: "Switching protection off or adding an exclusion right after an alert is how a flagged file is got past Defender. An intruder does it to keep a tool alive; an owner does it for a program they trust. The events do not say who did it, so this report cannot tell the two apart: somebody who knows the machine has to.",
            fix: "Ask who did it and why (the TIMELINE part shows what else happened in those minutes, and which sign-in sessions were open). If it was on purpose for a known tool: turn protection back on and allow that one file by name and hash instead. If nobody did it on purpose: treat the machine as compromised, turn protection back on, remove the exclusion and find the flagged file.",
            attack: "T1562.001",
            section: "joined",
            shared: "",
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Status;

    fn rec(kind: &'static str, fields: &[(&'static str, &str)]) -> Record {
        Record { kind, fields: fields.iter().map(|(k, v)| (*k, Json::s(*v))).collect() }
    }

    fn section(name: &'static str, records: Vec<Record>) -> SectionOut {
        SectionOut { name, status: Status::Ran, ms: 0, records, errors: vec![] }
    }

    #[test]
    fn two_sections_at_once() {
        let tool = r"C:\Users\ann\Downloads\tool.exe";
        let quiet = vec![
            section("downloads", vec![rec("DOWNLOAD", &[("path", tool), ("kind", "program"), ("when", "2026-12-08T10:00:00Z"), ("signature", "unsigned")])]),
            section("persistence", vec![rec("AUTORUN", &[("kind", "service"), ("name", "Other"), ("target", r"C:\Program Files\Other\o.exe"), ("signature", "embedded"), ("enabled", "yes")])]),
        ];
        assert!(judge(&quiet).is_empty());
        let loud = vec![
            section("defences", vec![rec("EXCLUSION", &[("kind", "path"), ("value", r"C:\Users\ann\Downloads")])]),
            section("downloads", vec![rec("DOWNLOAD", &[("path", tool), ("kind", "program"), ("when", "2026-12-08T10:00:00Z"), ("signature", "unsigned"), ("from", "https://dl.example")])]),
            section("persistence", vec![rec("AUTORUN", &[("kind", "run key"), ("name", "Updater"), ("target", r#""C:\Users\ann\Downloads\TOOL.exe""#), ("signature", "unsigned"), ("enabled", "yes")])]),
            section("processes", vec![rec("PROCESS", &[("pid", "4242"), ("path", tool), ("signature", "unsigned")])]),
            section("events", vec![rec("EVENT", &[("id", "1116"), ("time", "2026-12-08T10:05:00.123Z"), ("detail", r"Threat Name=Trojan:Win32/Test; Path=file:_C:\Users\ann\Downloads\tool.exe process:_pid:1")])]),
            section("lateral", vec![
                rec("LISTEN", &[("proto", "tcp"), ("address", "0.0.0.0"), ("port", "4444"), ("pid", "4242"), ("open_to_network", "yes"), ("firewall", "no allow rule found")]),
                // The same program holds a connection outward; one to the local network and a signed program's do not count.
                rec("CONNECTION", &[("process", "tool.exe"), ("pid", "4242"), ("remote_address", "203.0.113.9"), ("remote_port", "443"), ("internet", "yes")]),
                rec("CONNECTION", &[("process", "tool.exe"), ("pid", "4242"), ("remote_address", "192.168.1.9"), ("remote_port", "445"), ("internet", "no")]),
                rec("CONNECTION", &[("process", "browser.exe"), ("pid", "77"), ("remote_address", "203.0.113.10"), ("remote_port", "443"), ("internet", "yes")]),
            ]),
            section("events", vec![
                // Seven minutes after the detection: counts. Defender's own temporary exclusion: does not.
                rec("EVENT", &[("id", "5001"), ("time", "2026-12-08T10:12:30.5Z"), ("detail", "")]),
                rec("EVENT", &[("id", "5007"), ("time", "2026-12-08T10:06:00Z"), ("detail", r"New Value=HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Users\ann\Downloads = 0x0")]),
                rec("EVENT", &[("id", "5007"), ("time", "2026-12-08T10:05:01Z"), ("detail", r"New Value=HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\TemporaryPaths\C:\Users\ann\Downloads\tool.exe = 0x1")]),
                // Before the detection, and long after it: neither counts.
                rec("EVENT", &[("id", "5001"), ("time", "2026-12-08T09:00:00Z"), ("detail", "")]),
                rec("EVENT", &[("id", "5001"), ("time", "2026-12-08T12:00:00Z"), ("detail", "")]),
            ]),
        ];
        let got: Vec<_> = judge(&loud).into_iter().map(|x| (x.id, x.severity, x.section)).collect();
        assert_eq!(got, [
            ("HF-JOIN-ARRIVED-AND-STARTS", Severity::High, "joined"),
            ("HF-JOIN-ARRIVED-AND-RUNNING", Severity::Medium, "joined"),
            ("HF-JOIN-EXCLUDED-AND-ACTIVE", Severity::High, "joined"),
            ("HF-JOIN-DETECTED-STILL-ACTIVE", Severity::High, "joined"),
            ("HF-JOIN-UNSIGNED-LISTENER", Severity::Medium, "joined"),
            ("HF-JOIN-UNSIGNED-CONNECTED", Severity::Medium, "joined"),
            ("HF-JOIN-DEFENCE-LOWERED-AFTER-DETECTION", Severity::High, "joined"),
        ]);
        let all = judge(&loud);
        assert_eq!(all[0].evidence, r"C:\Users\ann\Downloads\tool.exe (arrived 2026-12-08T10:00:00Z, from https://dl.example; unsigned; started by run key Updater)");
        assert!(all[3].evidence.contains("still started by run key Updater") && all[3].evidence.contains("running now as process 4242"), "{}", all[3].evidence);
        assert!(all[4].evidence.ends_with("listening on tcp 4444 on 0.0.0.0; firewall: no allow rule found)"), "{}", all[4].evidence);
        assert_eq!(all[5].evidence, r"C:\Users\ann\Downloads\tool.exe (unsigned; process 4242) to 203.0.113.9 port 443");
        assert_eq!(all[6].evidence, r"2026-12-08T10:06:00Z an exclusion was added (Paths: C:\Users\ann\Downloads), 1 minute(s) after Defender flagged Trojan:Win32/Test at 2026-12-08T10:05:00Z | 2026-12-08T10:12:30Z real-time protection was switched off, 7 minute(s) after Defender flagged Trojan:Win32/Test at 2026-12-08T10:05:00Z");
        // Protection switched off with no detection near it is the events section's finding alone.
        let alone = vec![section("events", vec![rec("EVENT", &[("id", "5001"), ("time", "2026-12-08T10:12:30Z"), ("detail", "")])])];
        assert!(judge(&alone).is_empty());
    }
}
