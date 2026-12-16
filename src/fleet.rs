//! `HuntFacts.exe fleet FILE|FOLDER...`: many machines' reports side by side.
//!
//! One report says what is wrong with one machine. Put next to each other, the reports of a
//! whole office say something else: what is on ONE machine and on no other. A program that
//! starts by itself on one PC out of forty, a listening port, an administrator, a driver that
//! only one has, is where a hunt begins, because what an intruder leaves is rare by nature and
//! what the company installed is on every machine.
//!
//! This reads HuntFacts' own JSON files and nothing else. It touches no machine, runs on any
//! system, and writes nothing: the comparison is printed.

use std::collections::BTreeMap;

use crate::json::Json;

/// One thing a machine has that can be compared across machines.
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    /// What kind of thing: "starts by itself", "listening port", ...
    pub kind: &'static str,
    /// The thing with what differs from machine to machine for no reason taken out (the
    /// machine's name, the user's folder, version numbers in paths): equal on two machines when
    /// it is the same thing.
    pub key: String,
    /// As this machine's report shows it.
    pub shown: String,
}

/// What one report says, as far as the comparison needs it.
#[derive(Clone, Debug, Default)]
pub struct Machine {
    pub file: String,
    pub host: String,
    /// When the run started, as the report gives it (UTC, ISO).
    pub started: String,
    pub elevated: Option<bool>,
    pub version: String,
    /// The first characters of the SHA-256 of the HuntFacts program that made the report: two
    /// builds of the same version do not read the same things.
    pub build: String,
    /// 100 is best; None for a report from before the score existed.
    pub score: Option<i64>,
    pub risk: String,
    /// (id, severity, title)
    pub findings: Vec<(String, String, String)>,
    pub items: Vec<Item>,
    /// Sections that did not run in full, with why in a word.
    pub incomplete: Vec<String>,
}

const SEVERITIES: [&str; 5] = ["Critical", "High", "Medium", "Low", "Info"];

/// A path or name with what differs between machines for no reason taken out, in lower case.
pub fn normal(s: &str, host: &str) -> String {
    let mut out = s.trim().trim_matches('"').to_lowercase();
    // The machine's own name, where it stands as a word of its own ("PC-01\\helpdesk"), never
    // as letters inside another word: a machine called "A" is not in every path.
    let name = host.to_lowercase();
    if !name.is_empty() {
        let mut replaced = String::new();
        let mut rest = out.as_str();
        while let Some(at) = rest.find(&name) {
            let before = rest[..at].chars().next_back();
            let after = rest[at + name.len()..].chars().next();
            // Not a drive letter either: a machine called "C" is not the C: drive.
            let whole = !before.is_some_and(|c| c.is_alphanumeric()) && !after.is_some_and(|c| c.is_alphanumeric() || c == ':');
            replaced.push_str(&rest[..at]);
            replaced.push_str(if whole { "<host>" } else { &rest[at..at + name.len()] });
            rest = &rest[at + name.len()..];
        }
        replaced.push_str(rest);
        out = replaced;
    }
    // The user's own folder, whoever the user is.
    if let Some(at) = out.find(r":\users\") {
        let rest = at + r":\users\".len();
        if let Some(end) = out[rest..].find('\\') {
            let name = &out[rest..rest + end];
            if !matches!(name, "public" | "default" | "all users") {
                out = format!(r"{}<user>{}", &out[..rest], &out[rest + end..]);
            }
        }
    }
    // Folder names that are a version number, an id in braces, or end in a driver package's
    // hash: the same program has a different one on every machine.
    let part = |p: &str| -> String {
        let digits = p.chars().filter(char::is_ascii_digit).count();
        if digits > 0 && p.contains('.') && p.chars().all(|c| c.is_ascii_digit() || c == '.') {
            return "<version>".into();
        }
        // An app package's folder: name, version, build kind, publisher id.
        let pieces: Vec<&str> = p.split('_').collect();
        if pieces.len() >= 4 && p.contains("__") && pieces[1].contains('.') && pieces[1].chars().all(|c| c.is_ascii_digit() || c == '.') {
            return format!("{}_<version>_{}", pieces[0], pieces[2..].join("_"));
        }
        if p.len() == 38 && p.starts_with('{') && p.ends_with('}') {
            return "<id>".into();
        }
        if let Some((head, tail)) = p.rsplit_once('_') {
            if tail.len() == 16 && tail.chars().all(|c| c.is_ascii_hexdigit()) {
                return format!("{head}_<id>");
            }
        }
        p.to_string()
    };
    out.split('\\').map(part).collect::<Vec<_>>().join("\\")
}

/// A program's name without its version, so two machines on different versions compare equal.
fn program_name(name: &str) -> String {
    name.split_whitespace().filter(|w| !(w.chars().any(|c| c.is_ascii_digit()) && w.chars().all(|c| c.is_ascii_digit() || matches!(c, '.' | '(' | ')' | 'v')))).filter(|w| !(w.starts_with(|c: char| c.is_ascii_digit()) && w.contains('.'))).filter(|w| !matches!(w.to_lowercase().as_str(), "(x64)" | "(x86)" | "(64-bit)" | "(32-bit)" | "x64" | "x86")).collect::<Vec<_>>().join(" ").to_lowercase()
}

/// Reads one HuntFacts JSON report.
pub fn load(text: &str, file: &str) -> Result<Machine, String> {
    let doc = Json::parse(text.trim_start_matches('\u{feff}')).map_err(|e| format!("{file}: not JSON ({e})"))?;
    let run = doc.get("run").ok_or_else(|| format!("{file}: not a HuntFacts report (it has no \"run\")"))?;
    let s = |v: Option<&Json>| v.and_then(Json::as_str).unwrap_or("").to_string();
    let host = s(run.get("host"));
    if host.is_empty() || doc.get("findings").is_none() {
        return Err(format!("{file}: not a HuntFacts report (no machine name or no findings in it)"));
    }
    let mut m = Machine {
        file: file.to_string(),
        started: s(run.get("started")),
        elevated: match run.get("elevated") {
            Some(Json::Bool(b)) => Some(*b),
            _ => None,
        },
        version: s(run.get("tool_version")),
        build: s(run.get("tool_sha256")).chars().take(12).collect(),
        score: match doc.get("score").and_then(|x| x.get("score")) {
            Some(Json::Int(n)) => Some(*n),
            _ => None,
        },
        risk: s(doc.get("score").and_then(|x| x.get("risk"))),
        ..Default::default()
    };
    for f in doc.get("findings").map(Json::as_arr).unwrap_or(&[]) {
        m.findings.push((s(f.get("id")), s(f.get("severity")), s(f.get("title"))));
    }
    for section in doc.get("sections").map(Json::as_arr).unwrap_or(&[]) {
        let name = s(section.get("name"));
        let status = s(section.get("status"));
        let errors = section.get("errors").map(Json::as_arr).unwrap_or(&[]).len();
        if status != "ran" {
            m.incomplete.push(format!("{name} ({})", status.replace('_', " ")));
        } else if errors > 0 {
            m.incomplete.push(format!("{name} ({errors} thing(s) not read)"));
        }
        for r in section.get("records").map(Json::as_arr).unwrap_or(&[]) {
            let t = |k: &str| r.get(k).map(Json::text).filter(|v| v != "-").unwrap_or_default();
            let mut add = |kind: &'static str, key: String, shown: String| {
                if !key.is_empty() {
                    m.items.push(Item { kind, key, shown });
                }
            };
            match s(r.get("type")).as_str() {
                // What is switched off does not start; what names no file cannot be compared.
                "AUTORUN" if t("enabled") != "no" => {
                    let what = if t("target").is_empty() { t("command") } else { t("target") };
                    if !what.is_empty() {
                        add("starts by itself", format!("{}: {}", t("kind"), normal(&what, &host)), format!("{} {}: {what}", t("kind"), t("name")));
                    }
                }
                "PROCESS" => add("running program", normal(&t("path"), &host), t("path")),
                "LISTEN" => {
                    // A port Windows hands out at random (49152 and up) is a different number on
                    // every machine and after every restart: what is compared is that the program has one.
                    let port = if t("port").parse::<u32>().is_ok_and(|p| p >= 49152) { "a port Windows assigned".to_string() } else { t("port") };
                    add("listening port", format!("{} {port} {}", t("proto"), t("process").to_lowercase()), format!("{} {port} by {}", t("proto"), t("process")))
                }
                "PROGRAM" => add("installed program", program_name(&t("name")), format!("{} {}", t("name"), t("version")).trim().to_string()),
                "DRIVER" => add("driver", normal(&t("path"), &host), format!("{} ({})", t("path"), if t("signer").is_empty() { t("signature") } else { t("signer") })),
                "EXTENSION" => add("browser extension", format!("{} {}", t("browser").to_lowercase(), t("id")), format!("{} in {} ({})", t("name"), t("browser"), t("id"))),
                "EDITOREXT" => add("editor extension", format!("{} {}", t("editor").to_lowercase(), t("id").to_lowercase()), format!("{} in {}", t("id"), t("editor"))),
                "MEMBER" if t("group_sid") == "S-1-5-32-544" || t("group").eq_ignore_ascii_case("Administrators") => {
                    // A local account is "<host>\name" on each machine; a domain account is the same everywhere.
                    add("administrator", normal(&t("name"), &host), t("name"))
                }
                "SHARE" => add("shared folder", t("name").to_lowercase(), format!("{} -> {}", t("name"), t("path"))),
                _ => {}
            }
        }
    }
    m.host = host;
    m.items.sort_by(|a, b| (a.kind, &a.key).cmp(&(b.kind, &b.key)));
    m.items.dedup_by(|a, b| a.kind == b.kind && a.key == b.key);
    Ok(m)
}

/// The reports to compare: one per machine, the newest where a machine has several.
#[derive(Debug, Default)]
pub struct Fleet {
    pub machines: Vec<Machine>,
    /// Older reports of a machine that has a newer one: named, not used.
    pub older: Vec<String>,
    /// Files that are not HuntFacts reports, with why.
    pub unread: Vec<String>,
}

pub fn gather(loaded: Vec<Result<Machine, String>>) -> Fleet {
    let mut fleet = Fleet::default();
    let mut by_host: BTreeMap<String, Machine> = BTreeMap::new();
    for one in loaded {
        match one {
            Err(why) => fleet.unread.push(why),
            Ok(m) => match by_host.get(&m.host.to_lowercase()) {
                Some(have) if have.started >= m.started => fleet.older.push(format!("{} ({} at {})", m.file, m.host, m.started)),
                Some(have) => {
                    fleet.older.push(format!("{} ({} at {})", have.file, have.host, have.started));
                    by_host.insert(m.host.to_lowercase(), m);
                }
                None => {
                    by_host.insert(m.host.to_lowercase(), m);
                }
            },
        }
    }
    fleet.machines = by_host.into_values().collect();
    // Worst first: the lowest score, then the name.
    fleet.machines.sort_by(|a, b| (a.score.unwrap_or(i64::MAX), a.host.to_lowercase()).cmp(&(b.score.unwrap_or(i64::MAX), b.host.to_lowercase())));
    fleet
}

/// A finding id across the fleet.
#[derive(Clone, Debug, PartialEq)]
pub struct Spread {
    pub id: String,
    pub severity: String,
    pub title: String,
    pub hosts: Vec<String>,
}

/// An item that few machines have.
#[derive(Clone, Debug, PartialEq)]
pub struct Rare {
    pub kind: &'static str,
    pub shown: String,
    pub hosts: Vec<String>,
    /// How many machines it was compared among: those that ran with the same rights.
    pub among: usize,
}

/// The fewest machines a comparison needs before "only one has it" means anything.
pub const ENOUGH: usize = 3;

impl Fleet {
    pub fn spread(&self) -> Vec<Spread> {
        let mut by_id: BTreeMap<String, Spread> = BTreeMap::new();
        for m in &self.machines {
            for (id, severity, title) in &m.findings {
                let e = by_id.entry(id.clone()).or_insert_with(|| Spread { id: id.clone(), severity: severity.clone(), title: title.clone(), hosts: Vec::new() });
                // The same finding is rated by what each machine shows: the worst rating is kept.
                let rank = |s: &str| SEVERITIES.iter().position(|x| *x == s).unwrap_or(9);
                if rank(severity) < rank(&e.severity) {
                    (e.severity, e.title) = (severity.clone(), title.clone());
                }
                if !e.hosts.contains(&m.host) {
                    e.hosts.push(m.host.clone());
                }
            }
        }
        let mut out: Vec<Spread> = by_id.into_values().collect();
        let rank = |s: &str| SEVERITIES.iter().position(|x| *x == s).unwrap_or(9);
        out.sort_by(|a, b| (rank(&a.severity), a.hosts.len(), &a.id).cmp(&(rank(&b.severity), b.hosts.len(), &b.id)));
        out
    }

    /// Items that one machine has (or, in a large fleet, no more than one in twenty), compared
    /// only among machines that ran with the same rights: what a run without administrator
    /// could not see is not "missing" from that machine.
    pub fn rare(&self) -> Vec<Rare> {
        let mut out = Vec::new();
        for elevated in [Some(true), Some(false), None] {
            let group: Vec<&Machine> = self.machines.iter().filter(|m| m.elevated == elevated).collect();
            if group.len() < ENOUGH {
                continue;
            }
            let limit = (group.len() / 20).max(1);
            let mut seen: BTreeMap<(&'static str, &str), Vec<&Machine>> = BTreeMap::new();
            for m in &group {
                for i in &m.items {
                    seen.entry((i.kind, i.key.as_str())).or_default().push(m);
                }
            }
            for ((kind, key), holders) in seen {
                if holders.len() <= limit {
                    let shown = holders[0].items.iter().find(|i| i.kind == kind && i.key == key).map(|i| i.shown.clone()).unwrap_or_default();
                    out.push(Rare { kind, shown, hosts: holders.iter().map(|m| m.host.clone()).collect(), among: group.len() });
                }
            }
        }
        out.sort_by(|a, b| (a.kind, &a.hosts, &a.shown).cmp(&(b.kind, &b.hosts, &b.shown)));
        out
    }

    pub fn to_json(&self) -> Json {
        let texts = |v: &[String]| Json::Arr(v.iter().map(Json::s).collect());
        Json::obj(vec![
            ("machines", Json::Arr(self.machines.iter().map(|m| Json::obj(vec![("host", Json::s(&m.host)), ("report", Json::s(&m.file)), ("started", Json::s(&m.started)), ("elevated", m.elevated.map_or(Json::Null, Json::Bool)), ("score", m.score.map_or(Json::Null, Json::Int)), ("risk", Json::s(&m.risk)), ("findings", Json::Int(m.findings.len() as i64)), ("not_read_in_full", texts(&m.incomplete))])).collect())),
            ("findings", Json::Arr(self.spread().iter().map(|s| Json::obj(vec![("id", Json::s(&s.id)), ("severity", Json::s(&s.severity)), ("title", Json::s(&s.title)), ("machines", Json::Int(s.hosts.len() as i64)), ("of", Json::Int(self.machines.len() as i64)), ("hosts", texts(&s.hosts))])).collect())),
            ("rare", Json::Arr(self.rare().iter().map(|r| Json::obj(vec![("kind", Json::s(r.kind)), ("what", Json::s(&r.shown)), ("hosts", texts(&r.hosts)), ("compared_among", Json::Int(r.among as i64))])).collect())),
            ("older_reports_not_used", texts(&self.older)),
            ("files_not_read", texts(&self.unread)),
        ])
    }

    /// The comparison for a person to read.
    pub fn report(&self) -> String {
        let n = self.machines.len();
        let mut out = format!("HuntFacts fleet comparison: {n} machine(s)\n");
        if n == 0 {
            out.push_str("No HuntFacts report was read.\n");
        }
        for why in &self.unread {
            out.push_str(&format!("NOT READ: {why}\n"));
        }
        for old in &self.older {
            out.push_str(&format!("Older report of a machine that has a newer one, not used: {old}\n"));
        }
        if n > 0 && n < ENOUGH {
            out.push_str(&format!("With fewer than {ENOUGH} machines, \"only one has it\" says little: the rare-items part is left out.\n"));
        }
        let mut builds: Vec<String> = self.machines.iter().map(|m| format!("{} {}", m.version, m.build).trim().to_string()).collect();
        builds.sort();
        builds.dedup();
        if builds.len() > 1 {
            out.push_str(&format!("These reports were made by {} different builds of HuntFacts ({}). A newer build reads more, so a thing only its machines show may be rare only for that reason: compare reports of one build where you can.\n", builds.len(), builds.join("; ")));
        }
        out.push_str("\n1. MACHINES, worst first (score: 100 is best)\n");
        for m in &self.machines {
            let count = |sev: &str| m.findings.iter().filter(|f| f.1 == sev).count();
            out.push_str(&format!(
                "  {:<24} {} {:>3}  Critical {} High {} Medium {} Low {} Info {}  {}  report of {}\n",
                m.host,
                if m.risk.is_empty() { "-".to_string() } else { m.risk.to_uppercase() },
                m.score.map_or("-".to_string(), |s| s.to_string()),
                count("Critical"),
                count("High"),
                count("Medium"),
                count("Low"),
                count("Info"),
                match m.elevated {
                    Some(true) => "elevated",
                    Some(false) => "NOT elevated",
                    None => "rights not known",
                },
                m.started.get(..10).unwrap_or(&m.started)
            ));
        }
        out.push_str("\n2. FINDINGS ACROSS THE MACHINES (by severity, then the fewest machines first)\n");
        let spread = self.spread();
        if spread.is_empty() {
            out.push_str("  none\n");
        }
        for s in &spread {
            let only = if n >= ENOUGH && s.hosts.len() == 1 { "  <- ONLY THIS MACHINE" } else { "" };
            out.push_str(&format!("  [{}] {} on {} of {n}: {}{only}\n         {}\n", s.severity, s.id, s.hosts.len(), s.hosts.join(", "), s.title));
        }
        if n >= ENOUGH {
            out.push_str("\n3. WHAT FEW MACHINES HAVE (compared among machines that ran with the same rights)\n");
            let rare = self.rare();
            if rare.is_empty() {
                out.push_str("  nothing: every program that starts by itself, running program, listening port, installed\n  program, driver, extension, administrator and share is on more than one machine.\n");
            }
            let mut kind = "";
            for r in &rare {
                if r.kind != kind {
                    kind = r.kind;
                    out.push_str(&format!("  {kind}:\n"));
                }
                out.push_str(&format!("    {} | {} (among {})\n", r.hosts.join(", "), r.shown, r.among));
            }
            let alone: Vec<&Machine> = self.machines.iter().filter(|m| self.machines.iter().filter(|o| o.elevated == m.elevated).count() < ENOUGH).collect();
            if !alone.is_empty() {
                out.push_str(&format!("  Not compared here, because fewer than {ENOUGH} machines ran with the same rights: {}\n", alone.iter().map(|m| m.host.as_str()).collect::<Vec<_>>().join(", ")));
            }
        }
        let partial: Vec<&Machine> = self.machines.iter().filter(|m| m.elevated != Some(true) || !m.incomplete.is_empty()).collect();
        if !partial.is_empty() {
            out.push_str(&format!("\n{}. WHAT THE COMPARISON COULD NOT SEE\n", if n >= ENOUGH { 4 } else { 3 }));
            for m in partial {
                let mut why: Vec<String> = Vec::new();
                if m.elevated != Some(true) {
                    why.push("not run as administrator".into());
                }
                why.extend(m.incomplete.iter().cloned());
                out.push_str(&format!("  {}: {}\n", m.host, why.join("; ")));
            }
            out.push_str("  A thing a machine's run could not read is not shown as absent from it; it is not known.\n");
        }
        out.push_str("\nRare is not the same as bad: one machine may simply have a tool the others lack. It is where to look first.\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A report as HuntFacts writes it, cut to what the comparison reads.
    fn report(host: &str, started: &str, elevated: bool, score: i64, findings: &[(&str, &str)], records: &[(&str, &[(&str, &str)])]) -> String {
        let recs: Vec<Json> = records.iter().map(|(kind, fields)| Json::Obj(std::iter::once(("type".to_string(), Json::s(*kind))).chain(fields.iter().map(|(k, v)| (k.to_string(), Json::s(*v)))).collect())).collect();
        Json::obj(vec![
            ("schema", Json::Int(1)),
            ("score", Json::obj(vec![("score", Json::Int(score)), ("risk", Json::s(if score < 50 { "high" } else { "moderate" }))])),
            ("run", Json::obj(vec![("host", Json::s(host)), ("started", Json::s(started)), ("elevated", Json::Bool(elevated)), ("tool_version", Json::s("0.1.0"))])),
            ("findings", Json::Arr(findings.iter().map(|(id, sev)| Json::obj(vec![("id", Json::s(*id)), ("severity", Json::s(*sev)), ("title", Json::s(format!("title of {id}")))])).collect())),
            ("sections", Json::Arr(vec![Json::obj(vec![("name", Json::s("persistence")), ("status", Json::s("ran")), ("errors", Json::Arr(vec![])), ("records", Json::Arr(recs))])])),
        ])
        .pretty()
    }

    const USUAL: &[(&str, &[(&str, &str)])] = &[
        ("AUTORUN", &[("kind", "run key"), ("name", "Updater"), ("enabled", "yes"), ("target", r"C:\Program Files\Vendor\9.1.22.0\update.exe")]),
        ("LISTEN", &[("proto", "tcp"), ("port", "445"), ("process", "System")]),
        // A port Windows assigned at random: another number on each machine, the same fact.
        ("LISTEN", &[("proto", "udp"), ("port", "52000"), ("process", "System")]),
        ("PROGRAM", &[("name", "Vendor Suite 9.1"), ("version", "9.1.22")]),
        ("MEMBER", &[("group", "Administrators"), ("group_sid", "S-1-5-32-544"), ("name", r"CORP\Domain Admins")]),
    ];

    #[test]
    fn what_differs_for_no_reason_is_taken_out() {
        assert_eq!(normal(r"C:\Users\Ann\AppData\Local\Tool\tool.exe", "PC-01"), r"c:\users\<user>\appdata\local\tool\tool.exe");
        assert_eq!(normal(r"C:\Users\Public\x.exe", "PC-01"), r"c:\users\public\x.exe");
        assert_eq!(normal(r#""C:\Program Files\Google\Chrome\Application\158.0.8127.108\Installer\chrmstp.exe""#, "PC-01"), r"c:\program files\google\chrome\application\<version>\installer\chrmstp.exe");
        assert_eq!(normal(r"C:\WINDOWS\System32\DriverStore\FileRepository\nv_dispi.inf_amd64_67995ceab8993b08\nvshext.dll", ""), r"c:\windows\system32\driverstore\filerepository\nv_dispi.inf_amd64_<id>\nvshext.dll");
        assert_eq!(normal(r"C:\ProgramData\Package Cache\{9A25302D-30C0-39D9-BD6F-21E6EC160475}\setup.exe", ""), r"c:\programdata\package cache\<id>\setup.exe");
        assert_eq!((normal(r"PC-01\helpdesk", "pc-01"), normal(r"PC-02\helpdesk", "PC-02"), normal(r"CORP\ann", "PC-01")), (r"<host>\helpdesk".to_string(), r"<host>\helpdesk".to_string(), r"corp\ann".to_string()));
        assert_eq!((program_name("7-Zip 24.08 (x64)"), program_name("Vendor Suite 9.1"), program_name("Tool v2 x64"), program_name("Agent 2026.12.11.194118.dcdd25b")), ("7-zip".to_string(), "vendor suite".to_string(), "tool".to_string(), "agent".to_string()));
        assert_eq!(normal(r"C:\Program Files\WindowsApps\Maker.App_7.5.201.0_x64__pjam772p9bs2g\svc.exe", ""), r"c:\program files\windowsapps\maker.app_<version>_x64__pjam772p9bs2g\svc.exe");
        // A short machine name is replaced only where it is a word of its own.
        assert_eq!((normal(r"C:\Program Files\Vendor\check.exe", "A"), normal(r"A\ann", "A"), normal(r"C:\Tools\pc\x.exe", "PC")), (r"c:\program files\vendor\check.exe".to_string(), r"<host>\ann".to_string(), r"c:\tools\<host>\x.exe".to_string()));
    }

    #[test]
    fn the_odd_one_out() {
        // Four office PCs with the same software on different versions; on one of them
        // something else starts by itself, listens and is an administrator.
        let mut loaded: Vec<Result<Machine, String>> = Vec::new();
        for (host, version) in [("PC-01", "9.1.22.0"), ("PC-02", "9.1.20.0"), ("PC-03", "9.1.22.0")] {
            let mut records = USUAL.to_vec();
            let target = format!(r"C:\Program Files\Vendor\{version}\update.exe");
            let fields = [("kind", "run key"), ("name", "Updater"), ("enabled", "yes"), ("target", target.as_str())];
            records[0] = ("AUTORUN", &fields);
            loaded.push(load(&report(host, "2026-12-10T08:00:00Z", true, 70, &[("HF-HARD-SECURE-BOOT-OFF", "Medium"), ("HF-LAT-RDP-ON", "Info")], &records), &format!("{host}.json")));
        }
        let mut odd = USUAL.to_vec();
        odd.extend_from_slice(&[
            ("AUTORUN", &[("kind", "run key"), ("name", "Sync"), ("enabled", "yes"), ("target", r"C:\Users\dana\AppData\Roaming\sync\sync.exe")]),
            ("AUTORUN", &[("kind", "run key"), ("name", "Old"), ("enabled", "no"), ("target", r"C:\Users\dana\AppData\Roaming\old\old.exe")]),
            ("LISTEN", &[("proto", "tcp"), ("port", "4444"), ("process", "sync.exe")]),
            ("LISTEN", &[("proto", "udp"), ("port", "59820"), ("process", "System")]),
            ("MEMBER", &[("group", "Administrators"), ("group_sid", "S-1-5-32-544"), ("name", r"PC-04\support2")]),
        ]);
        loaded.push(load(&report("PC-04", "2026-12-10T09:00:00Z", true, 30, &[("HF-HARD-SECURE-BOOT-OFF", "Medium"), ("HF-EVT-DEFENDER-OFF", "High")], &odd), "PC-04.json"));
        // The same machine twice: the newer report is the one used. And a file that is no report.
        loaded.push(load(&report("pc-04", "2026-12-01T09:00:00Z", true, 90, &[], USUAL), "PC-04-old.json"));
        loaded.push(load("{\"something\": \"else\"}", "notes.json"));
        loaded.push(load("not json at all", "readme.txt"));
        let fleet = gather(loaded);
        assert_eq!(fleet.machines.iter().map(|m| (m.host.as_str(), m.score)).collect::<Vec<_>>(), [("PC-04", Some(30)), ("PC-01", Some(70)), ("PC-02", Some(70)), ("PC-03", Some(70))]);
        assert_eq!(fleet.older, ["PC-04-old.json (pc-04 at 2026-12-01T09:00:00Z)"]);
        assert_eq!(fleet.unread.len(), 2);
        assert!(fleet.unread[0].starts_with("notes.json: not a HuntFacts report") && fleet.unread[1].starts_with("readme.txt: not JSON"), "{:?}", fleet.unread);
        // Findings: the worst and the rarest first, with who has each.
        let spread = fleet.spread();
        assert_eq!(spread.iter().map(|s| (s.id.as_str(), s.severity.as_str(), s.hosts.len())).collect::<Vec<_>>(), [("HF-EVT-DEFENDER-OFF", "High", 1), ("HF-HARD-SECURE-BOOT-OFF", "Medium", 4), ("HF-LAT-RDP-ON", "Info", 3)]);
        // Rare: the three things only PC-04 has. Not the updater (same program, other version),
        // not the switched-off entry, not what every machine has.
        let rare = fleet.rare();
        assert_eq!(
            rare.iter().map(|r| (r.kind, r.shown.as_str(), r.hosts.join(","), r.among)).collect::<Vec<_>>(),
            [("administrator", r"PC-04\support2", "PC-04".to_string(), 4), ("listening port", "tcp 4444 by sync.exe", "PC-04".to_string(), 4), ("starts by itself", r"run key Sync: C:\Users\dana\AppData\Roaming\sync\sync.exe", "PC-04".to_string(), 4)]
        );
        let text = fleet.report();
        assert!(text.starts_with("HuntFacts fleet comparison: 4 machine(s)\nNOT READ: notes.json"), "{text}");
        assert!(text.contains("  PC-04                    HIGH  30  Critical 0 High 1 Medium 1 Low 0 Info 0  elevated  report of 2026-12-10\n"), "{text}");
        assert!(text.contains("  [High] HF-EVT-DEFENDER-OFF on 1 of 4: PC-04  <- ONLY THIS MACHINE\n"), "{text}");
        assert!(text.contains("  listening port:\n    PC-04 | tcp 4444 by sync.exe (among 4)\n"), "{text}");
        assert!(!text.contains("WHAT THE COMPARISON COULD NOT SEE"), "{text}");
        // As JSON it reads back, with the same three rare items.
        let doc = Json::parse(&fleet.to_json().pretty()).unwrap();
        assert_eq!((doc.get("machines").unwrap().as_arr().len(), doc.get("rare").unwrap().as_arr().len(), doc.get("findings").unwrap().as_arr().len()), (4, 3, 3));
    }

    #[test]
    fn rights_and_small_fleets() {
        // Two machines: listed and compared by finding, but nothing is called rare.
        let two = gather(vec![load(&report("A", "2026-12-10T08:00:00Z", true, 80, &[("HF-X", "Low")], USUAL), "a.json"), load(&report("B", "2026-12-10T08:00:00Z", true, 60, &[], &[]), "b.json")]);
        assert!(two.rare().is_empty());
        let text = two.report();
        assert!(text.contains("With fewer than 3 machines") && !text.contains("WHAT FEW MACHINES HAVE") && !text.contains("ONLY THIS MACHINE"), "{text}");
        // Three ran as administrator and saw a scheduled task; one did not run as administrator
        // and could not. The task is not rare among those that could see it, and the fourth
        // machine is named as not compared.
        let task: &[(&str, &[(&str, &str)])] = &[("AUTORUN", &[("kind", "scheduled task"), ("name", r"\Vendor\Check"), ("enabled", "yes"), ("target", r"C:\Program Files\Vendor\check.exe")])];
        let mixed = gather(vec![
            load(&report("A", "2026-12-10T08:00:00Z", true, 80, &[], task), "a.json"),
            load(&report("B", "2026-12-10T08:00:00Z", true, 80, &[], task), "b.json"),
            load(&report("C", "2026-12-10T08:00:00Z", true, 80, &[], task), "c.json"),
            load(&report("D", "2026-12-10T08:00:00Z", false, 80, &[], &[]), "d.json"),
        ]);
        assert!(mixed.rare().is_empty(), "{:?}", mixed.rare());
        let text = mixed.report();
        assert!(text.contains("Not compared here, because fewer than 3 machines ran with the same rights: D\n"), "{text}");
        assert!(text.contains("4. WHAT THE COMPARISON COULD NOT SEE\n  D: not run as administrator\n"), "{text}");
        assert_eq!(gather(vec![]).report(), "HuntFacts fleet comparison: 0 machine(s)\nNo HuntFacts report was read.\n\n1. MACHINES, worst first (score: 100 is best)\n\n2. FINDINGS ACROSS THE MACHINES (by severity, then the fewest machines first)\n  none\n\nRare is not the same as bad: one machine may simply have a tool the others lack. It is where to look first.\n");
    }
}
