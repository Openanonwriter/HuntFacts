//! What a run produces: findings, section records and the run record, and how they become the
//! JSON document, the text file and the short summary on stdout.

use crate::json::Json;

/// Bump when a field is renamed or removed, or changes meaning. Adding fields does not need it.
pub const SCHEMA: i64 = 1;

/// In the text file, the line after which every line is one tab-separated fact.
pub const DATA_MARK: &str = "==== DATA: the same facts, one per line, tab-separated, for programs ====";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn name(self) -> &'static str {
        match self {
            Severity::Info => "Info",
            Severity::Low => "Low",
            Severity::Medium => "Medium",
            Severity::High => "High",
            Severity::Critical => "Critical",
        }
    }
}

/// One thing that is wrong, or worth a look. `id` is stable across versions and boxes: it names
/// the check, never the box, so two runs can be compared and an allowlist can refer to it.
#[derive(Clone, Debug)]
pub struct Finding {
    pub id: &'static str,
    pub severity: Severity,
    pub title: String,
    /// What was seen on this box. Never a secret value.
    pub evidence: String,
    pub why: &'static str,
    pub fix: &'static str,
    /// MITRE ATT&CK technique, e.g. "T1562.001"; empty when none fits.
    pub attack: &'static str,
    pub section: &'static str,
    /// The id of the same check in rcalink's `security_posture`, when both tools make it; else empty.
    /// A shared check keeps that tool's rating and title (docs/SECURITY_POSTURE.md).
    pub shared: &'static str,
}

/// One fact line of a section: a record type and named fields in a fixed order.
#[derive(Clone, Debug)]
pub struct Record {
    pub kind: &'static str,
    pub fields: Vec<(&'static str, Json)>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Status {
    Ran,
    /// Stopped by the time budget before it finished; what it has is still reported.
    OutOfTime,
    /// Not run at all, with the reason.
    Skipped(String),
}

#[derive(Debug)]
pub struct SectionOut {
    pub name: &'static str,
    pub status: Status,
    pub ms: u64,
    pub records: Vec<Record>,
    /// What could not be read, and why. A section never fails as a whole.
    pub errors: Vec<String>,
}

#[derive(Debug, Default)]
pub struct RunRecord {
    pub tool_version: String,
    pub tool_sha256: Option<String>,
    pub args: Vec<String>,
    pub host: String,
    pub user: String,
    pub user_sid: Option<String>,
    pub elevated: Option<bool>,
    pub os: String,
    pub started: String,
    pub ended: String,
    pub ms: u64,
    pub budget_s: u64,
    /// Who can open the report files: "administrators and SYSTEM only" or "inherited from the folder".
    pub output_protection: String,
}

#[derive(Debug, Default)]
pub struct Report {
    pub run: RunRecord,
    pub sections: Vec<SectionOut>,
    pub findings: Vec<Finding>,
    /// Findings suppressed by `--allow`, listed in the run record.
    pub suppressed: Vec<crate::allow::Suppressed>,
    /// Allowlist rules that matched nothing in this run.
    pub allow_unused: Vec<String>,
    /// Allowlist rules that covered only some of what a finding saw; that finding was kept.
    pub allow_partial: Vec<String>,
    /// What the defender's own indicators (`--ioc`) matched, and what they were compared with.
    pub ioc: Option<crate::ioc::Outcome>,
    /// Comparison with a previous run (`--baseline`).
    pub compared: Option<crate::baseline::Compared>,
}

/// Whether a command-line option's name says its value is a secret: `--key`, `/token:`,
/// `-Password`, `--api-key`, `licensekey=`.
fn secret_option(name: &str) -> bool {
    let lower = name.trim_start_matches(['-', '/']).to_lowercase();
    let n: String = lower.chars().filter(|c| c.is_alphanumeric()).collect();
    if n.is_empty() {
        return false;
    }
    // "key" as a word of its own (--key, --install-key, API_KEY), or one of the usual compounds
    // written together; not every word that ends in those letters (--monkey, --hotkey).
    let key = lower.split(['-', '_', '.']).next_back() == Some("key") || ["apikey", "accesskey", "privatekey", "secretkey", "licensekey", "installkey", "enrollkey", "enrollmentkey", "authkey", "productkey", "agentkey", "sitekey", "clientkey", "customerkey", "tenantkey", "deploykey", "activationkey", "serialkey", "registrationkey", "sharedkey"].iter().any(|w| n.ends_with(w));
    key || ["password", "passwd", "pwd", "passphrase", "secret", "token", "credential", "connectionstring", "psk"].iter().any(|w| n.contains(w)) || matches!(n.as_str(), "pass" | "auth" | "sas")
}

/// A stored command line with the values of secret-looking options taken out. Services, tasks
/// and Run keys are started with whatever their installer wrote, and some installers write a
/// key, token or password there. The report says that there is one and how long it is, never
/// what it is. `--key VALUE`, `--key=VALUE`, `/key:VALUE`, `KEY=VALUE` and the password in a
/// `scheme://user:password@host` address are covered; everything else is left as it is.
pub fn command_without_secrets(command: &str) -> String {
    // Words and the spaces between them, a quoted stretch counting as part of its word.
    let mut parts: Vec<(String, String)> = Vec::new();
    let (mut gap, mut word, mut quoted) = (String::new(), String::new(), false);
    for c in command.chars() {
        if c == '"' {
            quoted = !quoted;
        }
        if c.is_whitespace() && !quoted {
            if !word.is_empty() {
                parts.push((std::mem::take(&mut gap), std::mem::take(&mut word)));
            }
            gap.push(c);
        } else {
            word.push(c);
        }
    }
    let tail = if word.is_empty() { gap } else { parts.push((gap, word)); String::new() };
    // One word without spaces, so the line still splits into the same arguments and a second pass leaves it alone.
    let hidden = |value: &str| if value.starts_with("<secret-of-") { value.to_string() } else { format!("<secret-of-{}-characters-not-written>", value.trim_matches('"').chars().count()) };
    let mut hide_next = false;
    for (_, word) in parts.iter_mut() {
        let option = word.starts_with('-') || (word.starts_with('/') && !word[1..].contains('/') && !word[1..].contains('\\'));
        if hide_next {
            hide_next = false;
            // The value of the option before it, unless what follows is another option.
            if !word.starts_with('-') {
                *word = hidden(word);
                continue;
            }
        }
        // name=value, and for an option also name:value. A drive path ("C:\x") is not one.
        let split = word.char_indices().find(|(i, c)| *i > 0 && (*c == '=' || (*c == ':' && option))).map(|(i, _)| i);
        match split {
            Some(at) if secret_option(&word[..at]) && word.len() > at + 1 => *word = format!("{}{}", &word[..=at], hidden(&word[at + 1..])),
            None if option && secret_option(word) => hide_next = true,
            _ => {}
        }
        // The password in an address: scheme://user:password@host
        if let Some(scheme) = word.find("://") {
            let rest = &word[scheme + 3..];
            let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            if let Some(at) = rest[..host_end].rfind('@') {
                if let Some(colon) = rest[..at].find(':') {
                    *word = format!("{}{}{}", &word[..scheme + 3 + colon + 1], hidden(&rest[colon + 1..at]), &rest[at..]);
                }
            }
        }
    }
    parts.iter().map(|(gap, word)| format!("{gap}{word}")).collect::<String>() + &tail
}

/// A cell of a tab-separated line: tabs and line breaks from the box cannot break the line format.
pub fn cell(s: &str) -> String {
    s.chars().map(|c| if c == '\t' || c == '\n' || c == '\r' || c.is_control() { ' ' } else { c }).collect()
}

impl Report {
    /// Worst first, then by id and evidence, so the order is the same on every run.
    pub fn sort(&mut self) {
        self.findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.id.cmp(b.id)).then(a.evidence.cmp(&b.evidence)));
    }

    pub fn worst(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    /// 0 = nothing at Medium or above, 1 = Medium or High, 2 = Critical.
    pub fn exit_code(&self) -> i32 {
        match self.worst() {
            Some(Severity::Critical) => 2,
            Some(Severity::High | Severity::Medium) => 1,
            _ => 0,
        }
    }

    fn count(&self, s: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity == s).count()
    }

    pub fn verdict(&self) -> String {
        // "In full" means the section finished and read everything it set out to read. Every
        // section is in exactly one of the four counts, so they add up to the total.
        let full = self.sections.iter().filter(|s| s.status == Status::Ran && s.errors.is_empty()).count();
        let partly = self.sections.iter().filter(|s| s.status == Status::Ran && !s.errors.is_empty()).count();
        let stopped = self.sections.iter().filter(|s| s.status == Status::OutOfTime).count();
        let skipped = self.sections.iter().filter(|s| matches!(s.status, Status::Skipped(_))).count();
        format!(
            "{} findings: {} Critical, {} High, {} Medium, {} Low, {} Info. {} of {} sections ran in full{}{}{}{}.",
            self.findings.len(),
            self.count(Severity::Critical),
            self.count(Severity::High),
            self.count(Severity::Medium),
            self.count(Severity::Low),
            self.count(Severity::Info),
            full,
            self.sections.len(),
            if partly > 0 { format!(", {partly} could not read everything (see the ERROR lines)") } else { String::new() },
            if stopped > 0 { format!(", {stopped} stopped by the time budget") } else { String::new() },
            if skipped > 0 { format!(", {skipped} skipped") } else { String::new() },
            if self.run.elevated == Some(false) { "; NOT elevated, so coverage is reduced" } else { "" }
        )
    }

    pub fn to_json(&self) -> Json {
        let r = &self.run;
        let run = Json::obj(vec![
            ("tool", Json::s("HuntFacts")),
            ("tool_version", Json::s(&r.tool_version)),
            ("tool_sha256", Json::opt(r.tool_sha256.as_deref())),
            ("args", Json::Arr(r.args.iter().map(Json::s).collect())),
            ("host", Json::s(&r.host)),
            ("user", Json::s(&r.user)),
            ("user_sid", Json::opt(r.user_sid.as_deref())),
            ("elevated", r.elevated.map_or(Json::Null, Json::Bool)),
            ("os", Json::s(&r.os)),
            ("started", Json::s(&r.started)),
            ("ended", Json::s(&r.ended)),
            ("ms", Json::Int(r.ms as i64)),
            ("budget_s", Json::Int(r.budget_s as i64)),
            ("output_protection", Json::s(&r.output_protection)),
        ]);
        let findings = self
            .findings
            .iter()
            .map(|f| {
                Json::obj(vec![
                    ("id", Json::s(f.id)),
                    ("severity", Json::s(f.severity.name())),
                    ("title", Json::s(&f.title)),
                    ("evidence", Json::s(&f.evidence)),
                    ("why", Json::s(f.why)),
                    ("fix", Json::s(f.fix)),
                    ("attack", if f.attack.is_empty() { Json::Null } else { Json::s(f.attack) }),
                    ("section", Json::s(f.section)),
                    ("security_posture_id", if f.shared.is_empty() { Json::Null } else { Json::s(f.shared) }),
                ])
            })
            .collect();
        let sections = self
            .sections
            .iter()
            .map(|s| {
                let (status, reason) = match &s.status {
                    Status::Ran => ("ran", Json::Null),
                    Status::OutOfTime => ("out_of_time", Json::Null),
                    Status::Skipped(why) => ("skipped", Json::s(why)),
                };
                let records = s.records.iter().map(|r| {
                    let mut o = vec![("type".to_string(), Json::s(r.kind))];
                    o.extend(r.fields.iter().map(|(k, v)| (k.to_string(), v.clone())));
                    Json::Obj(o)
                });
                Json::obj(vec![
                    ("name", Json::s(s.name)),
                    ("status", Json::s(status)),
                    ("reason", reason),
                    ("ms", Json::Int(s.ms as i64)),
                    ("errors", Json::Arr(s.errors.iter().map(Json::s).collect())),
                    ("records", Json::Arr(records.collect())),
                ])
            })
            .collect();
        let score = crate::score::compute(self);
        let mut top = vec![
            ("schema", Json::Int(SCHEMA)),
            ("verdict", Json::s(self.verdict())),
            ("score", score.to_json()),
            ("run", run),
        ];
        if let Some(ref c) = self.compared {
            top.push(("baseline", c.to_json()));
        }
        top.push(("findings", Json::Arr(findings)));
        if !self.suppressed.is_empty() {
            top.push(("suppressed", Json::Arr(self.suppressed.iter().map(|s| s.to_json()).collect())));
        }
        if !self.allow_unused.is_empty() {
            top.push(("allowlist_rules_that_matched_nothing", Json::Arr(self.allow_unused.iter().map(Json::s).collect())));
        }
        if !self.allow_partial.is_empty() {
            top.push(("allowlist_rules_that_covered_part_of_a_finding", Json::Arr(self.allow_partial.iter().map(Json::s).collect())));
        }
        if let Some(ref i) = self.ioc {
            top.push(("indicators", i.to_json()));
        }
        top.push(("attack", Json::Arr(crate::attack::summary(&self.findings).iter().map(|r| r.to_json()).collect())));
        top.push(("timeline", Json::Arr(self.timeline().iter().map(|e| e.to_json()).collect())));
        top.push(("sections", Json::Arr(sections)));
        Json::obj(top)
    }

    /// One JSON object per line, for a log pipeline or a SIEM. First a `run` line, then a line
    /// for each finding, each way the allowlist or baseline changed the picture, each ATT&CK
    /// technique, each timeline entry, each section and each record. Every line carries the
    /// host and the run's start time, so a line can be understood, and joined to the others of
    /// its run, without them.
    pub fn to_jsonl(&self) -> String {
        let doc = self.to_json();
        let mut out = String::new();
        let mut push = |line: &str, rest: Vec<(String, Json)>| {
            let mut o = vec![("line".to_string(), Json::s(line)), ("host".to_string(), Json::s(&self.run.host)), ("run_started".to_string(), Json::s(&self.run.started)), ("tool".to_string(), Json::s("HuntFacts")), ("schema".to_string(), Json::Int(SCHEMA))];
            o.extend(rest);
            out.push_str(&Json::Obj(o).compact());
            out.push('\n');
        };
        let part = |key: &str| doc.get(key).cloned().unwrap_or(Json::Null);
        let fields = |v: &Json| match v {
            Json::Obj(o) => o.clone(),
            other => vec![("value".to_string(), other.clone())],
        };
        push("run", vec![("verdict".into(), part("verdict")), ("score".into(), part("score")), ("run".into(), part("run"))]);
        // A finding's own fields sit beside the common ones: none of them shares a name.
        for f in part("findings").as_arr() {
            push("finding", fields(f));
        }
        // What stands beside the findings: each as a line of its own kind, its content under "data".
        for (key, line) in [("suppressed", "suppressed"), ("allowlist_rules_that_matched_nothing", "allowlist_rule_unused"), ("allowlist_rules_that_covered_part_of_a_finding", "allowlist_rule_partial"), ("attack", "attack"), ("timeline", "timeline")] {
            for item in part(key).as_arr() {
                push(line, vec![("data".into(), item.clone())]);
            }
        }
        if let Some(b) = doc.get("baseline") {
            push("baseline", vec![("data".into(), b.clone())]);
        }
        if let Some(i) = doc.get("indicators") {
            // The comparison as a whole, then each match.
            push("indicators", vec![("data".into(), Json::Obj(fields(i).into_iter().filter(|(k, _)| k != "matches").collect()))]);
            for m in i.get("matches").map(Json::as_arr).unwrap_or(&[]) {
                push("indicator_match", vec![("data".into(), m.clone())]);
            }
        }
        for s in part("sections").as_arr() {
            let name = s.get("name").cloned().unwrap_or(Json::Null);
            let records = s.get("records").map(Json::as_arr).unwrap_or(&[]);
            let mut about: Vec<(String, Json)> = fields(s).into_iter().filter(|(k, _)| k != "records" && k != "name").collect();
            about.insert(0, ("section".into(), name.clone()));
            about.push(("records".into(), Json::Int(records.len() as i64)));
            push("section", about);
            for r in records {
                // A record's fields are whatever its section reads, so they stay under "data".
                push("record", vec![("section".into(), name.clone()), ("record".into(), r.get("type").cloned().unwrap_or(Json::Null)), ("data".into(), Json::Obj(fields(r).into_iter().filter(|(k, _)| k != "type").collect()))]);
            }
        }
        out
    }

    /// The findings as tab-separated lines: FINDING, severity, id, title, evidence.
    fn finding_lines(&self, out: &mut String, full: bool) {
        for f in &self.findings {
            // On the screen the evidence is cut short: the files have all of it.
            let evidence = cell(&f.evidence);
            let shown = if full || evidence.chars().count() <= 160 { evidence } else { format!("{}... (more in the report)", evidence.chars().take(150).collect::<String>()) };
            out.push_str(&format!("FINDING\t{}\t{}\t{}\t{}", f.severity.name(), f.id, cell(&f.title), shown));
            if full {
                out.push_str(&format!("\t{}\t{}\t{}", cell(f.why), cell(f.fix), if f.attack.is_empty() { "-" } else { f.attack }));
            }
            out.push('\n');
        }
    }

    fn section_lines(&self, out: &mut String) {
        for s in &self.sections {
            let status = match &s.status {
                Status::Ran => "ran".to_string(),
                Status::OutOfTime => "out_of_time".to_string(),
                Status::Skipped(why) => format!("skipped: {}", cell(why)),
            };
            out.push_str(&format!("SECTION\t{}\t{}\t{} ms\t{} records\t{} errors\n", s.name, status, s.ms, s.records.len(), s.errors.len()));
        }
    }

    /// Every dated fact the sections wrote, newest first.
    pub fn timeline(&self) -> Vec<crate::timeline::Entry> {
        crate::timeline::build(self.sections.iter().flat_map(|s| s.records.iter()))
    }

    /// The lines that are worked out from the findings and records and belong to no section:
    /// the technique map, the indicator outcome, what the allowlist did.
    fn derived_lines(&self, out: &mut String, full: bool) {
        for row in crate::attack::summary(&self.findings) {
            out.push_str(&format!("{}\n", row.line()));
        }
        if let Some(ref i) = self.ioc {
            out.push_str(&i.lines());
        }
        for s in &self.suppressed {
            if full {
                out.push_str(&format!("SUPPRESSED\t{}\t{}\t{}\t{}\t{}\n", s.finding.severity.name(), s.finding.id, cell(&s.finding.title), cell(&s.finding.evidence), cell(&s.rule)));
            } else {
                out.push_str(&format!("SUPPRESSED\t{}\t{}\t{}\n", s.finding.severity.name(), s.finding.id, cell(&s.finding.title)));
            }
        }
        for rule in &self.allow_unused {
            out.push_str(&format!("ALLOWUNUSED\t{}\n", cell(rule)));
        }
        for rule in &self.allow_partial {
            out.push_str(&format!("ALLOWPARTIAL\t{}\n", cell(rule)));
        }
    }

    /// The ways up found by every section, as the short lines `escalate::lines` makes.
    pub fn ways_up(&self) -> String {
        crate::escalate::lines(self.sections.iter().flat_map(|s| s.records.iter()))
    }

    /// The tab-separated answer for stdout (`--lines`): verdict, score, the ways up, findings, what ran.
    pub fn summary(&self) -> String {
        let score = crate::score::compute(self);
        let mut out = format!("VERDICT\t{}\n{}\n", self.verdict(), score.line());
        if let Some(ref c) = self.compared {
            out.push_str(&format!("{}\n", c.line()));
        }
        out.push_str(&self.ways_up());
        self.finding_lines(&mut out, false);
        self.derived_lines(&mut out, false);
        self.section_lines(&mut out);
        out
    }

    /// The shortest answer: the verdict, the score and the ways up, nothing else.
    pub fn paths_only(&self) -> String {
        let score = crate::score::compute(self);
        format!("VERDICT\t{}\n{}\n{}", self.verdict(), score.line(), self.ways_up())
    }

    /// The text file: first the report as a person reads it, then everything the JSON has, one
    /// fact per tab-separated line, findings first.
    pub fn to_text(&self) -> String {
        let r = &self.run;
        let score = crate::score::compute(self);
        let mut out = crate::human::report(self);
        out.push_str(&format!("\n{DATA_MARK}\n"));
        out.push_str(&format!("VERDICT\t{}\n", self.verdict()));
        out.push_str(&format!("{}\n", score.line()));
        if let Some(ref c) = self.compared {
            out.push_str(&format!("{}\n", c.line()));
        }
        out.push_str(&self.ways_up());
        self.finding_lines(&mut out, true);
        for (k, v) in [
            ("tool_version", r.tool_version.clone()),
            ("tool_sha256", r.tool_sha256.clone().unwrap_or_else(|| "-".into())),
            ("args", r.args.join(" ")),
            ("host", r.host.clone()),
            ("user", r.user.clone()),
            ("user_sid", r.user_sid.clone().unwrap_or_else(|| "-".into())),
            ("elevated", r.elevated.map_or("-", |e| if e { "yes" } else { "no" }).to_string()),
            ("os", r.os.clone()),
            ("started", r.started.clone()),
            ("ended", r.ended.clone()),
            ("ms", r.ms.to_string()),
            ("budget_s", r.budget_s.to_string()),
            ("output_protection", r.output_protection.clone()),
        ] {
            out.push_str(&format!("RUN\t{k}\t{}\n", cell(&v)));
        }
        self.derived_lines(&mut out, true);
        for e in self.timeline() {
            out.push_str(&format!("{}\n", e.line()));
        }
        self.section_lines(&mut out);
        for s in &self.sections {
            for e in &s.errors {
                out.push_str(&format!("ERROR\t{}\t{}\n", s.name, cell(e)));
            }
            for rec in &s.records {
                out.push_str(rec.kind);
                for (k, v) in &rec.fields {
                    out.push_str(&format!("\t{k}={}", cell(&v.text())));
                }
                out.push('\n');
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &'static str, severity: Severity, evidence: &str) -> Finding {
        Finding { id, severity, title: "t".into(), evidence: evidence.into(), why: "w", fix: "f", attack: "", section: "system", shared: "" }
    }

    fn report(findings: Vec<Finding>) -> Report {
        let sections = vec![
            SectionOut { name: "system", status: Status::Ran, ms: 3, records: vec![Record { kind: "OS", fields: vec![("name", Json::s("Win\t11\nPro"))] }], errors: vec!["could not read X".into()] },
            SectionOut { name: "ads", status: Status::OutOfTime, ms: 9, records: vec![], errors: vec![] },
        ];
        Report { run: RunRecord { host: "BOX".into(), elevated: Some(false), ..Default::default() }, sections, findings, ..Default::default() }
    }

    #[test]
    fn order_and_exit_code() {
        let mut r = report(vec![finding("HF-B", Severity::Low, "x"), finding("HF-A", Severity::High, "z"), finding("HF-A", Severity::High, "a"), finding("HF-C", Severity::Critical, "")]);
        r.sort();
        let got: Vec<_> = r.findings.iter().map(|f| (f.id, f.evidence.as_str())).collect();
        assert_eq!(got, [("HF-C", ""), ("HF-A", "a"), ("HF-A", "z"), ("HF-B", "x")]);
        assert_eq!(r.exit_code(), 2);
        assert_eq!(report(vec![finding("HF-B", Severity::Low, "")]).exit_code(), 0);
        assert_eq!(report(vec![finding("HF-B", Severity::Medium, "")]).exit_code(), 1);
        assert_eq!(report(vec![]).exit_code(), 0);
    }

    #[test]
    fn text_lines_survive_box_text() {
        let r = report(vec![finding("HF-A", Severity::High, "path\twith\ttabs\r\nand a line")]);
        let whole = r.to_text();
        // A person's report first, then the lines for programs after the mark.
        assert!(whole.starts_with("HuntFacts ") && whole.contains("2. FINDINGS"), "{whole}");
        let t = whole.split_once(&format!("{DATA_MARK}\n")).expect("the mark").1;
        assert!(t.starts_with("VERDICT\t1 findings: 0 Critical, 1 High, 0 Medium, 0 Low, 0 Info. 0 of 2 sections ran in full, 1 could not read everything (see the ERROR lines), 1 stopped by the time budget; NOT elevated"), "{t}");
        // One section stopped for lack of time and one met an error: neither counts as "in full".
        assert!(t.contains("FINDING\tHigh\tHF-A\tt\tpath with tabs  and a line\tw\tf\t-\n"), "{t}");
        assert!(t.contains("OS\tname=Win 11 Pro\n") && t.contains("ERROR\tsystem\tcould not read X\n") && t.contains("SECTION\tads\tout_of_time\t9 ms\t0 records\t0 errors\n"), "{t}");
        // Every line has a record type first and no line is broken by box text.
        assert!(t.lines().all(|l| l.split('\t').next().is_some_and(|k| !k.is_empty() && k.chars().all(|c| c.is_ascii_uppercase()))), "{t}");
        let s = r.summary();
        assert!(s.lines().count() == 6 && s.lines().nth(1).is_some_and(|l| l.starts_with("SCORE\t")) && s.lines().nth(2).is_some_and(|l| l.starts_with("WAYSUP\t0 found")) && !s.contains("RUN\t"), "{s}");
        assert_eq!(r.paths_only().lines().count(), 3);
        // The SCORE line is right after the verdict in the text file.
        assert!(t.lines().nth(1).is_some_and(|l| l.starts_with("SCORE\t")), "{t}");
        assert!(t.lines().nth(2).is_some_and(|l| l.starts_with("WAYSUP\t")), "{t}");
    }

    #[test]
    fn json_document() {
        let j = report(vec![finding("HF-A", Severity::High, "e")]).to_json().pretty();
        assert!(j.starts_with("{\n  \"schema\": 1,\n  \"verdict\": \"1 findings"), "{j}");
        assert!(j.contains("\"score\":") && j.contains("\"risk\":"), "{j}");
        assert!(j.contains("\"elevated\": false") && j.contains("\"status\": \"out_of_time\"") && j.contains("\"name\": \"Win\\t11\\nPro\"") && j.contains("\"attack\": null"), "{j}");
    }

    #[test]
    fn secrets_on_a_command_line_are_not_written() {
        let c = command_without_secrets;
        // The case seen on a real PC: a management agent's service started with its key (a made-up one here).
        assert_eq!(c(r#""C:\Program Files\Agent\agent.exe" --key q8Zr4mT1vW9xK2bN7pL5sD3f --action=run"#), r#""C:\Program Files\Agent\agent.exe" --key <secret-of-24-characters-not-written> --action=run"#);
        assert_eq!(c(r"C:\Agent\a.exe /token:abc123def /quiet"), r"C:\Agent\a.exe /token:<secret-of-9-characters-not-written> /quiet");
        assert_eq!(c(r#"tool.exe -Password "two words here" -Verbose"#), "tool.exe -Password <secret-of-14-characters-not-written> -Verbose");
        assert_eq!(c("svc.exe --api-key=xyz --port 8080"), "svc.exe --api-key=<secret-of-3-characters-not-written> --port 8080");
        assert_eq!(c("setup.exe INSTALLKEY=AAAA-BBBB /qn"), "setup.exe INSTALLKEY=<secret-of-9-characters-not-written> /qn");
        assert_eq!(c("sync.exe --url https://svc:hunter2@files.example.org/in --once"), "sync.exe --url https://svc:<secret-of-7-characters-not-written>@files.example.org/in --once");
        // An option that takes no value, at the end or before another option, hides nothing.
        assert_eq!((c("a.exe --use-token"), c("a.exe --token --quiet")), ("a.exe --use-token".to_string(), "a.exe --token --quiet".to_string()));
        // What is no secret stays exactly as it was, spacing included.
        for plain in [
            r#""C:\Program Files\V\up.exe" /silent  /update"#,
            r"C:\WINDOWS\system32\svchost.exe -k netsvcs -p",
            r"C:\Windows\System32\Rundll32.exe C:\Windows\System32\mscories.dll,Install",
            "powershell.exe -NoProfile -EncodedCommand AAAA",
            r"cmd.exe /c C:\Tools\run.bat",
            r"\\srv\share\tool.exe --keyboard us --monkey 3",
            "https://example.org/a?b=c",
            r"%SystemRoot%\system32\unregmp2.exe /ShowWMP",
            "",
            "   ",
        ] {
            assert_eq!(c(plain), plain);
        }
        // Done twice it changes nothing more: what was taken out stays out and nothing else goes.
        for again in [r#""C:\x\a.exe" --key abc --action=run"#, "a.exe /password:x y", "KEY=v"] {
            assert_eq!(c(&c(again)), c(again));
        }
    }
}
