//! `--ioc FILE`: a defender's own indicators (file hashes, file names, path fragments, domains,
//! addresses, any text) compared with everything this run wrote down about the machine.
//!
//! The list comes from somewhere HuntFacts knows nothing about: an advisory, another machine's
//! incident, a threat feed. A match is the defender's own evidence, so it is reported at the top.
//! No match proves only that nothing in THIS report matched: the outcome says what was compared,
//! so an empty answer is not read as a clean machine.
//!
//! Format: one indicator per line, `#` starts a comment, a tab then a note is kept with it.
//!   3f2a...(64 hex)                  SHA-256 of a file
//!   d632...(40 hex)                  SHA-1: compared with certificate thumbprints only
//!   evil-updater.exe                 a file name (by its extension)
//!   \AppData\Roaming\upd\            a path fragment (it has a slash)
//!   bad.example.net                  a domain (sub-domains match too)
//!   203.0.113.7                      an address
//!   name:x  path:x  domain:x  ip:x  sha256:x  sha1:x  text:x     say which, when it is not obvious

use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::json::Json;
use crate::model::{cell, Finding, SectionOut, Severity};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Sha256,
    Sha1,
    Name,
    Path,
    Domain,
    Ip,
    Text,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Sha256 => "sha256",
            Kind::Sha1 => "sha1",
            Kind::Name => "file name",
            Kind::Path => "path",
            Kind::Domain => "domain",
            Kind::Ip => "address",
            Kind::Text => "text",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Indicator {
    pub kind: Kind,
    /// Lower case: everything is compared without regard to case.
    pub value: String,
    pub note: String,
}

#[derive(Debug, Default)]
pub struct List {
    pub file: String,
    pub indicators: Vec<Indicator>,
    /// Lines that are indicators of a kind this tool cannot compare (MD5), as written.
    pub not_checked: Vec<String>,
}

/// More than this and the file is not an indicator list for one machine's report.
const MAX_HASHES: usize = 200_000;
const MAX_OTHERS: usize = 2_000;

const FILE_ENDINGS: &[&str] = &["exe", "dll", "sys", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "scr", "pif", "lnk", "msi", "msp", "jar", "iso", "img", "vhd", "vhdx", "zip", "rar", "7z", "cab"];

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n <= 255))
}

fn is_domain(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        && labels.last().is_some_and(|l| l.len() >= 2 && l.bytes().all(|b| b.is_ascii_alphabetic()))
}

/// What one line is. Err: the words for the person who wrote the file.
fn classify(raw: &str) -> Result<Option<(Kind, String)>, String> {
    let lower = raw.to_lowercase();
    for (prefix, kind) in [("sha256:", Kind::Sha256), ("sha1:", Kind::Sha1), ("name:", Kind::Name), ("path:", Kind::Path), ("domain:", Kind::Domain), ("ip:", Kind::Ip), ("text:", Kind::Text)] {
        if let Some(v) = lower.strip_prefix(prefix) {
            let v = v.trim().to_string();
            let ok = match kind {
                Kind::Sha256 => is_hex(&v, 64),
                Kind::Sha1 => is_hex(&v, 40),
                Kind::Ip => is_ipv4(&v) || (v.contains(':') && v.bytes().all(|b| b.is_ascii_hexdigit() || b == b':')),
                Kind::Domain => is_domain(&v),
                // Short text would match half the report.
                Kind::Name | Kind::Path | Kind::Text => v.chars().count() >= 4,
            };
            return if ok { Ok(Some((kind, v))) } else { Err(format!("'{raw}' is not a usable {} (text, names and paths need four characters or more)", kind.name())) };
        }
    }
    if lower.strip_prefix("md5:").is_some() || is_hex(&lower, 32) {
        return Ok(None);
    }
    if is_hex(&lower, 64) {
        return Ok(Some((Kind::Sha256, lower)));
    }
    if is_hex(&lower, 40) {
        return Ok(Some((Kind::Sha1, lower)));
    }
    if is_ipv4(&lower) {
        return Ok(Some((Kind::Ip, lower)));
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        // A link: its host is what shows up in download marks and settings.
        let host = lower.split("://").nth(1).unwrap_or("").split(['/', ':', '?']).next().unwrap_or("").to_string();
        return if is_ipv4(&host) { Ok(Some((Kind::Ip, host))) } else if is_domain(&host) { Ok(Some((Kind::Domain, host))) } else { Err(format!("'{raw}': no host name in this link")) };
    }
    if lower.contains('\\') || lower.contains('/') {
        return if lower.chars().count() >= 4 { Ok(Some((Kind::Path, lower))) } else { Err(format!("'{raw}' is too short a path to compare (four characters or more)")) };
    }
    if lower.rsplit_once('.').is_some_and(|(stem, ext)| !stem.is_empty() && FILE_ENDINGS.contains(&ext)) && !lower.contains(' ') {
        return Ok(Some((Kind::Name, lower)));
    }
    if is_domain(&lower) {
        return Ok(Some((Kind::Domain, lower)));
    }
    Err(format!("cannot tell what '{raw}' is: start it with sha256:, sha1:, name:, path:, domain:, ip: or text:"))
}

pub fn parse(text: &str, file: &str) -> Result<List, String> {
    let mut list = List { file: file.to_string(), ..Default::default() };
    let mut seen = HashSet::new();
    for (n, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (raw, note) = match line.split_once('\t') {
            Some((a, b)) => (a.trim(), b.trim().trim_start_matches('#').trim()),
            None => match line.split_once(" #") {
                Some((a, b)) => (a.trim(), b.trim()),
                None => (line, ""),
            },
        };
        match classify(raw).map_err(|e| format!("--ioc: {file}: line {}: {e}", n + 1))? {
            None => list.not_checked.push(raw.to_string()),
            Some((kind, value)) => {
                if seen.insert((kind, value.clone())) {
                    list.indicators.push(Indicator { kind, value, note: note.to_string() });
                }
            }
        }
    }
    let hashes = list.indicators.iter().filter(|i| matches!(i.kind, Kind::Sha256 | Kind::Sha1)).count();
    if hashes > MAX_HASHES || list.indicators.len() - hashes > MAX_OTHERS {
        return Err(format!("--ioc: {file}: too many indicators ({hashes} hashes, {} others; the most are {MAX_HASHES} and {MAX_OTHERS})", list.indicators.len() - hashes));
    }
    if list.indicators.is_empty() {
        return Err(format!("--ioc: {file}: no indicator in it that can be compared{}", if list.not_checked.is_empty() { "" } else { " (MD5 hashes are not: this tool computes SHA-256)" }));
    }
    Ok(list)
}

pub fn load(path: &Path) -> Result<List, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("--ioc: {}: {e}", path.display()))?;
    if bytes.len() > 32 * 1024 * 1024 {
        return Err(format!("--ioc: {}: larger than 32 MB", path.display()));
    }
    parse(&String::from_utf8_lossy(&bytes), &path.display().to_string())
}

/// A file hashed only because indicators were given: a running program or one that starts by itself.
#[derive(Clone, Debug)]
pub struct Hashed {
    /// The record type the path came from.
    pub record: &'static str,
    pub path: String,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Match {
    /// Index into the list's indicators.
    pub indicator: usize,
    pub section: &'static str,
    pub record: &'static str,
    pub field: &'static str,
    pub value: String,
}

/// What hashing the running and self-starting programs came to.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Hashing {
    /// Was it asked for at all (only when the list has SHA-256 indicators).
    pub wanted: bool,
    pub files: usize,
    pub could_not_read: usize,
    pub too_large: usize,
    pub out_of_time: bool,
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub file: String,
    pub indicators: Vec<Indicator>,
    pub not_checked: Vec<String>,
    pub matches: Vec<Match>,
    /// Matches beyond the number kept.
    pub more_matches: usize,
    pub records_compared: usize,
    /// SHA-256 values the records already held (downloads, listed program files, drivers).
    pub hashes_in_records: usize,
    pub hashing: Hashing,
}

const MAX_MATCHES: usize = 500;

fn name_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-'
}

/// Is `needle` in `hay` as a whole item of its kind (both lower case)?
fn found(kind: Kind, needle: &str, hay: &str) -> bool {
    if matches!(kind, Kind::Path | Kind::Text) {
        return hay.contains(needle);
    }
    let mut from = 0;
    while let Some(i) = hay[from..].find(needle) {
        let (start, end) = (from + i, from + i + needle.len());
        let before = hay[..start].chars().next_back();
        let mut after = hay[end..].chars();
        let (next, next2) = (after.next(), after.next());
        // What may not stand right before or after for it to be the same thing, not part of a longer one.
        let ok = match kind {
            Kind::Sha256 | Kind::Sha1 => !before.is_some_and(|c| c.is_ascii_hexdigit()) && !next.is_some_and(|c| c.is_ascii_hexdigit()),
            Kind::Name => !before.is_some_and(|c| name_char(c) || c == '.') && !next.is_some_and(name_char) && !(next == Some('.') && next2.is_some_and(char::is_alphanumeric)),
            // "cdn.bad.example" is "bad.example"; "notbad.example" and "bad.example.org" are not.
            Kind::Domain => !before.is_some_and(|c| name_char(c)) && !next.is_some_and(name_char) && !(next == Some('.') && next2.is_some_and(char::is_alphanumeric)),
            Kind::Ip => !before.is_some_and(|c| c.is_ascii_digit() || c == '.') && !next.is_some_and(|c| c.is_ascii_digit()) && !(next == Some('.') && next2.is_some_and(|c| c.is_ascii_digit())),
            Kind::Path | Kind::Text => true,
        };
        if ok {
            return true;
        }
        from = start + hay[start..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// The 64-character hex runs in a text, lower case.
fn hex_runs(text: &str, len: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_hexdigit() {
            let start = i;
            while i < b.len() && b[i].is_ascii_hexdigit() {
                i += 1;
            }
            if i - start == len {
                out.push(&text[start..i]);
            }
        } else {
            i += 1;
        }
    }
    out
}

/// The files to hash when the list has SHA-256 indicators: what is running and what starts by
/// itself, each path once, with the record type it came from. The sections do not hash these
/// (it is hundreds of files); with a hash to look for it is worth the time.
pub fn hash_targets(sections: &[SectionOut]) -> Vec<(&'static str, String)> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for r in sections.iter().flat_map(|s| s.records.iter()) {
        let field = match r.kind {
            "PROCESS" => "path",
            "AUTORUN" => "target",
            _ => continue,
        };
        if let Some((_, v)) = r.fields.iter().find(|(k, _)| *k == field) {
            let path = v.text();
            let exists = r.fields.iter().find(|(k, _)| *k == "exists").is_none_or(|(_, e)| e.text() == "yes");
            if exists && path.len() > 3 && path != "-" && seen.insert(path.to_lowercase()) {
                out.push((r.kind, path));
            }
        }
    }
    out
}

/// Compare the list with every field of every record, and with the hashes made for it.
pub fn scan(list: &List, sections: &[SectionOut], hashed: &[Hashed], hashing: Hashing) -> Outcome {
    let mut out = Outcome { file: list.file.clone(), indicators: list.indicators.clone(), not_checked: list.not_checked.clone(), hashing, ..Default::default() };
    let hashes: HashMap<&str, usize> = list.indicators.iter().enumerate().filter(|(_, i)| matches!(i.kind, Kind::Sha256 | Kind::Sha1)).map(|(n, i)| (i.value.as_str(), n)).collect();
    let others: Vec<(usize, &Indicator)> = list.indicators.iter().enumerate().filter(|(_, i)| !matches!(i.kind, Kind::Sha256 | Kind::Sha1)).collect();
    let mut seen = HashSet::new();
    let mut add = |out: &mut Outcome, m: Match| {
        if seen.insert((m.indicator, m.record, m.field, m.value.clone())) {
            if out.matches.len() < MAX_MATCHES {
                out.matches.push(m);
            } else {
                out.more_matches += 1;
            }
        }
    };
    for s in sections {
        for r in &s.records {
            out.records_compared += 1;
            let fields: Vec<(&'static str, String, String)> = r.fields.iter().filter(|(_, v)| !matches!(v, Json::Null)).map(|(k, v)| (*k, v.text(), v.text().to_lowercase())).collect();
            for (k, shown, lower) in &fields {
                for len in [64, 40] {
                    for run in hex_runs(lower, len) {
                        if len == 64 && *k == "sha256" {
                            out.hashes_in_records += 1;
                        }
                        if let Some(&n) = hashes.get(run) {
                            add(&mut out, Match { indicator: n, section: s.name, record: r.kind, field: k, value: shown.clone() });
                        }
                    }
                }
            }
            if others.is_empty() {
                continue;
            }
            // One pass over the whole record first: most records match nothing.
            let all: String = fields.iter().map(|(_, _, l)| l.as_str()).collect::<Vec<_>>().join("\n");
            for (n, i) in &others {
                if !all.contains(&i.value) {
                    continue;
                }
                for (k, shown, lower) in &fields {
                    if found(i.kind, &i.value, lower) {
                        add(&mut out, Match { indicator: *n, section: s.name, record: r.kind, field: k, value: shown.clone() });
                    }
                }
            }
        }
    }
    for h in hashed {
        if let Some(&n) = hashes.get(h.sha256.to_lowercase().as_str()) {
            add(&mut out, Match { indicator: n, section: "indicators", record: h.record, field: "sha256 of the file at", value: h.path.clone() });
        }
    }
    out
}

fn short(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { format!("{}...", s.chars().take(max).collect::<String>()) }
}

impl Outcome {
    fn count(&self, kind: Kind) -> usize {
        self.indicators.iter().filter(|i| i.kind == kind).count()
    }

    fn shown(&self, m: &Match) -> String {
        let i = &self.indicators[m.indicator];
        let note = if i.note.is_empty() { String::new() } else { format!(" [{}]", i.note) };
        format!("{} {}{note} in {} {}: {}", i.kind.name(), i.value, m.record, m.field, short(&m.value, 300))
    }

    /// What was compared, in words, for the report: the answer to "how much does no match mean".
    pub fn coverage(&self) -> String {
        let mut parts = vec![format!("{} indicator(s) from {} compared with all {} records of this report", self.indicators.len(), self.file, self.records_compared)];
        if self.count(Kind::Sha256) > 0 {
            let h = &self.hashing;
            let mut t = format!("SHA-256: compared with the {} hash(es) the report already holds (recent downloads, listed program files)", self.hashes_in_records);
            if h.wanted {
                t.push_str(&format!(" and with {} file(s) hashed for this: every running program and everything that starts by itself whose file could be named", h.files));
                if h.could_not_read > 0 {
                    t.push_str(&format!("; {} could not be read", h.could_not_read));
                }
                if h.too_large > 0 {
                    t.push_str(&format!("; {} larger than 512 MB were left out", h.too_large));
                }
                if h.out_of_time {
                    t.push_str("; hashing STOPPED when its time ran out, so not all of them were hashed");
                }
            } else {
                t.push_str("; running and self-starting programs were NOT hashed (this build does not read Windows)");
            }
            t.push_str(". Other files on the disks were not hashed: this is not a disk sweep");
            parts.push(t);
        }
        if self.count(Kind::Sha1) > 0 {
            parts.push("SHA-1: compared with certificate thumbprints only; files are not hashed with SHA-1".into());
        }
        if !self.not_checked.is_empty() {
            parts.push(format!("{} MD5 indicator(s) were NOT compared: this tool computes SHA-256 only", self.not_checked.len()));
        }
        parts.join(". ") + "."
    }

    pub fn findings(&self) -> Vec<Finding> {
        let mut out = Vec::new();
        let list = |hash: bool| -> Vec<String> { self.matches.iter().filter(|m| matches!(self.indicators[m.indicator].kind, Kind::Sha256 | Kind::Sha1) == hash).map(|m| self.shown(m)).collect() };
        let join = |mut v: Vec<String>| {
            let more = v.len().saturating_sub(25);
            v.truncate(25);
            if more + self.more_matches > 0 {
                v.push(format!("and {} more (IOCMATCH lines in the report)", more + self.more_matches));
            }
            v.join(" | ")
        };
        let hashes = list(true);
        if !hashes.is_empty() {
            out.push(Finding {
                id: "HF-IOC-HASH-MATCH",
                severity: Severity::Critical,
                title: "A file or certificate on this machine has a hash from your indicator list".into(),
                evidence: join(hashes),
                why: "A hash names one exact file (a SHA-1 here names one exact certificate). What your list describes is on this machine, at the place shown: downloaded, installed, set to start by itself, running, or trusted as a root certificate, as the record type says.",
                fix: "Treat it as your list's source says to. Before removing anything: note the record (what the file is doing here), look at the TIMELINE part of this report for what happened around its arrival, and keep a copy of this report.",
                attack: "",
                section: "indicators",
                shared: "",
            });
        }
        let others = list(false);
        if !others.is_empty() {
            out.push(Finding {
                id: "HF-IOC-MATCH",
                severity: Severity::High,
                title: "Something on this machine matches your indicator list by name, path, domain, address or text".into(),
                evidence: join(others),
                why: "A name, a folder, a domain or an address from your list appears in what this run read: a file, a program that starts by itself, a running program, a setting, an event. Weaker than a hash (anything can carry the same name), and still the first place to look.",
                fix: "Look at each record named. A file name or path alone is a lead, not proof: check the file's signer and hash (HuntFacts.exe probe sig / hash) against what your list's source describes.",
                attack: "",
                section: "indicators",
                shared: "",
            });
        }
        out
    }

    pub fn lines(&self) -> String {
        let h = &self.hashing;
        let mut out = format!(
            "IOC\tfile={}\tindicators={}\tsha256={}\tsha1={}\tfile_names={}\tpaths={}\tdomains={}\taddresses={}\ttext={}\tmd5_not_compared={}\trecords_compared={}\thashes_in_records={}\tfiles_hashed_for_this={}\tcould_not_read={}\ttoo_large={}\thashing_ran_out_of_time={}\tmatches={}\n",
            cell(&self.file),
            self.indicators.len(),
            self.count(Kind::Sha256),
            self.count(Kind::Sha1),
            self.count(Kind::Name),
            self.count(Kind::Path),
            self.count(Kind::Domain),
            self.count(Kind::Ip),
            self.count(Kind::Text),
            self.not_checked.len(),
            self.records_compared,
            self.hashes_in_records,
            h.files,
            h.could_not_read,
            h.too_large,
            if h.out_of_time { "yes" } else { "no" },
            self.matches.len() + self.more_matches
        );
        for m in &self.matches {
            let i = &self.indicators[m.indicator];
            out.push_str(&format!("IOCMATCH\tkind={}\tindicator={}\tnote={}\tsection={}\trecord={}\tfield={}\tvalue={}\n", i.kind.name(), cell(&i.value), cell(&i.note), m.section, m.record, m.field, cell(&m.value)));
        }
        out
    }

    pub fn to_json(&self) -> Json {
        let h = &self.hashing;
        Json::obj(vec![
            ("file", Json::s(&self.file)),
            ("indicators", Json::Int(self.indicators.len() as i64)),
            ("md5_not_compared", Json::Int(self.not_checked.len() as i64)),
            ("records_compared", Json::Int(self.records_compared as i64)),
            ("hashes_in_records", Json::Int(self.hashes_in_records as i64)),
            ("files_hashed_for_this", Json::Int(h.files as i64)),
            ("could_not_read", Json::Int(h.could_not_read as i64)),
            ("too_large", Json::Int(h.too_large as i64)),
            ("hashing_ran_out_of_time", Json::Bool(h.out_of_time)),
            ("coverage", Json::s(self.coverage())),
            (
                "matches",
                Json::Arr(
                    self.matches
                        .iter()
                        .map(|m| {
                            let i = &self.indicators[m.indicator];
                            Json::obj(vec![("kind", Json::s(i.kind.name())), ("indicator", Json::s(&i.value)), ("note", Json::s(&i.note)), ("section", Json::s(m.section)), ("record", Json::s(m.record)), ("field", Json::s(m.field)), ("value", Json::s(&m.value))])
                        })
                        .collect(),
                ),
            ),
            ("more_matches_not_listed", Json::Int(self.more_matches as i64)),
        ])
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Record, Status};

    const HASH: &str = "70a5dc7f1ceef0ca5d7a085e8a2a3d00eaa0881d1b262f02316d2a819c84187f";

    #[test]
    fn reads_a_list() {
        let text = format!(
            "\u{feff}# from the advisory\n{}\tthe dropper\nD6327AA89ED38C228E4FB2AC63AF3DF180EE7021\nevil-updater.exe # second stage\n\\AppData\\Roaming\\upd\\\nBad.Example.net\n203.0.113.7\nhttps://c2.example.org:8443/gate.php\ntext:Invoke-Something\nname:odd name.bin\n0123456789abcdef0123456789abcdef\n{}\n",
            HASH.to_uppercase(),
            HASH
        );
        let l = parse(&text, "iocs.txt").unwrap();
        let got: Vec<(Kind, &str, &str)> = l.indicators.iter().map(|i| (i.kind, i.value.as_str(), i.note.as_str())).collect();
        assert_eq!(got, [
            (Kind::Sha256, HASH, "the dropper"),
            (Kind::Sha1, "d6327aa89ed38c228e4fb2ac63af3df180ee7021", ""),
            (Kind::Name, "evil-updater.exe", "second stage"),
            (Kind::Path, "\\appdata\\roaming\\upd\\", ""),
            (Kind::Domain, "bad.example.net", ""),
            (Kind::Ip, "203.0.113.7", ""),
            (Kind::Domain, "c2.example.org", ""),
            (Kind::Text, "invoke-something", ""),
            (Kind::Name, "odd name.bin", ""),
        ]);
        // The MD5 is kept apart and said to be not compared; the repeated hash is one indicator.
        assert_eq!(l.not_checked, ["0123456789abcdef0123456789abcdef"]);
        for bad in ["what is this", "text:abc", "sha256:1234", "domain:not a domain", "ab"] {
            let e = parse(bad, "f").unwrap_err();
            assert!(e.starts_with("--ioc: f: line 1: "), "{e}");
        }
        assert!(parse("# nothing\n\n", "f").unwrap_err().contains("no indicator"));
        assert!(parse("0123456789abcdef0123456789abcdef\n", "f").unwrap_err().contains("MD5"));
    }

    #[test]
    fn whole_items_only() {
        assert!(found(Kind::Name, "tool.exe", r"c:\users\ann\downloads\tool.exe"));
        assert!(found(Kind::Name, "tool.exe", r#""c:\x\tool.exe" -quiet"#));
        assert!(!found(Kind::Name, "tool.exe", r"c:\x\mytool.exe") && !found(Kind::Name, "tool.exe", r"c:\x\tool.exe.bak") && !found(Kind::Name, "tool.exe", r"c:\x\tool.exes"));
        // The second occurrence counts when the first does not.
        assert!(found(Kind::Name, "tool.exe", r"c:\x\mytool.exe c:\y\tool.exe"));
        assert!(found(Kind::Domain, "bad.example", "https://cdn.bad.example/x") && found(Kind::Domain, "bad.example", "bad.example"));
        assert!(!found(Kind::Domain, "bad.example", "https://notbad.example/x") && !found(Kind::Domain, "bad.example", "bad.example.org"));
        assert!(found(Kind::Ip, "10.0.0.5", "from 10.0.0.5:445") && !found(Kind::Ip, "10.0.0.5", "10.0.0.50") && !found(Kind::Ip, "10.0.0.5", "110.0.0.5") && !found(Kind::Ip, "10.0.0.5", "10.0.0.5.1"));
        assert!(found(Kind::Path, r"\roaming\upd\", r"c:\users\ann\appdata\roaming\upd\a.dll") && found(Kind::Text, "invoke-x", "iex (invoke-x)"));
        assert!(found(Kind::Sha256, HASH, HASH) && !found(Kind::Sha256, HASH, &format!("a{HASH}")));
    }

    fn section(records: Vec<Record>) -> Vec<SectionOut> {
        vec![SectionOut { name: "downloads", status: Status::Ran, ms: 0, records, errors: vec![] }]
    }

    #[test]
    fn matches_and_says_what_was_compared() {
        let records = vec![
            Record { kind: "DOWNLOAD", fields: vec![("path", Json::s(r"C:\Users\ann\Downloads\Evil-Updater.exe")), ("from", Json::s("https://cdn.bad.example.net/x")), ("sha256", Json::s(HASH))] },
            Record { kind: "AUTORUN", fields: vec![("name", Json::s("Updater")), ("target", Json::s(r"C:\Users\ann\AppData\Roaming\upd\a.exe")), ("exists", Json::s("yes"))] },
            Record { kind: "PROCESS", fields: vec![("pid", Json::Int(7)), ("path", Json::s(r"C:\Users\ann\AppData\Roaming\upd\a.exe")), ("exists", Json::s("yes"))] },
            Record { kind: "PROCESS", fields: vec![("pid", Json::Int(8)), ("path", Json::s(r"C:\Gone\b.exe")), ("exists", Json::s("no"))] },
            Record { kind: "ROOTCERT", fields: vec![("subject", Json::s("Odd CA")), ("sha1", Json::s("d6327aa89ed38c228e4fb2ac63af3df180ee7021"))] },
            Record { kind: "OS", fields: vec![("name", Json::s("Windows 11")), ("nothing", Json::Null)] },
        ];
        let s = section(records);
        // What would be hashed: each existing path once.
        assert_eq!(hash_targets(&s), [("AUTORUN", r"C:\Users\ann\AppData\Roaming\upd\a.exe".to_string())]);
        let other = "a".repeat(64);
        let list = parse(&format!("{HASH}\tdropper\nd6327aa89ed38c228e4fb2ac63af3df180ee7021\nevil-updater.exe\n\\roaming\\upd\\\nbad.example.net\n{other}\tsecond stage\n203.0.113.7\n0123456789abcdef0123456789abcdef\n"), "iocs.txt").unwrap();
        let hashed = vec![Hashed { record: "AUTORUN", path: r"C:\Users\ann\AppData\Roaming\upd\a.exe".into(), sha256: other.to_uppercase() }];
        let o = scan(&list, &s, &hashed, Hashing { wanted: true, files: 1, ..Default::default() });
        let got: Vec<String> = o.matches.iter().map(|m| format!("{} {} {}", o.indicators[m.indicator].kind.name(), m.record, m.field)).collect();
        assert_eq!(got, [
            "sha256 DOWNLOAD sha256",
            "file name DOWNLOAD path",
            "domain DOWNLOAD from",
            "path AUTORUN target",
            "path PROCESS path",
            "sha1 ROOTCERT sha1",
            "sha256 AUTORUN sha256 of the file at",
        ]);
        assert_eq!((o.records_compared, o.hashes_in_records, o.more_matches), (6, 1, 0));
        let f = o.findings();
        assert_eq!(f.iter().map(|x| (x.id, x.severity)).collect::<Vec<_>>(), [("HF-IOC-HASH-MATCH", Severity::Critical), ("HF-IOC-MATCH", Severity::High)]);
        assert!(f[0].evidence.starts_with(&format!("sha256 {HASH} [dropper] in DOWNLOAD sha256: {HASH} | sha1 ")), "{}", f[0].evidence);
        assert!(f[0].evidence.ends_with(r"[second stage] in AUTORUN sha256 of the file at: C:\Users\ann\AppData\Roaming\upd\a.exe"), "{}", f[0].evidence);
        assert_eq!(
            o.coverage(),
            "7 indicator(s) from iocs.txt compared with all 6 records of this report. SHA-256: compared with the 1 hash(es) the report already holds (recent downloads, listed program files) and with 1 file(s) hashed for this: every running program and everything that starts by itself whose file could be named. Other files on the disks were not hashed: this is not a disk sweep. SHA-1: compared with certificate thumbprints only; files are not hashed with SHA-1. 1 MD5 indicator(s) were NOT compared: this tool computes SHA-256 only."
        );
        assert!(o.lines().starts_with("IOC\tfile=iocs.txt\tindicators=7\tsha256=2\tsha1=1\tfile_names=1\tpaths=1\tdomains=1\taddresses=1\ttext=0\tmd5_not_compared=1\trecords_compared=6\thashes_in_records=1\tfiles_hashed_for_this=1\tcould_not_read=0\ttoo_large=0\thashing_ran_out_of_time=no\tmatches=7\nIOCMATCH\tkind=sha256\tindicator="), "{}", o.lines());

        // Nothing matches: no finding, and the outcome still says what was compared.
        let none = scan(&parse("nothing-like-this.exe\n", "f").unwrap(), &s, &[], Hashing::default());
        assert!(none.matches.is_empty() && none.findings().is_empty() && none.coverage().starts_with("1 indicator(s) from f compared with all 6 records"));
    }
}
