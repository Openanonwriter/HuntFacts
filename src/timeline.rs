//! What happened when: every dated fact the sections wrote, in one list, newest first.
//!
//! The findings say what is wrong. A defender looking at a machine also needs the order of
//! things: a program arrived, Defender flagged it, somebody switched protection off, a service
//! was installed. Those facts sit in four different sections of the report; this puts them on one
//! clock. Nothing is read from the machine here: it is built from the records.

use crate::json::Json;
use crate::model::Record;

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// UTC, to the second: `2026-12-09T05:35:05Z`. The newest when `times` is more than one.
    pub time: String,
    pub what: String,
    pub detail: String,
    /// The record type the fact came from, to find it in the files.
    pub source: &'static str,
    /// How many times in a row the same thing happened.
    pub times: usize,
    /// The oldest of them when `times` is more than one.
    pub first: String,
}

fn text(r: &Record, name: &str) -> String {
    match r.fields.iter().find(|(k, _)| *k == name).map(|(_, v)| v) {
        None | Some(Json::Null) => String::new(),
        Some(v) => v.text(),
    }
}

fn entry(time: &str, what: String, detail: String, source: &'static str) -> Option<Entry> {
    let time = crate::clock::to_second(time)?;
    Some(Entry { first: time.clone(), time, what, detail, source, times: 1 })
}

/// Every dated fact in the records, newest first. The same thing several times in a row is one
/// entry that says how often and since when.
pub fn build<'a>(records: impl Iterator<Item = &'a Record>) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    for r in records {
        let e = match r.kind {
            "EVENT" => {
                // What it is and the sentence for it come from the events section; the named
                // values stand in where there is no sentence.
                let what = Some(text(r, "what")).filter(|w| !w.is_empty()).unwrap_or_else(|| format!("Event {}", text(r, "id")));
                let detail = Some(text(r, "summary")).filter(|s| !s.is_empty()).unwrap_or_else(|| text(r, "detail").split("; ").filter(|p| !p.starts_with("Times=") && !p.starts_with("First=")).collect::<Vec<_>>().join("; "));
                entry(&text(r, "time"), what, detail, "EVENT").map(|mut e| {
                    // A record that already stands for several of the same thing.
                    e.times = text(r, "times").parse().unwrap_or(1).max(1);
                    if let Some(first) = crate::clock::to_second(&text(r, "first")) {
                        e.first = first;
                    }
                    e
                })
            }
            "DOWNLOAD" => {
                // Only what is known: a script has no signature, a file with no download mark no source.
                let known = |name: &str| Some(text(r, name)).filter(|v| !v.is_empty() && v != "-");
                let mut parts: Vec<String> = known("kind").into_iter().collect();
                parts.extend(known("signature"));
                parts.extend(known("signer").map(|s| format!("signer {s}")));
                parts.extend(known("from").map(|s| format!("from {s}")));
                let detail = if parts.is_empty() { text(r, "path") } else { format!("{} ({})", text(r, "path"), parts.join("; ")) };
                entry(&text(r, "when"), "A file arrived".into(), detail, "DOWNLOAD")
            }
            "DELETED" => entry(&text(r, "deleted"), "A program or script was deleted (it is in a Recycle Bin)".into(), format!("{} ({}; recycle bin of {})", text(r, "path"), text(r, "kind"), text(r, "recycle_bin_of")), "DELETED"),
            "LOGON" => entry(&text(r, "since"), "A sign-in session began that is still open".into(), format!("{} ({}; {})", text(r, "user"), text(r, "kind"), text(r, "package")), "LOGON"),
            _ => None,
        };
        out.extend(e);
    }
    // Newest first; the same second sorts by what happened so the order is the same on every run.
    out.sort_by(|a, b| b.time.cmp(&a.time).then(a.what.cmp(&b.what)).then(a.detail.cmp(&b.detail)));
    let mut merged: Vec<Entry> = Vec::new();
    for e in out {
        match merged.last_mut() {
            Some(last) if last.what == e.what && last.detail == e.detail && last.source == e.source => {
                last.times += e.times;
                last.first = e.first;
            }
            _ => merged.push(e),
        }
    }
    merged
}

impl Entry {
    /// "3 times, first 2026-12-09T05:32:00Z" for a repeated entry, else nothing.
    pub fn repeat(&self) -> String {
        if self.times > 1 { format!("{} times, first {}", self.times, self.first) } else { String::new() }
    }

    pub fn line(&self) -> String {
        let c = crate::model::cell;
        format!("TIMELINE\ttime={}\twhat={}\tdetail={}\tsource={}\ttimes={}\tfirst={}", self.time, c(&self.what), c(&self.detail), self.source, self.times, self.first)
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![("time", Json::s(&self.time)), ("what", Json::s(&self.what)), ("detail", Json::s(&self.detail)), ("source", Json::s(self.source)), ("times", Json::Int(self.times as i64)), ("first", Json::s(&self.first))])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The EVENT record the events section writes for one event: the real path, not a copy of it.
    fn event(log: &'static str, id: u32, time: &str, data: &[(&str, &str)]) -> Record {
        let e = crate::events::Event { log, id, time: time.into(), data: data.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() };
        crate::sections::events::records(&crate::events::Facts { events: vec![e], ..Default::default() }).remove(1)
    }

    #[test]
    fn one_clock() {
        let d = crate::events::LOG_DEFENDER;
        let upd = [("ServiceName", "Upd"), ("ImagePath", r"C:\Users\ann\Downloads\tool.exe")];
        let records = vec![
            Record { kind: "DOWNLOAD", fields: vec![("path", Json::s(r"C:\Users\ann\Downloads\tool.exe")), ("kind", Json::s("program")), ("when", Json::s("2026-12-09T05:30:00Z")), ("from", Json::s("https://example.test/tool.exe")), ("signature", Json::s("unsigned")), ("signer", Json::Null)] },
            event(d, 1116, "2026-12-09T05:35:05.3921685Z", &[("Threat Name", "Trojan:Win32/X"), ("Path", r"file:_C:\Users\ann\Downloads\tool.exe; process:_pid:7208,ProcessStart:134415754135235556")]),
            event(d, 5007, "2026-12-09T05:35:06.1Z", &[("New Value", r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\TemporaryPaths\C:\Users\ann\Downloads\tool.exe = 0x1")]),
            event(d, 5007, "2026-12-09T05:36:00.5Z", &[("New Value", r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Users\ann\Downloads = 0x0")]),
            event(d, 5007, "2026-12-09T05:38:29Z", &[("Old Value", r"HKLM\SOFTWARE\Microsoft\Windows Defender\SpyNet\SubmitSamplesConsent = 0x1"), ("New Value", r"HKLM\SOFTWARE\Microsoft\Windows Defender\SpyNet\SubmitSamplesConsent = 0x0")]),
            event(d, 5001, "2026-12-09T05:38:35.0000000Z", &[]),
            event("System", 7045, "2026-12-09T05:40:00Z", &upd),
            event("System", 7045, "2026-12-09T05:41:00Z", &upd),
            event("System", 7045, "2026-12-09T05:42:00Z", &upd),
            // The same number from a writer this tool does not name is not given another's words.
            event("Application", 7045, "2026-12-09T05:43:00Z", &[]),
            event("Security", 4624, "2026-12-09T05:44:00Z", &[("TargetUserName", "ann"), ("TargetDomainName", "PC"), ("LogonType", "10"), ("IpAddress", "10.1.2.3")]),
            // One record that stands for twelve of the same thing.
            event(crate::events::LOG_CODE_INTEGRITY, 3033, "2026-12-09T05:45:00Z", &[("FileNameBuffer", r"C:\Program Files\Bonjour\mdnsNSP.dll"), ("ProcessNameBuffer", r"C:\Windows\System32\svchost.exe"), ("Times", "12"), ("First", "2026-12-01T01:00:00.5Z")]),
            Record { kind: "DELETED", fields: vec![("path", Json::s(r"C:\Users\ann\Downloads\tool.exe")), ("kind", Json::s("program")), ("deleted", Json::s("2026-12-09T05:50:00Z")), ("recycle_bin_of", Json::s(r"PC\ann (S-1-5-21-1-2-3-1001)"))] },
            // No time, or not a time: left out rather than sorted to an end.
            event("Security", 1102, "", &[]),
            Record { kind: "LOGON", fields: vec![("user", Json::s(r"PC\ann")), ("kind", Json::s("network")), ("since", Json::s("-")), ("package", Json::s("NTLM"))] },
            Record { kind: "OS", fields: vec![("name", Json::s("Windows"))] },
        ];
        let t = build(records.iter());
        let got: Vec<String> = t.iter().map(|e| format!("{} {}{}", &e.time[11..19], e.what, if e.times > 1 { format!(" [{}]", e.repeat()) } else { String::new() })).collect();
        assert_eq!(got, [
            "05:50:00 A program or script was deleted (it is in a Recycle Bin)",
            "05:45:00 Windows refused to load a file into a protected process [12 times, first 2026-12-01T01:00:00Z]",
            "05:44:00 A sign-in over Remote Desktop",
            "05:43:00 Event 7045",
            "05:42:00 A service was installed [3 times, first 2026-12-09T05:40:00Z]",
            "05:38:35 Defender's real-time protection was switched OFF",
            "05:38:29 A Defender protection setting was changed",
            "05:36:00 A Defender exclusion was ADDED or changed",
            "05:35:06 Defender set a file aside while cleaning up (its own temporary exclusion)",
            "05:35:05 Defender found a threat",
            "05:30:00 A file arrived",
        ]);
        // The sentence where there is one, the named values where there is none.
        assert_eq!(t[2].detail, r"PC\ann from 10.1.2.3");
        assert_eq!(t[6].detail, "automatic sample submission (SubmitSamplesConsent): 0x1 -> 0x0");
        assert_eq!(t[9].detail, r"Trojan:Win32/X in C:\Users\ann\Downloads\tool.exe");
        assert_eq!(t[10].detail, r"C:\Users\ann\Downloads\tool.exe (program; unsigned; from https://example.test/tool.exe)");
        assert_eq!(t[0].detail, r"C:\Users\ann\Downloads\tool.exe (program; recycle bin of PC\ann (S-1-5-21-1-2-3-1001))");
        assert_eq!(t[4].line(), "TIMELINE\ttime=2026-12-09T05:42:00Z\twhat=A service was installed\tdetail=ServiceName=Upd; ImagePath=C:\\Users\\ann\\Downloads\\tool.exe\tsource=EVENT\ttimes=3\tfirst=2026-12-09T05:40:00Z");
        // A script with no signature and no source: no empty brackets.
        let script = Record { kind: "DOWNLOAD", fields: vec![("path", Json::s(r"C:\Temp\a.py")), ("kind", Json::s("script")), ("when", Json::s("2026-12-09T05:30:00Z")), ("from", Json::Null), ("signature", Json::s(""))] };
        assert_eq!(build(std::iter::once(&script))[0].detail, r"C:\Temp\a.py (script)");
        assert!(build(std::iter::empty()).is_empty());
    }
}
