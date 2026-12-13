//! The report as a person reads it: what is wrong, worst first, each with what was seen, why it
//! matters, how to check it by hand and how to fix it. Nothing here needs an assistant to
//! explain it; the tab-separated lines and the JSON hold the same facts for programs.

use crate::model::{cell, Report, Severity, Status};

const WIDTH: usize = 110;

/// `label` then the text, wrapped, with later lines lined up under the first.
pub(crate) fn block(out: &mut String, indent: usize, label: &str, text: &str) {
    let pad = indent + label.len();
    let mut line = format!("{}{label}", " ".repeat(indent));
    let mut empty = true;
    for word in text.split_whitespace() {
        if !empty && line.chars().count() + 1 + word.chars().count() > WIDTH {
            out.push_str(line.trim_end());
            out.push('\n');
            line = " ".repeat(pad);
            empty = true;
        }
        if !empty {
            line.push(' ');
        }
        line.push_str(word);
        empty = false;
    }
    out.push_str(line.trim_end());
    out.push('\n');
}

/// The separate things a finding saw. Findings join them with "; " or with " | "; a "; " inside
/// brackets belongs to one item.
fn items(evidence: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut depth = 0i32;
    let chars: Vec<char> = evidence.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            ';' if depth <= 0 && chars.get(i + 1) == Some(&' ') => {
                out.push(String::new());
                i += 2;
                continue;
            }
            _ => {}
        }
        out.last_mut().unwrap().push(chars[i]);
        i += 1;
    }
    if out.len() == 1 {
        return evidence.split(" | ").map(str::to_string).collect();
    }
    out
}

/// The separate things one finding saw, as the report lists them and as the allowlist weighs them.
pub(crate) fn evidence_items(f: &crate::model::Finding) -> Vec<String> {
    if f.id.starts_with("HF-EVT-") && f.evidence.contains(" | ") {
        // The event findings list one thing per " | "; a "; " inside one belongs to it.
        f.evidence.split(" | ").map(str::to_string).collect()
    } else if f.id.contains("FIREWALL") && !f.id.starts_with("HF-EVT-") {
        // A firewall rule's line is "name | profiles | program": fields, not separate things.
        f.evidence.split("; ").map(str::to_string).collect()
    } else if f.id.starts_with("HF-IOC") {
        // An indicator match quotes what it matched in, which may itself hold "; ": its items are apart by " | " only.
        f.evidence.split(" | ").map(str::to_string).collect()
    } else {
        items(&f.evidence)
    }
}

fn heading(out: &mut String, title: &str) {
    out.push_str(&format!("\n{title}\n{}\n", "=".repeat(title.chars().count())));
}

pub fn report(r: &Report) -> String {
    let run = &r.run;
    let mut out = String::new();
    out.push_str(&format!("HuntFacts {} report for {}\n", run.tool_version, cell(&run.host)));
    out.push_str(&format!("Run {} as {}", run.started, cell(&run.user)));
    out.push_str(match run.elevated {
        Some(true) => " (elevated)\n",
        Some(false) => " (NOT elevated: some things could not be read, see WHAT RAN)\n",
        None => "\n",
    });
    let score = crate::score::compute(r);
    block(&mut out, 0, "", &r.verdict());
    block(&mut out, 0, "", &format!("Risk: {}. Score {} of 100 (100 is best): {}.", score.risk.to_uppercase(), score.value, score.basis));
    if let Some(ref c) = r.compared {
        let (new, changed, unchanged) = c.counts();
        block(&mut out, 0, "", &format!("Compared with {}: {} new, {} changed, {} unchanged, {} resolved", c.baseline.file, new, changed, unchanged, c.resolved.len()));
        if !c.baseline.host.is_empty() && !c.baseline.host.eq_ignore_ascii_case(&run.host) {
            block(&mut out, 0, "", &format!("WARNING: that baseline is from another machine ({}). New and resolved then mean different from that machine, not changed on this one.", cell(&c.baseline.host)));
        }
    }
    if !r.suppressed.is_empty() {
        block(&mut out, 0, "", &format!("{} finding(s) suppressed by the allowlist and not counted above (listed under SUPPRESSED)", r.suppressed.len()));
    }

    // One screen: what to read first.
    out.push_str("\nAT A GLANCE\n");
    let ways = crate::escalate::lines(r.sections.iter().flat_map(|s| s.records.iter()));
    block(&mut out, 2, "Ways up:   ", ways.lines().next().unwrap_or("").trim_start_matches("WAYSUP\t"));
    let worst: Vec<String> = r.findings.iter().filter(|f| f.severity >= Severity::Medium).take(5).map(|f| format!("[{}] {}", f.severity.name(), cell(&f.title))).collect();
    if worst.is_empty() {
        block(&mut out, 2, "Worst:     ", "nothing at Medium or above");
    }
    for (i, w) in worst.iter().enumerate() {
        block(&mut out, 2, if i == 0 { "Worst:     " } else { "           " }, w);
    }
    let partial: Vec<&str> = r.sections.iter().filter(|s| s.status != Status::Ran || !s.errors.is_empty()).map(|s| s.name).collect();
    block(&mut out, 2, "Coverage:  ", &if partial.is_empty() { format!("all {} sections ran in full", r.sections.len()) } else { format!("{} of {} sections ran in full; incomplete: {} (see WHAT RAN)", r.sections.len() - partial.len(), r.sections.len(), partial.join(", ")) });

    if let Some(ref i) = r.ioc {
        let n = i.matches.len() + i.more_matches;
        block(&mut out, 2, "Indicators: ", &if n == 0 { format!("none of your {} indicator(s) matched what was compared (see YOUR INDICATORS for what that covers)", i.indicators.len()) } else { format!("{n} MATCH(ES) with your indicator list: the HF-IOC findings in part 2") });
    }

    heading(&mut out, "1. WAYS UP: how an account on this machine can become a more powerful one");
    block(&mut out, 0, "", "Fix these first. Each one says who can do it, what they become, where it is, how to check it yourself and how to close it.");
    out.push_str(&crate::escalate::human(r.sections.iter().flat_map(|s| s.records.iter())));

    heading(&mut out, "2. FINDINGS: everything that is wrong or worth a look, worst first");
    if r.findings.is_empty() {
        out.push_str("  None.\n");
    }
    let mut last: Option<Severity> = None;
    for (n, f) in r.findings.iter().enumerate() {
        if last != Some(f.severity) {
            let count = r.findings.iter().filter(|x| x.severity == f.severity).count();
            out.push_str(&format!("\n  {} ({count})\n", f.severity.name().to_uppercase()));
            last = Some(f.severity);
        }
        out.push('\n');
        block(&mut out, 2, &format!("{:>2}. ", n + 1), &cell(&f.title));
        // One line per thing seen.
        let seen = evidence_items(f);
        for (i, item) in seen.iter().enumerate() {
            block(&mut out, 8, if i == 0 { "Seen:  " } else { "       " }, &cell(item));
        }
        block(&mut out, 8, "Why:   ", f.why);
        block(&mut out, 8, "Fix:   ", f.fix);
        let attack = if f.attack.is_empty() { String::new() } else { format!(", MITRE ATT&CK {}", f.attack) };
        block(&mut out, 8, "Id:    ", &format!("{}{attack}", f.id));
    }

    // The parts after the findings are numbered as they come: some are only there when asked for.
    let mut part = 2;
    let mut next = |out: &mut String, title: &str| {
        part += 1;
        heading(out, &format!("{part}. {title}"));
    };

    if let Some(ref i) = r.ioc {
        next(&mut out, "YOUR INDICATORS against this machine");
        if i.matches.is_empty() {
            block(&mut out, 2, "", "NO MATCH. That is an answer about what was compared, not about the whole machine:");
        } else {
            block(&mut out, 2, "", &format!("{} MATCH(ES): see the finding(s) HF-IOC-HASH-MATCH and HF-IOC-MATCH in part 2, and the IOCMATCH lines in the files.", i.matches.len() + i.more_matches));
        }
        block(&mut out, 2, "Compared: ", &i.coverage());
    }

    next(&mut out, "TIMELINE: what happened when, newest first (times are UTC)");
    let timeline = crate::timeline::build(r.sections.iter().flat_map(|s| s.records.iter()));
    if timeline.is_empty() {
        block(&mut out, 2, "", "Nothing with a time on it was read. The events, downloads and identity sections supply this part; see WHAT RAN for which of them ran.");
    } else {
        block(&mut out, 2, "", "Events from the logs, files that arrived, programs that were deleted and open sign-in sessions, on one clock. Read it from the bottom up for the order things happened in. It holds only what the sections that ran could read: a log that was cleared or not readable leaves a gap, not a quiet hour.");
    }
    const SHOWN: usize = 150;
    let mut day = "";
    for e in timeline.iter().take(SHOWN) {
        if &e.time[..10] != day {
            day = &e.time[..10];
            out.push_str(&format!("\n  {day}\n"));
        }
        let repeat = e.repeat();
        let mut text = cell(&e.what);
        if !e.detail.is_empty() {
            text.push_str(&format!(": {}", cell(&e.detail)));
        }
        if !repeat.is_empty() {
            text.push_str(&format!(" [{repeat}]"));
        }
        block(&mut out, 4, &format!("{}  ", &e.time[11..19]), &text);
    }
    if timeline.len() > SHOWN {
        out.push('\n');
        block(&mut out, 2, "", &format!("and {} earlier entries: every one is a TIMELINE line in the text file and in the JSON.", timeline.len() - SHOWN));
    }

    next(&mut out, "ATTACK TECHNIQUES the findings point at (MITRE ATT&CK)");
    let rows = crate::attack::summary(&r.findings);
    if rows.is_empty() {
        block(&mut out, 2, "", "None: no finding above names a technique.");
    } else {
        block(&mut out, 2, "", "Each line is a method attackers use that this machine is open to or shows signs of, with the findings that say so, the worst first. Use the ids to find the matching detections in your own tooling.");
        out.push('\n');
    }
    for row in &rows {
        block(&mut out, 2, &format!("{:<10} ", row.id), &format!("{} [{}]: {}", if row.name.is_empty() { "(name not in this build's table)" } else { row.name }, row.worst.name(), row.findings.join(", ")));
    }

    next(&mut out, "CHECKED AND IN ORDER");
    let ok: Vec<&crate::model::Record> = r.sections.iter().flat_map(|s| s.records.iter()).filter(|x| x.kind == "OK").collect();
    if ok.is_empty() {
        block(&mut out, 2, "", "Nothing is listed here by the sections that ran. Only some checks say so when they pass; for the rest, no finding above is the answer.");
    }
    for x in ok {
        let get = |name: &str| x.fields.iter().find(|(k, _)| *k == name).map(|(_, v)| cell(&v.text())).unwrap_or_default();
        block(&mut out, 2, &format!("{}: ", get("what")), &get("seen"));
    }

    next(&mut out, "WHAT RAN");
    for s in &r.sections {
        let status = match &s.status {
            Status::Ran if s.errors.is_empty() => "ran in full".to_string(),
            Status::Ran => format!("ran, {} thing(s) could not be read", s.errors.len()),
            Status::OutOfTime => "stopped by the time budget; what it has is reported".to_string(),
            Status::Skipped(why) => format!("not run: {}", cell(why)),
        };
        let time = if s.ms >= 1000 { format!(" ({:.1} s)", s.ms as f64 / 1000.0) } else if s.ms > 0 { format!(" ({} ms)", s.ms) } else { String::new() };
        out.push_str(&format!("  {:<12} {status}{time}\n", s.name));
        for e in &s.errors {
            block(&mut out, 15, "- ", &cell(e));
        }
    }
    out.push_str(&format!("  Total: {} section(s), {} ms\n", r.sections.len(), r.run.ms));
    if let Some(ref c) = r.compared {
        if !c.resolved.is_empty() {
            next(&mut out, "RESOLVED since the baseline");
            block(&mut out, 2, "", &format!("These findings were in {} and are gone now:", c.baseline.file));
            for (i, res) in c.resolved.iter().enumerate() {
                block(&mut out, 2, &format!("{:>2}. ", i + 1), &res.id);
            }
        }
    }
    if !r.suppressed.is_empty() || !r.allow_unused.is_empty() || !r.allow_partial.is_empty() {
        next(&mut out, "SUPPRESSED by the allowlist");
        if !r.suppressed.is_empty() {
            block(&mut out, 2, "", "These findings matched a rule and were left out of the report above and out of the score. They are listed here so the allowlist cannot hide a problem silently.");
        }
        for s in &r.suppressed {
            block(&mut out, 2, "- ", &format!("[{}] {} (rule: {})", s.finding.severity.name(), cell(&s.finding.title), cell(&s.rule)));
        }
        if !r.allow_partial.is_empty() {
            block(&mut out, 2, "", "Rules that covered only PART of a finding. The finding is kept whole in part 2, because it also shows things no rule covers; look at those:");
            for rule in &r.allow_partial {
                block(&mut out, 2, "- ", &cell(rule));
            }
        }
        if !r.allow_unused.is_empty() {
            block(&mut out, 2, "", "Rules that matched NOTHING in this run (a mistyped id, or something that is no longer there; either way the rule can go):");
            for rule in &r.allow_unused {
                block(&mut out, 2, "- ", &cell(rule));
            }
        }
    }
    // Security team notes: what this program is, its hash, and why AV may flag it.
    next(&mut out, "ABOUT THIS TOOL");
    block(&mut out, 2, "Name:    ", &format!("HuntFacts {}", run.tool_version));
    if let Some(ref h) = run.tool_sha256 {
        block(&mut out, 2, "SHA-256: ", h);
    }
    block(&mut out, 2, "What it does: ", "reads Windows settings, permissions, services, registry, event logs and running programs. It does not change or delete anything; the only files it writes are this report's two.");
    block(&mut out, 2, "Why antivirus may flag it: ", "it reads the same things an attacker's tool would (service permissions, tokens, credentials store, event logs). Some antivirus products flag any program that reads these areas, regardless of whether it changes them. If your antivirus quarantines it, compare the SHA-256 above with the value published with the release, then add an exclusion for that hash.");

    block(&mut out, 0, "", "A check that is not listed above was not made: this report does not say the machine is clean, only what these checks saw.");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Finding, RunRecord, SectionOut};

    #[test]
    fn reads_top_to_bottom() {
        let ctx = crate::escalate::Context::default();
        let step = crate::escalate::Step { who: vec!["BUILTIN\\Users (S-1-5-32-545)".into()], becomes: "SYSTEM".into(), via: "the program file can be replaced", object: r"service Upd: C:\Upd\u.exe".into(), when: "when the service next starts" };
        let r = Report {
            run: RunRecord { host: "PC1".into(), user: "PC1\\ann".into(), elevated: Some(false), ..Default::default() },
            sections: vec![SectionOut { name: "persistence", status: Status::Ran, ms: 1, records: vec![crate::escalate::record(&step, &ctx)], errors: vec!["3 task files could not be read".into()] }],
            findings: vec![Finding { id: "HF-X", severity: Severity::High, title: "A service program can be changed".into(), evidence: "service Upd | service Two".into(), why: "Why text.", fix: "Fix text.", attack: "T1574.010", section: "persistence", shared: "" }],
            ..Default::default()
        };
        let t = report(&r);
        for part in [
            "report for PC1\n",
            "as PC1\\ann (NOT elevated",
            "AT A GLANCE\n  Ways up:   1 found: 1 open to any user, 0 to a named account, 0 that only skip an administrator's elevation\n             prompt\n",
            "  Worst:     [High] A service program can be changed\n  Coverage:  0 of 1 sections ran in full; incomplete: persistence (see WHAT RAN)\n",
            "1. WAYS UP",
            "   1. Any user can become SYSTEM\n",
            "2. FINDINGS",
            "  HIGH (1)\n\n   1. A service program can be changed\n        Seen:  service Upd\n               service Two\n        Why:   Why text.\n        Fix:   Fix text.\n        Id:    HF-X, MITRE ATT&CK T1574.010\n",
            "  persistence  ran, 1 thing(s) could not be read (1 ms)\n               - 3 task files could not be read\n",
        ] {
            assert!(t.contains(part), "missing {part:?} in:\n{t}");
        }
        assert_eq!(items("a.sys (stopped; CPUID); b.sys (running; X)"), ["a.sys (stopped; CPUID)", "b.sys (running; X)"]);
        assert_eq!(items(r"{a} | Public | C:\x.exe"), ["{a}", "Public", r"C:\x.exe"]);
        // Long text wraps under its label.
        let mut out = String::new();
        block(&mut out, 2, "Why: ", &"word ".repeat(40));
        assert!(out.lines().count() == 2 && out.lines().all(|l| l.chars().count() <= WIDTH) && out.lines().nth(1).unwrap().starts_with("       word"), "{out}");
    }
}
