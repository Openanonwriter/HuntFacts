//! An allowlist (`--allow FILE`) of known-good finding ids. Matching findings are suppressed
//! from the report but listed in the run record, so nothing is hidden.
//!
//! Format: one rule per line. A `#` starts a comment. Empty lines are ignored.
//!   HF-FINDING-ID                     suppress every finding with this id
//!   HF-FINDING-ID<TAB>substring       suppress only when the evidence contains the substring
//!   HF-CHECK-NAME-*                   every finding whose id starts so (a * at the end only)
//! Rules that matched nothing in a run are listed in the report, so a mistyped id is seen.
//! The file is meant to be kept beside the tool or in a shared folder, one per fleet or role.

use crate::json::Json;
use crate::model::Finding;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct Rule {
    pub id: String,
    /// When empty, every finding with this id is suppressed.
    pub pattern: String,
}

pub struct Allowlist {
    pub file: String,
    pub rules: Vec<Rule>,
}

/// A finding that was suppressed and why.
#[derive(Clone, Debug)]
pub struct Suppressed {
    pub finding: Finding,
    pub rule: String,
}

impl Suppressed {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("id", Json::s(self.finding.id)),
            ("severity", Json::s(self.finding.severity.name())),
            ("title", Json::s(&self.finding.title)),
            ("evidence", Json::s(&self.finding.evidence)),
            ("rule", Json::s(&self.rule)),
        ])
    }
}

/// Does a rule's id cover a finding's id? Exactly, or by its start when the rule ends in `*`
/// (`HF-HARD-FIREWALL-*`). A lone `HF-*` would switch the whole report off and is refused at load.
fn id_matches(rule: &str, id: &str) -> bool {
    match rule.strip_suffix('*') {
        Some(start) => id.starts_with(start),
        None => rule == id,
    }
}

pub fn load(path: &Path) -> Result<Allowlist, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("--allow: {}: {e}", path.display()))?;
    // A file saved by Notepad may start with a byte-order mark.
    parse(text.trim_start_matches('\u{feff}'), &path.display().to_string())
}

pub fn parse(text: &str, file: &str) -> Result<Allowlist, String> {
    let mut rules = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (id, pattern) = if let Some((a, b)) = line.split_once('\t') {
            (a.trim().to_string(), b.trim().to_string())
        } else {
            (line.to_string(), String::new())
        };
        if !id.starts_with("HF-") {
            return Err(format!("--allow: line {}: '{}' does not look like a finding id (expected HF-...)", n + 1, id));
        }
        if id[..id.len() - usize::from(id.ends_with('*'))].contains('*') {
            return Err(format!("--allow: line {}: '{}': a * is only understood at the end of the id", n + 1, id));
        }
        // "HF-*" and "HF-HARD-*" style rules with no evidence text would hide whole sections.
        if id.ends_with('*') && id.matches('-').count() < 3 && pattern.is_empty() {
            return Err(format!("--allow: line {}: '{}' would suppress a whole section's findings; name the check (HF-HARD-FIREWALL-*) or add the evidence text to match after a tab", n + 1, id));
        }
        rules.push(Rule { id, pattern });
    }
    Ok(Allowlist { file: file.to_string(), rules })
}

fn describe(rule: &Rule) -> String {
    if rule.pattern.is_empty() { rule.id.clone() } else { format!("{}\t{}", rule.id, rule.pattern) }
}

/// What the allowlist did to a run's findings.
#[derive(Default)]
pub struct Applied {
    pub kept: Vec<Finding>,
    pub suppressed: Vec<Suppressed>,
    /// Rules that matched nothing: a mistyped id, or something that is no longer there.
    pub unused: Vec<String>,
    /// Rules whose text matched some of a finding's items and not all of them. The finding stays.
    pub partial: Vec<String>,
}

/// Remove the findings the allowlist covers.
///
/// A rule with no text covers every finding of its id. A rule with text covers a finding only
/// when EVERY thing the finding saw contains the text of some rule for that id. A finding lists
/// several things (three unsigned programs, four detections); a rule written for one of them
/// must not hide the others, least of all one that turns up next month.
pub fn apply(allowlist: &Allowlist, findings: Vec<Finding>) -> Applied {
    let mut out = Applied::default();
    let n = allowlist.rules.len();
    let (mut used, mut partial) = (vec![false; n], vec![false; n]);
    for f in findings {
        let for_id: Vec<usize> = (0..n).filter(|&i| id_matches(&allowlist.rules[i].id, f.id)).collect();
        if let Some(&i) = for_id.iter().find(|&&i| allowlist.rules[i].pattern.is_empty()) {
            used[i] = true;
            out.suppressed.push(Suppressed { finding: f, rule: describe(&allowlist.rules[i]) });
            continue;
        }
        let items = crate::human::evidence_items(&f);
        let hits: Vec<Option<usize>> = items.iter().map(|item| for_id.iter().copied().find(|&i| item.contains(&allowlist.rules[i].pattern))).collect();
        if !hits.is_empty() && hits.iter().all(Option::is_some) {
            let mut rules: Vec<usize> = hits.iter().flatten().copied().collect();
            rules.sort_unstable();
            rules.dedup();
            for &i in &rules {
                used[i] = true;
            }
            out.suppressed.push(Suppressed { finding: f, rule: rules.iter().map(|&i| describe(&allowlist.rules[i])).collect::<Vec<_>>().join(" + ") });
        } else {
            for i in hits.into_iter().flatten() {
                partial[i] = true;
            }
            out.kept.push(f);
        }
    }
    for (i, r) in allowlist.rules.iter().enumerate() {
        if used[i] {
            continue;
        }
        if partial[i] { &mut out.partial } else { &mut out.unused }.push(describe(r));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    fn finding(id: &'static str, evidence: &str) -> Finding {
        Finding { id, severity: Severity::Medium, title: "t".into(), evidence: evidence.into(), why: "", fix: "", attack: "", section: "s", shared: "" }
    }

    fn ids(v: &[Finding]) -> Vec<(&'static str, &str)> {
        v.iter().map(|f| (f.id, f.evidence.as_str())).collect()
    }

    #[test]
    fn suppresses_by_id() {
        let al = parse("HF-A\nHF-TYPO\n", "test").unwrap();
        let a = apply(&al, vec![finding("HF-A", "x"), finding("HF-A", "y"), finding("HF-B", "z")]);
        assert_eq!(ids(&a.kept), [("HF-B", "z")]);
        assert_eq!(a.suppressed.len(), 2);
        assert_eq!(a.suppressed[0].rule, "HF-A");
        // The rule that matched nothing is handed back to be reported.
        assert_eq!((a.unused, a.partial), (vec!["HF-TYPO".to_string()], vec![]));
    }

    #[test]
    fn suppresses_by_pattern() {
        let al = parse("HF-A\tknown-good\n", "test").unwrap();
        let a = apply(&al, vec![finding("HF-A", "known-good thing"), finding("HF-A", "unknown thing")]);
        assert_eq!(ids(&a.kept), [("HF-A", "unknown thing")]);
        assert_eq!(a.suppressed.len(), 1);
        assert!(a.suppressed[0].rule.contains("known-good") && a.unused.is_empty() && a.partial.is_empty());
    }

    /// A rule for one thing a finding saw must not hide the other things in the same finding.
    #[test]
    fn a_rule_for_one_item_does_not_hide_the_others() {
        let al = parse("HF-DET\told-tool.exe\nHF-DET\tother-tool.exe\n", "test").unwrap();
        // Everything seen is covered, by two rules between them: suppressed.
        let a = apply(&al, vec![finding("HF-DET", r"Trojan in C:\x\old-tool.exe (2 events) | Trojan in C:\y\other-tool.exe (1 event)")]);
        assert!(a.kept.is_empty() && a.unused.is_empty() && a.partial.is_empty());
        assert_eq!(a.suppressed[0].rule, "HF-DET\told-tool.exe + HF-DET\tother-tool.exe");
        // Something new beside the known one: the finding stays whole, and the report says the rule covered only part.
        let a = apply(&al, vec![finding("HF-DET", r"Trojan in C:\x\old-tool.exe (2 events) | Trojan in C:\Users\ann\new-thing.exe (1 event)")]);
        assert_eq!(a.kept.len(), 1);
        assert!(a.suppressed.is_empty());
        assert_eq!((a.partial, a.unused), (vec!["HF-DET\told-tool.exe".to_string()], vec!["HF-DET\tother-tool.exe".to_string()]));
        // "and 3 more" is something the rule cannot vouch for either.
        let a = apply(&al, vec![finding("HF-DET", r"C:\x\old-tool.exe | and 3 more (PROCESS lines in the report)")]);
        assert_eq!(a.kept.len(), 1);
    }

    #[test]
    fn a_star_at_the_end_covers_a_family() {
        let al = parse("HF-HARD-FIREWALL-*\nHF-EVT-*\tagent.exe\n", "t").unwrap();
        let a = apply(&al, vec![finding("HF-HARD-FIREWALL-OFF", "a"), finding("HF-HARD-FIREWALL-STALE-RULES", "b"), finding("HF-HARD-UAC-OFF", "c"), finding("HF-EVT-X", "saw agent.exe"), finding("HF-EVT-X", "saw other.exe")]);
        assert_eq!(ids(&a.kept), [("HF-HARD-UAC-OFF", "c"), ("HF-EVT-X", "saw other.exe")]);
        assert_eq!((a.suppressed.len(), a.unused.len()), (3, 0));
        // Rules that would switch off a section or the whole report are refused, and so is a * in the middle.
        for bad in ["HF-*", "HF-HARD-*", "HF-*-OFF", "HF-HARD-*-OFF"] {
            assert!(parse(bad, "t").is_err(), "{bad}");
        }
    }

    #[test]
    fn load_format() {
        let dir = std::env::temp_dir().join(format!("hf-allow-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("allow.txt");
        std::fs::write(&f, "\u{feff}# a comment\nHF-A\nHF-B\tsome pattern\n\n").unwrap();
        let al = load(&f).unwrap();
        assert_eq!(al.rules.len(), 2);
        assert_eq!((al.rules[0].id.as_str(), al.rules[0].pattern.as_str()), ("HF-A", ""));
        assert_eq!((al.rules[1].id.as_str(), al.rules[1].pattern.as_str()), ("HF-B", "some pattern"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_bad_id() {
        let dir = std::env::temp_dir().join(format!("hf-allow-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("bad.txt");
        std::fs::write(&f, "not-a-finding-id\n").unwrap();
        assert!(load(&f).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
