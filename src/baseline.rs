//! Compare this run's findings against an earlier one (`--baseline FILE`). Every finding is
//! tagged "new", "unchanged" or "changed"; findings that were in the baseline but not here are
//! listed as "resolved". The baseline is a HuntFacts JSON file from a previous run.

use crate::json::Json;
use crate::model::Finding;
use std::collections::HashMap;
use std::path::Path;

#[derive(Clone, Debug, PartialEq)]
pub enum Delta {
    New,
    Unchanged,
    /// The finding id appeared before but the evidence differs.
    Changed,
}

impl Delta {
    pub fn name(&self) -> &'static str {
        match self {
            Delta::New => "new",
            Delta::Unchanged => "unchanged",
            Delta::Changed => "changed",
        }
    }
}

/// A finding from the baseline file: just the id and its evidence.
#[derive(Clone, Debug)]
struct Prior {
    id: String,
    evidence: String,
}

/// What the baseline file said, and the counts after comparison.
#[derive(Debug)]
pub struct Baseline {
    pub file: String,
    pub host: String,
    pub when: String,
    priors: Vec<Prior>,
}

/// A resolved finding: was in the baseline, not in this run.
#[derive(Clone, Debug)]
pub struct Resolved {
    pub id: String,
    pub title: String,
    pub severity: String,
}

#[derive(Debug)]
pub struct Compared {
    pub baseline: Baseline,
    /// One per finding in the new report, in the same order.
    pub deltas: Vec<Delta>,
    /// Findings that were in the baseline but not in this run.
    pub resolved: Vec<Resolved>,
}

impl Compared {
    pub fn counts(&self) -> (usize, usize, usize) {
        let new = self.deltas.iter().filter(|d| **d == Delta::New).count();
        let changed = self.deltas.iter().filter(|d| **d == Delta::Changed).count();
        let unchanged = self.deltas.iter().filter(|d| **d == Delta::Unchanged).count();
        (new, changed, unchanged)
    }

    pub fn to_json(&self) -> Json {
        let (new, changed, unchanged) = self.counts();
        Json::obj(vec![
            ("file", Json::s(&self.baseline.file)),
            ("host", Json::s(&self.baseline.host)),
            ("when", Json::s(&self.baseline.when)),
            ("baseline_findings", Json::Int(self.baseline.priors.len() as i64)),
            ("new", Json::Int(new as i64)),
            ("changed", Json::Int(changed as i64)),
            ("unchanged", Json::Int(unchanged as i64)),
            ("resolved", Json::Int(self.resolved.len() as i64)),
        ])
    }

    pub fn line(&self) -> String {
        let (new, changed, unchanged) = self.counts();
        format!(
            "BASELINE\t{}\t{}\tnew={}\tchanged={}\tunchanged={}\tresolved={}",
            self.baseline.file, self.baseline.when, new, changed, unchanged, self.resolved.len()
        )
    }
}

/// Read a previous HuntFacts JSON file and extract its findings.
pub fn load(path: &Path) -> Result<Baseline, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("--baseline: {}: {e}", path.display()))?;
    let doc = Json::parse(&text).map_err(|e| format!("--baseline: {}: {e}", path.display()))?;
    let host = doc.get("run").and_then(|r| r.get("host")).and_then(Json::as_str).unwrap_or("").to_string();
    let when = doc.get("run").and_then(|r| r.get("started")).and_then(Json::as_str).unwrap_or("").to_string();
    let findings = doc.get("findings").map(Json::as_arr).unwrap_or(&[]);
    let priors: Vec<Prior> = findings
        .iter()
        .filter_map(|f| {
            let id = f.get("id").and_then(Json::as_str)?.to_string();
            let evidence = f.get("evidence").and_then(Json::as_str).unwrap_or("").to_string();
            Some(Prior { id, evidence })
        })
        .collect();
    Ok(Baseline { file: path.display().to_string(), host, when, priors })
}

/// Compare the new findings against the baseline.
pub fn compare(baseline: Baseline, findings: &[Finding]) -> Compared {
    // Build a map of baseline findings: id -> list of evidence strings.
    let mut prior_map: HashMap<String, Vec<String>> = HashMap::new();
    for p in &baseline.priors {
        prior_map.entry(p.id.clone()).or_default().push(p.evidence.clone());
    }

    let mut deltas = Vec::with_capacity(findings.len());
    // Track which baseline findings are accounted for.
    let mut matched: HashMap<String, Vec<bool>> = HashMap::new();
    for (id, evs) in &prior_map {
        matched.insert(id.clone(), vec![false; evs.len()]);
    }

    for f in findings {
        if let Some(evs) = prior_map.get(f.id) {
            if let Some(i) = evs.iter().position(|e| e == &f.evidence) {
                deltas.push(Delta::Unchanged);
                if let Some(m) = matched.get_mut(f.id) {
                    if let Some(slot) = m.get_mut(i) {
                        *slot = true;
                    }
                }
            } else {
                deltas.push(Delta::Changed);
                // Mark the first unmatched one as consumed.
                if let Some(m) = matched.get_mut(f.id) {
                    if let Some(slot) = m.iter_mut().find(|b| !**b) {
                        *slot = true;
                    }
                }
            }
        } else {
            deltas.push(Delta::New);
        }
    }

    // Resolved: baseline findings not matched by any new finding.
    let mut resolved = Vec::new();
    for p in &baseline.priors {
        let m = matched.get(&p.id).and_then(|v| {
            let idx = baseline.priors.iter().filter(|x| x.id == p.id).position(|x| std::ptr::eq(x, p))?;
            v.get(idx).copied()
        });
        if m == Some(false) {
            // Look up title and severity from the baseline JSON (we stored only id/evidence).
            resolved.push(Resolved { id: p.id.clone(), title: String::new(), severity: String::new() });
        }
    }
    // Deduplicate resolved by id.
    resolved.sort_by(|a, b| a.id.cmp(&b.id));
    resolved.dedup_by(|a, b| a.id == b.id);

    Compared { baseline, deltas, resolved }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    fn finding(id: &'static str, evidence: &str) -> Finding {
        Finding { id, severity: Severity::Medium, title: "t".into(), evidence: evidence.into(), why: "", fix: "", attack: "", section: "s", shared: "" }
    }

    #[test]
    fn compare_findings() {
        let baseline = Baseline {
            file: "old.json".into(),
            host: "PC".into(),
            when: "2026-12-01T00:00:00Z".into(),
            priors: vec![
                Prior { id: "HF-A".into(), evidence: "same".into() },
                Prior { id: "HF-B".into(), evidence: "old evidence".into() },
                Prior { id: "HF-C".into(), evidence: "gone".into() },
            ],
        };
        let new = vec![
            finding("HF-A", "same"),
            finding("HF-B", "new evidence"),
            finding("HF-D", "brand new"),
        ];
        let c = compare(baseline, &new);
        assert_eq!(c.deltas, [Delta::Unchanged, Delta::Changed, Delta::New]);
        assert_eq!(c.resolved.len(), 1);
        assert_eq!(c.resolved[0].id, "HF-C");
        let (n, ch, unch) = c.counts();
        assert_eq!((n, ch, unch), (1, 1, 1));
        let line = c.line();
        assert!(line.contains("new=1") && line.contains("changed=1") && line.contains("resolved=1"), "{line}");
    }

    #[test]
    fn empty_baseline() {
        let baseline = Baseline { file: "e.json".into(), host: "X".into(), when: "".into(), priors: vec![] };
        let new = vec![finding("HF-A", "x")];
        let c = compare(baseline, &new);
        assert_eq!(c.deltas, [Delta::New]);
        assert!(c.resolved.is_empty());
    }
}
