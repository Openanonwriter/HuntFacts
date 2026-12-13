//! A risk score from 0 (worst) to 100 (nothing found), and a risk word that feeds rcalink's
//! `assess_box`. The number is for sorting machines; the word and the line under it are what a
//! person reads first.
//!
//! The first version subtracted a weight per finding from 100. On the first real PC that gave
//! 0/100 "critical" for a machine with no Critical and no High finding: thirty small things
//! added up to the worst possible mark, and every busy machine would have looked the same. So
//! the word now comes from the worst finding alone, and the count only moves the number inside
//! that word's band. docs/HELP.md has the table.

use crate::json::Json;
use crate::model::{Record, Report, Severity, Status};

/// The band a worst finding of this severity puts the machine in: (lowest, highest, word).
pub fn band(worst: Option<Severity>) -> (i32, i32, &'static str) {
    match worst {
        Some(Severity::Critical) => (0, 19, "critical"),
        Some(Severity::High) => (20, 49, "high"),
        Some(Severity::Medium) => (50, 74, "elevated"),
        Some(Severity::Low) => (75, 89, "moderate"),
        Some(Severity::Info) | None => (90, 100, "low"),
    }
}

/// Ways up by how far down they start: (any user, a named account, administrators only, nobody at present).
fn way_up_counts<'a>(records: impl Iterator<Item = &'a Record>) -> (usize, usize, usize, usize) {
    let mut n = (0, 0, 0, 0);
    for r in records.filter(|r| r.kind == "ESCALATION") {
        match r.fields.iter().find(|(k, _)| *k == "rank").map(|(_, v)| v) {
            Some(Json::Int(0)) => n.0 += 1,
            Some(Json::Int(1)) => n.1 += 1,
            Some(Json::Int(2)) => n.2 += 1,
            _ => n.3 += 1,
        }
    }
    n
}

pub struct Score {
    pub value: i32,
    pub risk: &'static str,
    /// The severity that set the band; None when there is no finding at all.
    pub worst: Option<Severity>,
    /// Ways up somebody can take now (any user, a named account, or an administrator past the prompt).
    pub ways_up: usize,
    pub ways_up_any_user: usize,
    pub ways_up_named: usize,
    /// Ways up that need a group nobody is in, or a deleted account.
    pub ways_up_not_usable: usize,
    /// False when a section did not finish, could not read something, or the run was not
    /// elevated: the score then covers only what was read, and a good one proves less.
    pub full_coverage: bool,
    /// Why the number is what it is, in words.
    pub basis: String,
}

impl Score {
    pub fn line(&self) -> String {
        format!(
            "SCORE\tscore={}\trisk={}\tworst={}\tways_up={}\tways_up_any_user={}\tways_up_named={}\tways_up_not_usable={}\tcoverage={}",
            self.value,
            self.risk,
            self.worst.map_or("none", Severity::name),
            self.ways_up,
            self.ways_up_any_user,
            self.ways_up_named,
            self.ways_up_not_usable,
            if self.full_coverage { "full" } else { "partial" }
        )
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("score", Json::Int(self.value.into())),
            ("risk", Json::s(self.risk)),
            ("worst", self.worst.map_or(Json::Null, |s| Json::s(s.name()))),
            ("ways_up", Json::Int(self.ways_up as i64)),
            ("ways_up_any_user", Json::Int(self.ways_up_any_user as i64)),
            ("ways_up_named", Json::Int(self.ways_up_named as i64)),
            ("ways_up_not_usable", Json::Int(self.ways_up_not_usable as i64)),
            ("coverage", Json::s(if self.full_coverage { "full" } else { "partial" })),
            ("basis", Json::s(&self.basis)),
        ])
    }
}

pub fn compute(report: &Report) -> Score {
    let worst = report.worst();
    let (lo, hi, risk) = band(worst);
    let count = |s: Severity| report.findings.iter().filter(|f| f.severity == s).count();
    let below = |s: Severity| match s {
        Severity::Critical => Some(Severity::High),
        Severity::High => Some(Severity::Medium),
        Severity::Medium => Some(Severity::Low),
        Severity::Low => Some(Severity::Info),
        Severity::Info => None,
    };
    let (any, named, admin_only, not_usable) = way_up_counts(report.sections.iter().flat_map(|s| s.records.iter()));
    // What pulls the number down inside its band: each further finding at the worst level counts
    // one, each one a level below a quarter, a way up open to any user one, to a named account a half.
    let at_worst = worst.map_or(0, count);
    let next = worst.and_then(below).map_or(0, count);
    let load = (at_worst.saturating_sub(1)) as f64 + next as f64 * 0.25 + any as f64 + named as f64 * 0.5;
    // Diminishing: the first few matter most, and no count reaches the band below.
    let value = hi - ((hi - lo) as f64 * load / (load + 4.0)).round() as i32;
    let full_coverage = report.run.elevated != Some(false) && report.sections.iter().all(|s| s.status == Status::Ran && s.errors.is_empty());

    let mut basis = match worst {
        None => "no findings".to_string(),
        Some(w) => format!("the worst finding is {}, which puts it in the band {lo} to {hi}; {at_worst} finding(s) at that level", w.name()),
    };
    if let Some(n) = worst.and_then(below).filter(|_| next > 0) {
        basis.push_str(&format!(" and {next} at {}", n.name()));
    }
    if any + named > 0 {
        basis.push_str(&format!(", {} way(s) up open to accounts that are not administrators", any + named));
    }
    if worst.is_some() {
        basis.push_str(" move it within the band");
    }
    if !full_coverage {
        basis.push_str("; coverage was partial, so this covers only what could be read");
    }
    Score { value, risk, worst, ways_up: any + named + admin_only, ways_up_any_user: any, ways_up_named: named, ways_up_not_usable: not_usable, full_coverage, basis }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Finding, RunRecord, SectionOut};

    fn finding(sev: Severity) -> Finding {
        Finding { id: "HF-X", severity: sev, title: "t".into(), evidence: "e".into(), why: "", fix: "", attack: "", section: "s", shared: "" }
    }

    fn report(findings: Vec<Finding>, records: Vec<Record>) -> Report {
        Report { run: RunRecord::default(), sections: vec![SectionOut { name: "test", status: Status::Ran, ms: 0, records, errors: vec![] }], findings, ..Default::default() }
    }

    fn esc_record(rank: i64) -> Record {
        Record { kind: "ESCALATION", fields: vec![("rank", Json::Int(rank))] }
    }

    fn many(sev: Severity, n: usize) -> Vec<Finding> {
        (0..n).map(|_| finding(sev)).collect()
    }

    #[test]
    fn clean_box() {
        let s = compute(&report(vec![], vec![]));
        assert_eq!((s.value, s.risk, s.worst, s.full_coverage), (100, "low", None, true));
        assert_eq!(s.line(), "SCORE\tscore=100\trisk=low\tworst=none\tways_up=0\tways_up_any_user=0\tways_up_named=0\tways_up_not_usable=0\tcoverage=full");
        assert_eq!(s.basis, "no findings");
    }

    #[test]
    fn the_worst_finding_sets_the_word() {
        for (sev, lo, hi, word) in [(Severity::Info, 90, 100, "low"), (Severity::Low, 75, 89, "moderate"), (Severity::Medium, 50, 74, "elevated"), (Severity::High, 20, 49, "high"), (Severity::Critical, 0, 19, "critical")] {
            // One finding: the top of its band.
            let one = compute(&report(vec![finding(sev)], vec![]));
            assert_eq!((one.value, one.risk), (hi, word), "{sev:?}");
            // A hundred of them, and ways up besides: still inside the band, never the word below.
            let lots = compute(&report(many(sev, 100), vec![esc_record(0), esc_record(0), esc_record(1)]));
            assert!(lots.value >= lo && lots.value < hi && lots.risk == word, "{sev:?}: {}", lots.value);
        }
    }

    /// The first real PC: ten Medium, fourteen Low, fourteen Info, two ways up open to any user.
    /// The first version of the score called this 0/100, critical.
    #[test]
    fn many_small_things_are_not_critical() {
        let mut f = many(Severity::Medium, 10);
        f.extend(many(Severity::Low, 14));
        f.extend(many(Severity::Info, 14));
        let s = compute(&report(f, vec![esc_record(0), esc_record(0), esc_record(2), esc_record(3)]));
        // load = 9 + 14/4 + 2 = 14.5; 74 - round(24 * 14.5 / 18.5) = 74 - 19
        assert_eq!((s.value, s.risk), (55, "elevated"));
        // The way up nobody can use now is not counted among the usable ones.
        assert_eq!((s.ways_up, s.ways_up_any_user, s.ways_up_named, s.ways_up_not_usable), (3, 2, 0, 1));
        assert_eq!(s.basis, "the worst finding is Medium, which puts it in the band 50 to 74; 10 finding(s) at that level and 14 at Low, 2 way(s) up open to accounts that are not administrators move it within the band");
    }

    #[test]
    fn more_findings_lower_it() {
        let v = |n: usize| compute(&report(many(Severity::High, n), vec![])).value;
        assert!(v(1) > v(2) && v(2) > v(5) && v(5) > v(20), "{} {} {} {}", v(1), v(2), v(5), v(20));
        // A way up open to any user counts like one more finding at the worst level.
        let with_way = compute(&report(many(Severity::High, 1), vec![esc_record(0)])).value;
        assert_eq!(with_way, v(2));
    }

    #[test]
    fn partial_coverage_is_said() {
        let mut r = report(vec![], vec![]);
        r.run.elevated = Some(false);
        let s = compute(&r);
        assert!(!s.full_coverage && s.line().ends_with("coverage=partial") && s.basis.ends_with("covers only what could be read"), "{}", s.basis);
        let mut r = report(vec![], vec![]);
        r.sections[0].errors.push("could not read X".into());
        assert!(!compute(&r).full_coverage);
        let mut r = report(vec![], vec![]);
        r.sections[0].status = Status::OutOfTime;
        assert!(!compute(&r).full_coverage);
    }

    #[test]
    fn json_shape() {
        let j = compute(&report(vec![finding(Severity::High)], vec![])).to_json();
        assert_eq!(j.get("score"), Some(&Json::Int(49)));
        assert_eq!(j.get("risk").and_then(Json::as_str), Some("high"));
        assert_eq!(j.get("worst").and_then(Json::as_str), Some("High"));
        assert_eq!(j.get("coverage").and_then(Json::as_str), Some("full"));
    }
}
