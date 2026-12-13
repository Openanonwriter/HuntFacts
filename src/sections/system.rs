//! `system`: which machine and Windows build this is, and what rights the run has. Every other
//! section's coverage depends on those rights, so a run without them says so as a finding.

use super::{Ctx, Out};
use crate::json::Json;
use crate::model::{Finding, Record, Severity};

pub fn run(ctx: &Ctx, out: &mut Out) {
    #[cfg(windows)]
    match crate::win::sys::os() {
        Ok(os) => out.records.push(Record {
            kind: "OS",
            fields: vec![
                ("name", Json::s(os.describe())),
                ("product", Json::opt(os.product)),
                ("display_version", Json::opt(os.display_version)),
                ("build", Json::opt(os.build)),
                ("revision", os.revision.map_or(Json::Null, |r| Json::Int(r.into()))),
                ("edition", Json::opt(os.edition)),
                ("install_type", Json::opt(os.install_type)),
                ("arch", Json::s(std::env::consts::ARCH)),
            ],
        }),
        Err(e) => out.errors.push(e),
    }
    #[cfg(not(windows))]
    out.errors.push("not Windows: this build is for development only and reads nothing".into());

    out.records.push(Record { kind: "RIGHTS", fields: vec![("elevated", ctx.elevated.map_or(Json::Null, Json::Bool))] });
    if ctx.elevated == Some(false) {
        out.findings.push(Finding {
            id: "HF-RUN-NOT-ELEVATED",
            severity: Severity::Info,
            title: "HuntFacts ran without administrator rights".into(),
            evidence: "the process token is not elevated".into(),
            why: "Much of what a hunt needs is readable only by administrators (other users' folders, Defender's exclusions, the security log), so sections report less and say what they skipped.",
            fix: "Run it again as administrator or SYSTEM for full coverage.",
            attack: "",
            section: "system",
            shared: "",
        });
    }
}
