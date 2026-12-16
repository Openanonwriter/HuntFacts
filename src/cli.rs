//! The command line. Arguments arrive as separate strings (rcalink's run_tool passes them as given,
//! with no shell), so nothing here splits or unquotes.

use std::path::PathBuf;

pub const HELP: &str = "\
HuntFacts: a read-only check of one Windows box for the misconfigurations and leftovers an
attacker would use. Writes HuntFacts-<host>-<UTC>.json and .txt and prints the report: every way an account
can become a more powerful one, then every finding, each with how to check and fix it.
It changes nothing on the box except those two files, and never writes a secret value.
Use it only on machines you are authorized to examine.

  HuntFacts.exe --quick             the fast sections (registry and API reads)
  HuntFacts.exe --all               every section
  HuntFacts.exe --only a,b          only these sections
  HuntFacts.exe --list              the sections this build has
  HuntFacts.exe selftest            check this build's Windows plumbing on this box; reads only
  HuntFacts.exe probe sig FILE...   how each file is signed, by whom, and whether this box trusts it
  HuntFacts.exe probe acl PATH...   who below administrator level can change each file or folder
  HuntFacts.exe probe hash FILE...  SHA-256 of each file
  HuntFacts.exe fleet PATH...       compare the JSON reports of many machines (files, or folders
                                    of them): the machines worst first, each finding with the
                                    machines that have it, and what only one machine has. Reads
                                    the reports only; add --json for the comparison as JSON
  HuntFacts.exe --version

Options:
  --skip a,b        leave these sections out
  --out DIR         where the two files go (default: the folder HuntFacts.exe is in)
  --budget SECS     stop cleanly after this long and report what was not reached (default 45)
  --days N          look-back for files and events (default 30)
  --json            print the JSON document instead of the summary (the files are still written)
  --jsonl           print one JSON object per line instead (a run line, then a line per finding,
                    section, record and timeline entry, each with the host and the run's start
                    time), for a log pipeline or a SIEM
  --lines           print tab-separated lines (VERDICT, WAYSUP, ESC, FINDING, SECTION) instead of
                    the report, for a program or an assistant to read
  --paths           print only the verdict and the ways up (who can become what, by what): the
                    shortest answer to whether a user can take this machine over. Alone it runs --quick.
  --baseline FILE   a previous HuntFacts JSON file: tag each finding as new, changed or unchanged,
                    and list findings that were there and are now gone (resolved)
  --allow FILE      known-good finding ids (one per line, # comments; HF-CHECK-NAME-* for a
                    family) to leave out of the report;
                    suppressed findings are listed in the report so nothing is hidden, and so
                    are rules that matched nothing
  --ioc FILE        your own indicators, one per line: SHA-256 hashes, file names, path
                    fragments, domains, addresses (or name: path: domain: ip: text: to say which).
                    Compared with everything the run reads; running and self-starting programs
                    are hashed for it (up to 60 seconds more). A match is a finding at the top;
                    the report says what was compared, so no match is not read as clean
  --privileged-list FILE  your own list of accounts that should never be signed in on an
                    ordinary machine (domain administrators and the like), one per line as
                    DOMAIN\name, name or SID. A sign-in session or a profile of one of them
                    here becomes a finding
  --ads full        (with the streams section) look for hidden data streams on every fixed
                    NTFS drive, not only in user profiles and ProgramData; give it a large --budget

Exit code: 0 nothing at Medium or above, 1 Medium or High findings, 2 Critical findings,
3 bad option or a file given to --allow, --baseline or --ioc that cannot be used,
4 the report files could not be written.
Run with no arguments it prints this help and reads nothing.
Every section and finding is described in docs/HELP.md.
";

/// Options the plan has that this build does not: named, so a caller is told instead of ignored.
const NOT_BUILT: &[&str] = &["--resume", "--ad"];

#[derive(Debug, PartialEq)]
pub enum Mode {
    Help,
    Version,
    List,
    Selftest,
    /// Ask one building block about given paths: "sig", "acl" or "hash". Reads only, writes no file.
    Probe,
    /// Compare the JSON reports of many machines. Reads the reports only.
    Fleet,
    Run,
}

#[derive(Debug, PartialEq)]
pub enum Pick {
    Quick,
    All,
    Only(Vec<String>),
}

#[derive(Debug)]
pub struct Opts {
    pub mode: Mode,
    pub pick: Pick,
    pub skip: Vec<String>,
    pub out: Option<PathBuf>,
    pub budget_s: u64,
    pub days: u32,
    pub json: bool,
    /// Print one JSON object per line: for a log pipeline or a SIEM.
    pub jsonl: bool,
    /// Print only the verdict and the ways up.
    pub paths: bool,
    /// Print the tab-separated summary instead of the report for a person.
    pub lines: bool,
    pub probe: Option<(String, Vec<PathBuf>)>,
    /// For `fleet`: the report files, or folders of them, to compare.
    pub fleet: Vec<PathBuf>,
    /// A previous HuntFacts JSON file to compare against.
    pub baseline: Option<PathBuf>,
    /// A file of known-good finding ids to suppress.
    pub allow: Option<PathBuf>,
    /// A file of the defender's own indicators to compare the machine with.
    pub ioc: Option<PathBuf>,
    /// A file naming the accounts the defender treats as privileged.
    pub privileged_list: Option<PathBuf>,
    /// `--ads full`: the streams section looks at every fixed NTFS drive.
    pub ads_full: bool,
}

fn names(v: &str) -> Vec<String> {
    v.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect()
}

pub fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts { mode: Mode::Help, pick: Pick::Quick, skip: vec![], out: None, budget_s: 45, days: 30, json: false, jsonl: false, paths: false, lines: false, probe: None, fleet: vec![], baseline: None, allow: None, ioc: None, privileged_list: None, ads_full: false };
    if args.first().is_some_and(|a| a == "probe") {
        let kind = args.get(1).map(String::as_str).unwrap_or("");
        if !["sig", "acl", "hash"].contains(&kind) || args.len() < 3 {
            return Err("probe takes sig, acl or hash and then one or more paths".into());
        }
        o.probe = Some((kind.to_string(), args[2..].iter().map(PathBuf::from).collect()));
        return Ok(Opts { mode: Mode::Probe, ..o });
    }
    if args.first().is_some_and(|a| a == "fleet") {
        let paths: Vec<PathBuf> = args[1..].iter().filter(|a| a.as_str() != "--json").map(PathBuf::from).collect();
        if paths.is_empty() || paths.iter().any(|p| p.to_string_lossy().starts_with("--")) {
            return Err("fleet takes one or more report files or folders of them, and optionally --json".into());
        }
        return Ok(Opts { mode: Mode::Fleet, json: args[1..].iter().any(|a| a == "--json"), fleet: paths, ..o });
    }
    let mut picked = 0;
    let mut i = 0;
    let value = |i: &mut usize, name: &str| -> Result<String, String> {
        *i += 1;
        args.get(*i).cloned().ok_or_else(|| format!("{name} needs a value"))
    };
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" | "/?" => return Ok(Opts { mode: Mode::Help, ..o }),
            "--version" => return Ok(Opts { mode: Mode::Version, ..o }),
            "--list" => o.mode = Mode::List,
            "selftest" => o.mode = Mode::Selftest,
            "--quick" => (o.mode, o.pick, picked) = (Mode::Run, Pick::Quick, picked + 1),
            "--all" => (o.mode, o.pick, picked) = (Mode::Run, Pick::All, picked + 1),
            "--only" => {
                let v = names(&value(&mut i, a)?);
                if v.is_empty() {
                    return Err("--only needs at least one section name".into());
                }
                (o.mode, o.pick, picked) = (Mode::Run, Pick::Only(v), picked + 1);
            }
            "--skip" => o.skip = names(&value(&mut i, a)?),
            "--out" => o.out = Some(PathBuf::from(value(&mut i, a)?)),
            "--budget" => o.budget_s = value(&mut i, a)?.parse().ok().filter(|n| (1..=7 * 86_400).contains(n)).ok_or("--budget takes seconds, 1 to 604800")?,
            "--days" => o.days = value(&mut i, a)?.parse().ok().filter(|n| (1..=3650).contains(n)).ok_or("--days takes a number of days, 1 to 3650")?,
            "--baseline" => o.baseline = Some(PathBuf::from(value(&mut i, a)?)),
            "--allow" => o.allow = Some(PathBuf::from(value(&mut i, a)?)),
            "--ioc" => o.ioc = Some(PathBuf::from(value(&mut i, a)?)),
            "--privileged-list" => o.privileged_list = Some(PathBuf::from(value(&mut i, a)?)),
            "--ads" => match value(&mut i, a)?.to_lowercase().as_str() {
                "full" => o.ads_full = true,
                other => return Err(format!("--ads takes 'full' (every fixed NTFS drive), not '{other}'")),
            },
            "--json" => o.json = true,
            "--jsonl" => o.jsonl = true,
            // On its own it means the quick sections; with --all or --only, those.
            "--lines" => o.lines = true,
            "--paths" => {
                o.paths = true;
                if o.mode != Mode::Run {
                    o.mode = Mode::Run;
                }
            }
            a if NOT_BUILT.contains(&a) => return Err(format!("{a} is planned but not built yet (see PLAN.md)")),
            a => return Err(format!("unknown option '{a}'")),
        }
        i += 1;
    }
    if picked > 1 {
        return Err("give one of --quick, --all or --only".into());
    }
    if o.mode == Mode::Help && !args.is_empty() {
        return Err("say what to run: --quick, --all or --only (or --help)".into());
    }
    Ok(o)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(a: &[&str]) -> Result<Opts, String> {
        parse(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn modes() {
        assert_eq!(p(&[]).unwrap().mode, Mode::Help);
        assert_eq!(p(&["--help", "--bogus"]).unwrap().mode, Mode::Help);
        assert_eq!(p(&["selftest"]).unwrap().mode, Mode::Selftest);
        let o = p(&["--only", "System, ads", "--skip", "ads", "--budget", "600", "--days", "7", "--json", "--out", "C:\\x y"]).unwrap();
        assert_eq!((o.mode, o.pick), (Mode::Run, Pick::Only(vec!["system".into(), "ads".into()])));
        assert_eq!((o.skip, o.budget_s, o.days, o.json, o.out), (vec!["ads".to_string()], 600, 7, true, Some(PathBuf::from("C:\\x y"))));
        assert_eq!(p(&["--all"]).unwrap().pick, Pick::All);
        let o = p(&["probe", "sig", "C:\\a b.exe", "--all"]).unwrap(); // after the kind, everything is a path
        assert_eq!((o.mode, o.probe), (Mode::Probe, Some(("sig".to_string(), vec![PathBuf::from("C:\\a b.exe"), PathBuf::from("--all")]))));
    }

    #[test]
    fn refusals() {
        for bad in [&["--quick", "--all"][..], &["--budget", "0"], &["--budget"], &["--days", "x"], &["--only", ","], &["--frobnicate"], &["--json"], &["--out", "d"], &["probe"], &["probe", "sig"], &["probe", "nope", "x"]] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
        assert!(p(&["--quick", "--ad"]).unwrap_err().contains("not built yet"));
        assert!(p(&["--quick", "--ioc"]).unwrap_err().contains("needs a value"));
        assert_eq!(p(&["--quick", "--ioc", "iocs.txt"]).unwrap().ioc, Some(PathBuf::from("iocs.txt")));
    }
}
