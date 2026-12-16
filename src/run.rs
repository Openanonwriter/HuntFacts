//! One run from command line to exit code.

use std::path::{Path, PathBuf};

use crate::cli::{self, Mode, Opts, Pick};
use crate::clock::{self, Budget};
use crate::model::{Finding, Report, RunRecord, SectionOut, Severity, Status};
use crate::sections::{self, Ctx, Out, Section};

/// Facts about this process and machine. On anything but Windows they are placeholders: the
/// program builds and its output code is tested there, but it reads nothing.
struct Host {
    name: String,
    user: String,
    user_sid: Option<String>,
    elevated: Option<bool>,
    os: String,
    tool_sha256: Option<String>,
}

#[cfg(windows)]
fn host() -> Host {
    use crate::win::{hash, sys};
    let (user_sid, user) = match sys::current_user() {
        Ok((sid, name)) => (Some(sid.clone()), name.unwrap_or(sid)),
        Err(_) => (None, "unknown".into()),
    };
    Host {
        name: sys::host_name().unwrap_or_else(|| "unknown".into()),
        user,
        user_sid,
        elevated: sys::elevated().ok(),
        os: sys::os().map_or_else(|_| "Windows".into(), |o| o.describe()),
        tool_sha256: std::env::current_exe().ok().and_then(|p| hash::sha256_file(&p).ok()),
    }
}

/// `fleet PATH...`: the reports named, and every `.json` file directly in a folder named, read
/// and compared. Nothing is written. Exit 0, or 3 when no report could be read.
fn fleet(paths: &[PathBuf], json: bool) -> i32 {
    let mut files: Vec<PathBuf> = Vec::new();
    let mut loaded: Vec<Result<crate::fleet::Machine, String>> = Vec::new();
    for p in paths {
        if p.is_dir() {
            match std::fs::read_dir(p) {
                Ok(rd) => {
                    let mut inside: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|f| f.is_file() && f.extension().is_some_and(|x| x.eq_ignore_ascii_case("json"))).collect();
                    inside.sort();
                    files.extend(inside);
                }
                Err(e) => loaded.push(Err(format!("{}: {e}", p.display()))),
            }
        } else {
            files.push(p.clone());
        }
    }
    for file in files {
        let shown = file.display().to_string();
        // A report is a few megabytes at most; anything far larger is not one.
        loaded.push(match std::fs::metadata(&file) {
            Ok(m) if m.len() > 256 * 1024 * 1024 => Err(format!("{shown}: too large to be a report ({} bytes)", m.len())),
            Ok(_) => std::fs::read(&file).map_err(|e| format!("{shown}: {e}")).and_then(|bytes| crate::fleet::load(&String::from_utf8_lossy(&bytes), &shown)),
            Err(e) => Err(format!("{shown}: {e}")),
        });
    }
    let fleet = crate::fleet::gather(loaded);
    if json {
        println!("{}", fleet.to_json().pretty());
    } else {
        print!("{}", fleet.report());
    }
    if fleet.machines.is_empty() {
        3
    } else {
        0
    }
}

#[cfg(not(windows))]
fn host() -> Host {
    Host { name: "not-windows".into(), user: "unknown".into(), user_sid: None, elevated: None, os: format!("{} (not Windows: development build)", std::env::consts::OS), tool_sha256: None }
}

/// Letters, digits, dot and dash only: a host name goes into a file name.
fn file_safe(s: &str) -> String {
    let t: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' }).collect();
    if t.trim_matches('.').is_empty() { "host".into() } else { t }
}

/// The sections a run covers, or the name that is not a section.
fn select<'a>(o: &Opts, all: &'a [Section]) -> Result<Vec<&'a Section>, String> {
    let known = |n: &String| all.iter().any(|s| s.name == n);
    let list = || all.iter().map(|s| s.name).collect::<Vec<_>>().join(", ");
    if let Some(bad) = o.skip.iter().find(|n| !known(n)) {
        return Err(format!("--skip: no section '{bad}' (sections: {})", list()));
    }
    let picked: Vec<&Section> = match &o.pick {
        Pick::Quick => all.iter().filter(|s| s.quick).collect(),
        Pick::All => all.iter().collect(),
        Pick::Only(names) => {
            if let Some(bad) = names.iter().find(|n| !known(n)) {
                return Err(format!("--only: no section '{bad}' (sections: {})", list()));
            }
            all.iter().filter(|s| names.iter().any(|n| n == s.name)).collect()
        }
    };
    Ok(picked.into_iter().filter(|s| !o.skip.iter().any(|n| n == s.name)).collect())
}

/// The files a run was given (`--allow`, `--baseline`, `--ioc`), read before anything on the
/// machine is. One that cannot be used stops the run with a message: a report made without the
/// allowlist or the indicators its reader asked for would look complete and not be.
#[derive(Default)]
struct Inputs {
    allow: Option<crate::allow::Allowlist>,
    baseline: Option<crate::baseline::Baseline>,
    ioc: Option<crate::ioc::List>,
    privileged: Vec<String>,
}

fn inputs(o: &Opts) -> Result<Inputs, String> {
    Ok(Inputs {
        allow: o.allow.as_deref().map(crate::allow::load).transpose()?,
        baseline: o.baseline.as_deref().map(crate::baseline::load).transpose()?,
        ioc: o.ioc.as_deref().map(crate::ioc::load).transpose()?,
        privileged: o.privileged_list.as_deref().map(crate::identity::load_privileged).transpose()?.unwrap_or_default(),
    })
}

/// How long hashing for `--ioc` may take beyond the run's own budget.
const IOC_HASH_SECS: u64 = 60;

/// SHA-256 of every running program and everything that starts by itself, for `--ioc` lists
/// that hold hashes. Reads the files and nothing else; a cloud-only file is not opened (that
/// would download it).
#[cfg(windows)]
fn hash_for_ioc(list: &crate::ioc::List, sections: &[SectionOut]) -> (Vec<crate::ioc::Hashed>, crate::ioc::Hashing) {
    use std::os::windows::fs::MetadataExt;
    let mut h = crate::ioc::Hashing::default();
    let mut out = Vec::new();
    if !list.indicators.iter().any(|i| i.kind == crate::ioc::Kind::Sha256) {
        return (out, h);
    }
    h.wanted = true;
    let limit = Budget::new(IOC_HASH_SECS);
    for (record, path) in crate::ioc::hash_targets(sections) {
        if limit.expired() {
            h.out_of_time = true;
            break;
        }
        let p = Path::new(path.trim_matches('"'));
        match std::fs::metadata(p) {
            // OFFLINE, RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS: the content is not on this disk.
            Ok(md) if md.file_attributes() & (0x1000 | 0x4_0000 | 0x40_0000) != 0 => h.could_not_read += 1,
            Ok(md) if md.len() > 512 * 1024 * 1024 => h.too_large += 1,
            Ok(md) if md.is_file() => match crate::win::hash::sha256_file(p) {
                Ok(sha256) => {
                    h.files += 1;
                    out.push(crate::ioc::Hashed { record, path, sha256 });
                }
                Err(_) => h.could_not_read += 1,
            },
            _ => h.could_not_read += 1,
        }
    }
    (out, h)
}

#[cfg(not(windows))]
fn hash_for_ioc(_: &crate::ioc::List, _: &[SectionOut]) -> (Vec<crate::ioc::Hashed>, crate::ioc::Hashing) {
    (Vec::new(), crate::ioc::Hashing::default())
}

fn collect(o: &Opts, args: &[String], picked: &[&Section], given: Inputs) -> Report {
    let started = clock::unix_now();
    let budget = Budget::new(o.budget_s);
    let h = host();
    let privileged = given.privileged.clone();
    let ctx = Ctx { opts: o, budget: &budget, elevated: h.elevated, privileged: &privileged };
    let (mut sections_out, mut findings) = (Vec::new(), Vec::new());
    for s in picked {
        if budget.expired() {
            sections_out.push(SectionOut { name: s.name, status: Status::Skipped("the time budget ran out before it started".into()), ms: 0, records: vec![], errors: vec![] });
            continue;
        }
        let t0 = budget.elapsed_ms();
        let mut out = Out::default();
        (s.run)(&ctx, &mut out);
        findings.append(&mut out.findings);
        sections_out.push(SectionOut { name: s.name, status: if out.out_of_time { Status::OutOfTime } else { Status::Ran }, ms: budget.elapsed_ms() - t0, records: out.records, errors: out.errors });
    }
    let run = RunRecord {
        tool_version: crate::VERSION.into(),
        tool_sha256: h.tool_sha256,
        args: args.to_vec(),
        host: h.name,
        user: h.user,
        user_sid: h.user_sid,
        elevated: h.elevated,
        os: h.os,
        started: clock::iso(started),
        ended: clock::iso(clock::unix_now()),
        ms: budget.elapsed_ms(),
        budget_s: o.budget_s,
        // Decided when the files are created (`write_files`): what they really got, not what was asked.
        output_protection: String::new(),
    };
    // Findings that take two sections together, from what the sections wrote.
    findings.extend(crate::joined::judge(&sections_out));

    // The defender's own indicators, against everything the sections wrote down.
    let ioc = given.ioc.map(|list| {
        let (hashed, hashing) = hash_for_ioc(&list, &sections_out);
        let outcome = crate::ioc::scan(&list, &sections_out, &hashed, hashing);
        findings.extend(outcome.findings());
        outcome
    });

    // Allowlist: known-good findings leave the list (and the score) and are shown apart.
    let (suppressed, allow_unused, allow_partial) = match given.allow {
        Some(al) => {
            let a = crate::allow::apply(&al, findings);
            findings = a.kept;
            (a.suppressed, a.unused, a.partial)
        }
        None => (vec![], vec![], vec![]),
    };

    // Baseline: compare against a previous run.
    let compared = given.baseline.map(|bl| crate::baseline::compare(bl, &findings));

    let mut report = Report { run, sections: sections_out, findings, suppressed, allow_unused, allow_partial, compared, ioc };
    report.sort();
    report
}

/// The report says how a box can be attacked. An elevated run (the normal case) makes its files
/// readable by administrators and SYSTEM only. An unelevated run cannot: it could lock its own
/// user out of the file, so the folder's permissions apply and the run record says so.
fn protect_output(elevated: Option<bool>) -> bool {
    cfg!(windows) && elevated == Some(true)
}

/// A new file, never an existing one: a file (or link) somebody put at that name is not written through.
fn create_new(path: &Path, protect: bool) -> Result<std::fs::File, String> {
    #[cfg(windows)]
    if protect {
        return crate::win::secure::create_admin_only(path);
    }
    let _ = protect;
    std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|e| format!("create {}: {e}", path.display()))
}

pub const PROTECTED: &str = "administrators and SYSTEM only";
pub const INHERITED: &str = "inherited from the folder";
pub const NOT_APPLIED: &str = "NOT protected: administrators-only was asked for, but this folder's file system did not apply it";

/// What a just-created report file really got. Read back, because a network share or a FAT
/// volume takes the file and drops the permissions without an error.
fn protection_of(path: &Path, asked: bool) -> &'static str {
    #[cfg(windows)]
    if asked {
        return if crate::win::secure::is_admin_only(path) == Ok(true) { PROTECTED } else { NOT_APPLIED };
    }
    let _ = (path, asked);
    INHERITED
}

/// Write the two report files; returns their paths. The files are created first and their
/// protection read back, so the report can say in itself who is able to open it.
fn write_files(report: &mut Report, dir: &Path, stamp: &str) -> Result<(PathBuf, PathBuf), String> {
    use std::io::Write;
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let protect = protect_output(report.run.elevated);
    let host = file_safe(&report.run.host);
    // Two runs in the same second: the later one gets -2, -3 ... rather than failing or overwriting.
    let mut last = String::new();
    for n in 1..=9 {
        let base = if n == 1 { format!("HuntFacts-{host}-{stamp}") } else { format!("HuntFacts-{host}-{stamp}-{n}") };
        let (json, txt) = (dir.join(format!("{base}.json")), dir.join(format!("{base}.txt")));
        if json.exists() || txt.exists() {
            last = format!("{} already exists", json.display());
            continue;
        }
        let mut jf = create_new(&json, protect)?;
        let mut tf = create_new(&txt, protect)?;
        let got = [protection_of(&json, protect), protection_of(&txt, protect)];
        report.run.output_protection = if got.contains(&NOT_APPLIED) { NOT_APPLIED } else { got[0] }.into();
        if got.contains(&NOT_APPLIED) {
            report.findings.push(Finding {
                id: "HF-RUN-REPORT-NOT-PROTECTED",
                severity: Severity::Low,
                title: "The report files are not limited to administrators".into(),
                evidence: format!("written to {}, where permissions were not applied", dir.display()),
                why: "The report describes how this box can be attacked. Here it can be read by whoever can read the folder (a network share or a drive without NTFS permissions).",
                fix: "Give --out a folder on a local NTFS drive, or move the files somewhere only you can read and delete them here.",
                attack: "",
                section: "system",
                shared: "",
            });
            report.sort();
        }
        jf.write_all((report.to_json().pretty() + "\n").as_bytes()).map_err(|e| format!("write {}: {e}", json.display()))?;
        tf.write_all(report.to_text().as_bytes()).map_err(|e| format!("write {}: {e}", txt.display()))?;
        return Ok((json, txt));
    }
    Err(last)
}

#[cfg(not(windows))]
fn probe(_: &str, _: &[PathBuf]) -> i32 {
    eprintln!("HuntFacts: probe reads Windows only");
    1
}

/// `probe sig|acl|hash PATH...`: one building block, asked directly. Reads only.
#[cfg(windows)]
fn probe(kind: &str, paths: &[PathBuf]) -> i32 {
    use crate::model::cell;
    use crate::win::{acl, hash, sign};
    let mut failed = 0;
    for p in paths {
        let shown = cell(&p.display().to_string());
        let r = match kind {
            "sig" => sign::check(p).map(|s| format!("SIG\t{shown}\t{}\t{}\t{:#010x}", s.kind.name(), cell(s.signer.as_deref().unwrap_or("-")), s.status)),
            "hash" => hash::sha256_file(p).map(|h| format!("HASH\t{shown}\t{h}")),
            _ => acl::read(p).map(|sec| {
                let ws = crate::perm::writers(&sec);
                let mut s = format!("ACL\t{shown}\towner={}\twriters={}", cell(&sec.owner.as_deref().map_or("-".into(), acl::display)), ws.len());
                for w in ws {
                    s.push_str(&format!("\nWRITER\t{shown}\t{}\t{}", cell(&acl::display(&w.sid)), w.rights.join(",")));
                }
                s
            }),
        };
        match r {
            Ok(line) => println!("{line}"),
            Err(e) => {
                failed += 1;
                println!("ERROR\t{kind}\t{}", cell(&e));
            }
        }
    }
    i32::from(failed != 0)
}

pub fn main(args: &[String]) -> i32 {
    let o = match cli::parse(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("HuntFacts: {e}\nRun it with --help for the options.");
            return 3;
        }
    };
    match o.mode {
        Mode::Help => {
            print!("{}", cli::HELP);
            0
        }
        Mode::Version => {
            println!("HuntFacts {}", crate::VERSION);
            0
        }
        Mode::List => {
            for s in sections::ALL {
                println!("{}\t{}\t{}", s.name, if s.quick { "quick" } else { "deep" }, s.about);
            }
            0
        }
        Mode::Selftest => crate::selftest::run(),
        Mode::Fleet => fleet(&o.fleet, o.json),
        Mode::Probe => {
            let (kind, paths) = o.probe.as_ref().expect("parse sets probe with Mode::Probe");
            probe(kind, paths)
        }
        Mode::Run => {
            let picked = match select(&o, sections::ALL) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("HuntFacts: {e}");
                    return 3;
                }
            };
            let given = match inputs(&o) {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("HuntFacts: {e}");
                    return 3;
                }
            };
            let mut report = collect(&o, args, &picked, given);
            let dir = o.out.clone().or_else(|| std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf))).unwrap_or_else(|| PathBuf::from("."));
            let stamp = clock::compact(clock::unix_now());
            let files = write_files(&mut report, &dir, &stamp);
            if o.jsonl {
                print!("{}", report.to_jsonl());
            } else if o.json {
                println!("{}", report.to_json().pretty());
            } else if o.paths {
                print!("{}", report.paths_only());
            } else if o.lines {
                print!("{}", report.summary());
            } else {
                print!("{}\n", crate::human::report(&report));
            }
            match files {
                Ok((json, txt)) => {
                    if !o.json && !o.jsonl {
                        println!("FILE\t{}\nFILE\t{}", json.display(), txt.display());
                    }
                    report.exit_code()
                }
                Err(e) => {
                    eprintln!("HuntFacts: {e}");
                    4
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noop(_: &Ctx, _: &mut Out) {}
    const TWO: &[Section] = &[Section { name: "fast", quick: true, about: "", run: noop }, Section { name: "slow", quick: false, about: "", run: noop }];

    fn opts(a: &[&str]) -> Opts {
        cli::parse(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
    }

    fn names(a: &[&str]) -> Result<Vec<&'static str>, String> {
        select(&opts(a), TWO).map(|v| v.iter().map(|s| s.name).collect())
    }

    #[test]
    fn selection() {
        assert_eq!(names(&["--quick"]).unwrap(), ["fast"]);
        assert_eq!(names(&["--all"]).unwrap(), ["fast", "slow"]);
        assert_eq!(names(&["--only", "slow,fast"]).unwrap(), ["fast", "slow"]); // run order, not the order given
        assert_eq!(names(&["--all", "--skip", "fast"]).unwrap(), ["slow"]);
        assert!(names(&["--only", "nope"]).unwrap_err().contains("no section 'nope'"));
        assert!(names(&["--all", "--skip", "nope"]).is_err());
    }

    #[test]
    fn file_names() {
        assert_eq!(file_safe("BOX-1.corp.example"), "BOX-1.corp.example");
        assert_eq!(file_safe("a/b\\c:d e"), "a_b_c_d_e");
        assert_eq!(file_safe(".."), "host");
        assert_eq!(file_safe(""), "host");
    }

    #[test]
    fn a_run_writes_both_files() {
        let dir = std::env::temp_dir().join(format!("huntfacts-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let o = opts(&["--quick", "--budget", "30"]);
        let mut report = collect(&o, &["--quick".into()], &select(&o, sections::ALL).unwrap(), Inputs::default());
        assert_eq!(report.sections.len(), sections::ALL.iter().filter(|s| s.quick).count());
        assert_eq!(report.sections[0].status, Status::Ran);
        let (json, txt) = write_files(&mut report, &dir, "20260101T000000Z").unwrap();
        let (j, t) = (std::fs::read_to_string(&json).unwrap(), std::fs::read_to_string(&txt).unwrap());
        assert!(j.starts_with("{\n  \"schema\": 1,") && j.ends_with("}\n") && j.contains("\"name\": \"system\""), "{j}");
        assert!(t.starts_with("HuntFacts ") && t.contains(&format!("{}\nVERDICT\t", crate::model::DATA_MARK)) && t.contains("\nSECTION\tsystem\tran\t") && t.contains("\nRIGHTS\televated="), "{t}");
        assert!(json.file_name().unwrap().to_string_lossy().ends_with("-20260101T000000Z.json"));
        // The report says in itself what protection its files got: read back, never assumed.
        let want = if protect_output(report.run.elevated) { PROTECTED } else { INHERITED };
        assert!(report.run.output_protection == want && t.contains(&format!("RUN\toutput_protection\t{want}\n")), "{t}");
        // The same second again: a second pair beside the first, which is left as it was.
        let (json2, _) = write_files(&mut report, &dir, "20260101T000000Z").unwrap();
        assert!(json2.file_name().unwrap().to_string_lossy().ends_with("-20260101T000000Z-2.json") && std::fs::read_to_string(&json).unwrap() == j);
        // No time at all: the section is reported as not started, and the report is still whole.
        let o = opts(&["--quick", "--budget", "1"]);
        std::thread::sleep(std::time::Duration::from_millis(5));
        let late = collect(&Opts { budget_s: 0, ..o }, &[], &select(&opts(&["--quick"]), sections::ALL).unwrap(), Inputs::default());
        assert!(matches!(late.sections[0].status, Status::Skipped(_)) && late.to_text().contains("SECTION\tsystem\tskipped: the time budget ran out"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_run_as_lines_reads_back() {
        // A real run of four sections written a line per record, read back two ways: by this
        // tool's own reader and by Windows PowerShell's ConvertFrom-Json.
        use crate::json::Json;
        let o = opts(&["--only", "system,identity,persistence,lateral", "--budget", "120"]);
        let report = collect(&o, &["--only".into(), "system,identity,persistence,lateral".into()], &select(&o, sections::ALL).unwrap(), Inputs::default());
        let text = report.to_jsonl();
        let parsed: Vec<Json> = text.lines().map(|l| Json::parse(l).unwrap_or_else(|e| panic!("{e}: {l}"))).collect();
        let count = |kind: &str| parsed.iter().filter(|p| p.get("line").and_then(Json::as_str) == Some(kind)).count();
        let records: usize = report.sections.iter().map(|s| s.records.len()).sum();
        assert_eq!((count("run"), count("finding"), count("section"), count("record")), (1, report.findings.len(), 4, records));
        assert_eq!(parsed.len(), 1 + report.findings.len() + 4 + records + count("attack") + count("timeline"));
        assert!(records > 100, "{records}");
        // Every line says which machine and which run it is from, and the run line comes first.
        assert!(parsed.iter().all(|p| p.get("host").and_then(Json::as_str) == Some(report.run.host.as_str()) && p.get("run_started").and_then(Json::as_str) == Some(report.run.started.as_str())));
        assert_eq!(parsed[0].get("line").and_then(Json::as_str), Some("run"));
        // A record keeps its section, its kind and its fields.
        let os = parsed.iter().find(|p| p.get("record").and_then(Json::as_str) == Some("OS")).expect("the OS record");
        assert!(os.get("section").and_then(Json::as_str) == Some("system") && os.get("data").is_some_and(|d| d.get("build").is_some()), "{}", os.compact());
        // Windows reads every line too, and counts the same kinds.
        let file = std::env::temp_dir().join(format!("huntfacts-lines-{}.jsonl", std::process::id()));
        std::fs::write(&file, &text).unwrap();
        let windows = crate::win::proof::ps(&format!("$n = @{{ run = 0; finding = 0; section = 0; record = 0 }}; $all = 0; foreach ($l in [IO.File]::ReadAllLines('{}', [Text.Encoding]::UTF8)) {{ $o = $l | ConvertFrom-Json; $all++; if ($n.ContainsKey($o.line)) {{ $n[$o.line]++ }} }}; '{{0}}|{{1}}|{{2}}|{{3}}|{{4}}' -f $all, $n.run, $n.finding, $n.section, $n.record", file.display()));
        std::fs::remove_file(&file).unwrap();
        assert_eq!(windows, format!("{}|1|{}|4|{records}", parsed.len(), report.findings.len()));
    }

    #[cfg(windows)]
    #[test]
    fn nothing_written_holds_a_secret_from_a_command_line() {
        // A real run of the sections that keep stored commands (what starts by itself, and the
        // events that name service paths and task actions). In every value it would write (each
        // record field and each finding, before they are laid out as lines or wrapped), taking
        // secret option values out a second time changes nothing: none is left in.
        use crate::json::Json;
        fn strings(v: &Json, out: &mut Vec<String>) {
            match v {
                Json::Str(s) => out.push(s.clone()),
                Json::Arr(a) => a.iter().for_each(|x| strings(x, out)),
                Json::Obj(o) => o.iter().for_each(|(_, x)| strings(x, out)),
                _ => {}
            }
        }
        let o = opts(&["--only", "persistence,events,software", "--budget", "120"]);
        let report = collect(&o, &["--only".into(), "persistence,events,software".into()], &select(&o, sections::ALL).unwrap(), Inputs::default());
        let mut all = Vec::new();
        strings(&report.to_json(), &mut all);
        assert!(all.len() > 500, "{}", all.len());
        let left: Vec<&String> = all.iter().filter(|s| s.lines().any(|l| crate::model::command_without_secrets(l) != l)).collect();
        // On a failure only the line as it would be after the value is taken out is shown: never the value.
        let shown: Vec<String> = left.iter().flat_map(|s| s.lines()).filter(|l| crate::model::command_without_secrets(l) != *l).take(6).map(|l| crate::model::command_without_secrets(l).chars().take(160).collect()).collect();
        assert!(left.is_empty(), "{} text(s) still hold a value that looks like a secret; such lines, after taking it out: {shown:#?}", left.len());
        // And the check is not blind: a line with a key in it is one it would catch.
        assert_ne!(crate::model::command_without_secrets("agent.exe --key abcdefgh12345678"), "agent.exe --key abcdefgh12345678");
    }
}
