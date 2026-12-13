//! The running programs, as Windows' management service lists them: no process is opened by
//! this tool. Each distinct file gets one signature check.

use std::collections::HashMap;
use std::path::Path;

use super::{sign, wmi};
use crate::clock::Budget;
use crate::procs::{Facts, Process};

pub fn collect(budget: &Budget, errors: &mut Vec<String>) -> Facts {
    let mut f = Facts { own_pid: std::process::id(), ..Default::default() };
    let rows = match wmi::query(r"root\CIMV2", "SELECT ProcessId, ParentProcessId, Name, ExecutablePath, SessionId FROM Win32_Process", &["ProcessId", "ParentProcessId", "Name", "ExecutablePath", "SessionId"]) {
        Ok(r) => r,
        Err(e) => {
            errors.push(format!("the list of running programs could not be read: {e}"));
            return f;
        }
    };
    let mut seen: HashMap<String, (Option<bool>, &'static str, Option<String>)> = HashMap::new();
    let mut no_path: Vec<String> = Vec::new();
    for r in rows {
        let num = |i: usize| r.get(i).and_then(|v| v.int()).unwrap_or(0) as u32;
        let text = |i: usize| r.get(i).and_then(|v| v.text()).unwrap_or_default();
        let mut p = Process { pid: num(0), parent: num(1), name: text(2), path: text(3), session: num(4), signature: "not checked", ..Default::default() };
        if p.path.is_empty() {
            // The idle and System entries have no file; for others Windows would not say.
            if p.pid > 4 {
                no_path.push(p.name.clone());
            }
        } else {
            let key = p.path.to_lowercase();
            let entry = seen.entry(key).or_insert_with(|| {
                let file = Path::new(&p.path);
                let exists = file.try_exists().ok();
                if exists == Some(true) && !budget.expired() {
                    match sign::check_program(file) {
                        Ok((kind, signer)) => (exists, kind, signer),
                        Err(_) => (exists, "not checked", None),
                    }
                } else {
                    (exists, "not checked", None)
                }
            });
            (p.exists, p.signature, p.signer) = entry.clone();
        }
        f.processes.push(p);
    }
    if !no_path.is_empty() {
        // Which ones, so a reader can see they are Windows' own protected processes (or not).
        let mut names: Vec<(String, usize)> = Vec::new();
        for n in &no_path {
            match names.iter_mut().find(|x| x.0.eq_ignore_ascii_case(n)) {
                Some(x) => x.1 += 1,
                None => names.push((n.clone(), 1)),
            }
        }
        let list = names.iter().map(|(n, c)| if *c > 1 { format!("{n} x{c}") } else { n.clone() }).collect::<Vec<_>>().join(", ");
        let why = if super::sys::elevated() == Ok(true) { "Windows does this for protected processes even when asked as administrator, so their files were not checked" } else { "protected processes, and without administrator other users' programs too; their files were not checked" };
        errors.push(format!("{} running program(s) whose file Windows did not name: {list} ({why})", no_path.len()));
    }
    f.processes.sort_by_key(|p| p.pid);
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine() {
        let f = collect(&Budget::new(120), &mut Vec::new());
        // This test's own process is listed with its file, and Windows' logon process is there.
        let me = std::process::id();
        assert!(f.processes.iter().any(|p| p.pid == me && !p.path.is_empty() && p.exists == Some(true)), "own process missing");
        assert!(f.processes.iter().any(|p| p.name.eq_ignore_ascii_case("winlogon.exe")) && f.processes.len() > 20);
    }
}
