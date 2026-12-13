//! `HuntFacts.exe selftest`: does this build's Windows plumbing work on this box? It reads only,
//! writes no file, and prints one line per check. Meant for the first run on a new kind of box.

#[cfg(not(windows))]
pub fn run() -> i32 {
    println!("FAIL\tplatform\tHuntFacts reads Windows only; this is a development build for {}", std::env::consts::OS);
    1
}

#[cfg(windows)]
pub fn run() -> i32 {
    use std::path::{Path, PathBuf};

    use crate::clock::Budget;
    use crate::win::reg::{Key, Root, View};
    use crate::win::{acl, hash, sid, sign, sys};

    let mut failed = 0;
    let mut line = |name: &str, r: Result<String, String>| match r {
        Ok(d) => println!("ok\t{name}\t{d}"),
        Err(e) => {
            failed += 1;
            println!("FAIL\t{name}\t{e}");
        }
    };
    let system32 = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join("System32");

    line("version", Ok(format!("HuntFacts {}", crate::VERSION)));
    line("os", sys::os().map(|o| o.describe()));
    line("host", sys::host_name().ok_or_else(|| "no host name".into()));
    line("user", sys::current_user().map(|(sid, name)| format!("{} ({sid})", name.unwrap_or_else(|| "no name".into()))));
    line("elevated", sys::elevated().map(|e| if e { "yes" } else { "no: admin-only data will be reported as skipped" }.to_string()));
    line("sid lookup", sid::lookup_str("S-1-5-32-544").map(|a| format!("S-1-5-32-544 is {}", a.full())));
    line(
        "registry 64-bit",
        Key::open(Root::Machine, "SOFTWARE", View::Native64).and_then(|k| k.ok_or("HKLM\\SOFTWARE missing".to_string())?.subkeys()).map(|s| format!("{} keys under HKLM\\SOFTWARE", s.len())),
    );
    line(
        "registry 32-bit",
        Key::open(Root::Machine, "SOFTWARE", View::Wow32).and_then(|k| k.ok_or("32-bit HKLM\\SOFTWARE missing".to_string())?.subkeys()).map(|s| format!("{} keys in the 32-bit view", s.len())),
    );
    line(
        "registry users",
        Key::open(Root::Users, "", View::Native64).and_then(|k| k.ok_or("HKEY_USERS missing".to_string())?.subkeys()).map(|s| format!("{} loaded user hives", s.iter().filter(|n| !n.ends_with("_Classes")).count())),
    );
    line(
        "sha256",
        hash::sha256(b"abc").and_then(|h| if h == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" { Ok("known answer matches".into()) } else { Err(format!("wrong digest {h}")) }),
    );
    let me = std::env::current_exe().map_err(|e| e.to_string());
    line("own sha256", me.clone().and_then(|p| hash::sha256_file(&p)));
    let sig = |p: &Path| sign::check(p).map(|s| format!("{}: {}, signer {}, status {:#010x}", p.display(), s.kind.name(), s.signer.as_deref().unwrap_or("-"), s.status));
    for name in ["kernel32.dll", "cmd.exe", "notepad.exe"] {
        let p = system32.join(name);
        line("signature", sign::check(&p).and_then(|s| if s.trusted() { sig(&p) } else { Err(format!("a Windows file is not trusted here: {}", sig(&p).unwrap_or_default())) }));
    }
    line("signature of this program", me.clone().and_then(|p| sig(&p)));
    // What the file says about itself (set by build.rs). A description, not proof; a build made
    // where no resource compiler was found has none, and says so here.
    line(
        "file details of this program",
        me.map(|p| match crate::win::version::info(&p) {
            Some(i) => format!("{}, version {}, made by {}", i.description, i.version, i.company),
            None => "NONE: this build carries no name, version or maker (see build.rs); antivirus products are more likely to misjudge it".into(),
        }),
    );
    line(
        "permissions of System32",
        acl::read(&system32).and_then(|sec| {
            let ws = crate::perm::writers(&sec);
            if ws.is_empty() {
                Ok(format!("owner {}, {} entries, nobody below administrator level can change it", sec.owner.as_deref().map_or("-".into(), acl::display), sec.aces.len()))
            } else {
                // Not a defect of HuntFacts when it is true, but on a healthy box it is not: say exactly who.
                Err(format!("changeable by {}", ws.iter().map(|w| format!("{} [{}]", acl::display(&w.sid), w.rights.join(","))).collect::<Vec<_>>().join("; ")))
            }
        }),
    );
    let program_data = PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()));
    line(
        "permissions of ProgramData",
        acl::read(&program_data).map(|sec| {
            let ws = crate::perm::writers(&sec);
            format!("{} below administrator level can change it: {}", ws.len(), ws.iter().map(|w| format!("{} [{}]", acl::display(&w.sid), w.rights.join(","))).collect::<Vec<_>>().join("; "))
        }),
    );
    let etc = system32.join(r"drivers\etc");
    let mut hosts = false;
    let w = crate::walk::walk(&etc, 0, &Budget::new(10), |e| {
        hosts |= e.path.file_name().is_some_and(|n| n.eq_ignore_ascii_case("hosts"));
        true
    });
    line("file walk", if hosts { Ok(format!("{} entries in {}", w.entries, etc.display())) } else { Err(format!("hosts not found in {}: {:?}", etc.display(), w.errors)) });

    // The calls added since the first sections: each should answer on any Windows.
    line("service permissions", acl::read_service("EventLog").map(|sec| format!("EventLog: {} entries, changeable below administrator level by {}", sec.aces.len(), crate::perm::service_writers(&sec).len())));
    line("registry key permissions", acl::read_machine_key(r"SYSTEM\CurrentControlSet\Services\EventLog").map(|sec| format!("{} entries", sec.aces.len())));
    line("event log", crate::win::events::probe());
    let net = crate::win::lateral::collect();
    line(
        "listening ports",
        match net.listeners.iter().find(|l| l.proto == "tcp" && l.port == 135) {
            Some(l) => Ok(format!("{} listeners; RPC on 135 is {}", net.listeners.len(), l.label())),
            None => Err(format!("{} listeners read, but TCP 135 (always there) is not among them", net.listeners.len())),
        },
    );
    line("firewall rules", net.fw_rules.as_ref().map(|r| format!("{} enabled inbound allow rules", r.len())).ok_or_else(|| "the stored rules could not be read".to_string()));
    let by_pid = crate::win::svc::by_pid();
    line("services by process", if by_pid.is_empty() { Err("the service manager listed no running services".into()) } else { Ok(format!("{} processes host {} running services", by_pid.len(), by_pid.values().map(Vec::len).sum::<usize>())) });
    line(
        "named streams",
        std::env::current_exe().map_err(|e| e.to_string()).and_then(|p| {
            let s = crate::win::downloads::streams_of(&p);
            if s.iter().any(|x| x.0 == "::$DATA") { Ok(format!("{} stream(s) on this program's file", s.len())) } else { Err(format!("the main stream was not listed: {s:?}")) }
        }),
    );
    line(
        "known-bad driver list",
        match crate::vulndrivers::lookup("a7261f13f11c3b845c27cfeeb1cdc6a9400090cebd8e5adbf8c506c1fd9811de") {
            Some(_) => Ok(format!("{} samples, taken {}", crate::vulndrivers::count(), crate::vulndrivers::LIST_DATE)),
            None => Err("a sample that must be on the list was not found".into()),
        },
    );

    println!("{}", if failed == 0 { "SELFTEST\tpassed".to_string() } else { format!("SELFTEST\t{failed} check(s) FAILED") });
    i32::from(failed != 0)
}
