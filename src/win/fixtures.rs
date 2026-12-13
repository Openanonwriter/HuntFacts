//! Tests against misconfigurations planted on purpose. `.github/fixtures.ps1` plants them (it
//! changes the machine, so it is for a throw-away test machine) and names their folder in
//! HUNTFACTS_FIXTURES. These tests are marked ignored, so a plain `cargo test` shows them as not
//! run instead of as passed; started without the variable they fail. On the test machine, after
//! the fixtures are planted: `cargo test -- --include-ignored` from an elevated prompt.

use std::path::{Path, PathBuf};

use super::reg::{Key, Root, Value, View};
use super::{acl, sign};
use crate::clock::Budget;
use crate::perm::writers;

fn dir() -> PathBuf {
    PathBuf::from(std::env::var_os("HUNTFACTS_FIXTURES").expect("these tests need the planted fixtures: run .github\\fixtures.ps1 on a throw-away test machine and set HUNTFACTS_FIXTURES"))
}

fn rights_of(path: &Path, sid: &str) -> Option<Vec<&'static str>> {
    writers(&acl::read(path).unwrap()).into_iter().find(|w| w.sid == sid).map(|w| w.rights)
}

#[test]
#[ignore = "needs the planted fixtures: .github\\fixtures.ps1 on a throw-away test machine"]
fn planted_permissions() {
    let d = dir();
    // A folder Users may modify, a file Everyone has full control of, and a folder closed to both.
    assert!(rights_of(&d.join("open"), "S-1-5-32-545").is_some_and(|r| r.contains(&"write") && r.contains(&"append")), "{:?}", acl::read(&d.join("open")));
    assert!(rights_of(&d.join("everyone.txt"), "S-1-1-0").is_some_and(|r| r.contains(&"write") && r.contains(&"change-permissions")));
    let closed = acl::read(&d.join("closed")).unwrap();
    assert!(!writers(&closed).iter().any(|w| w.sid == "S-1-5-32-545" || w.sid == "S-1-1-0"), "{closed:?}");
}

#[test]
#[ignore = "needs the planted fixtures: .github\\fixtures.ps1 on a throw-away test machine"]
fn planted_signatures() {
    let d = dir();
    // A Windows program under another name in another folder is still the same signed file.
    let renamed = sign::check(&d.join("renamed.exe")).unwrap();
    assert!(renamed.trusted() && renamed.signer.as_deref().is_some_and(|s| s.contains("Microsoft")), "{renamed:?}");
    // The same kind of file with one byte changed: Microsoft's name is still on it, and it is not trusted.
    let tampered = sign::check(&d.join("tampered.dll")).unwrap();
    assert!(!tampered.trusted(), "{tampered:?}");
}

#[test]
#[ignore = "needs the planted fixtures: .github\\fixtures.ps1 on a throw-away test machine"]
fn planted_registry_values() {
    let _ = dir();
    let k = Key::open(Root::Machine, r"SOFTWARE\HuntFactsFixture", View::Native64).unwrap().expect("the fixture key");
    assert_eq!(k.value("Text").unwrap(), Some(Value::Str("plain text".into())));
    assert_eq!(k.value("Expand").unwrap(), Some(Value::Expand(r"%SystemRoot%\x".into())));
    assert_eq!(k.value("Multi").unwrap(), Some(Value::Multi(vec!["one".into(), "two".into()])));
    assert_eq!(k.value("Dword").unwrap(), Some(Value::Dword(0xDEAD_BEEF)));
    assert_eq!(k.value("Qword").unwrap(), Some(Value::Qword(0x0123_4567_89AB_CDEF)));
    assert_eq!(k.value("Binary").unwrap(), Some(Value::Binary(vec![1, 2, 3, 255])));
    assert_eq!(k.string("View").as_deref(), Some("64"));
    // A value far larger than the first buffer comes back whole.
    assert_eq!(k.string("Long").map(|s| s.len()), Some(5000));
    assert_eq!(k.subkeys().unwrap(), ["Alpha", "beta", "Gamma"]);
    let names: Vec<String> = k.values().unwrap().into_iter().map(|(n, _)| n).collect();
    assert_eq!(names, ["Binary", "Dword", "Expand", "Long", "Multi", "Qword", "Text", "View"]);
    // The 32-bit view holds a different key of the same name.
    let k32 = Key::open(Root::Machine, r"SOFTWARE\HuntFactsFixture", View::Wow32).unwrap().expect("the 32-bit fixture key");
    assert_eq!(k32.string("View").as_deref(), Some("32"));
    assert_eq!(k32.value("Text").unwrap(), None);
}

#[test]
#[ignore = "needs the planted fixtures: .github\\fixtures.ps1 on a throw-away test machine"]
fn planted_junction_is_not_followed() {
    let d = dir();
    let mut seen = Vec::new();
    let w = crate::walk::walk(&d.join("tree"), 10, &Budget::new(30), |e| {
        seen.push((e.path.file_name().unwrap().to_string_lossy().to_string(), e.link));
        true
    });
    // tree\real\inside.txt and tree\junction -> tree\real: the junction is listed as a link, and
    // inside.txt is seen once, through the real folder only.
    assert!(seen.contains(&("junction".to_string(), true)) && seen.contains(&("real".to_string(), false)), "{seen:?}");
    assert_eq!(seen.iter().filter(|(n, _)| n == "inside.txt").count(), 1, "{seen:?}");
    assert_eq!(w.error_count, 0, "{:?}", w.errors);
}

#[test]
#[ignore = "needs the planted fixtures: .github\\fixtures.ps1 on a throw-away test machine"]
fn planted_identity() {
    let _ = dir();
    use crate::identity::{judge, sid_origin};
    let mut errors = Vec::new();
    let f = super::ident::collect(&mut errors);
    let machine = f.machine_sid.as_deref();
    let nopw = f.accounts.iter().find(|a| a.name == "hf_nopw").expect("hf_nopw");
    assert!(nopw.enabled && !nopw.password_required && nopw.last_logon.is_none(), "{nopw:?}");
    let admin = f.accounts.iter().find(|a| a.name == "hf_admin").expect("hf_admin");
    assert!(admin.enabled && admin.password_required && admin.password_never_expires && admin.password_age_days == Some(0), "{admin:?}");
    let (nopw_sid, admin_sid) = (nopw.sid.clone().unwrap(), admin.sid.clone().unwrap());
    assert_eq!(sid_origin(&admin_sid, machine), "local");

    let group = |sid: &str| f.groups.iter().find(|g| g.sid.as_deref() == Some(sid)).unwrap_or_else(|| panic!("group {sid}"));
    let in_admins = group("S-1-5-32-544").members.iter().find(|m| m.sid == admin_sid).expect("hf_admin in Administrators");
    assert!(in_admins.kind == "user" && in_admins.name.as_deref().is_some_and(|n| n.ends_with("\\hf_admin")), "{in_admins:?}");
    assert!(!group("S-1-5-32-544").members.iter().any(|m| m.sid == nopw_sid));
    let rdp = group("S-1-5-32-555").members.iter().find(|m| m.sid == "S-1-5-11").expect("Authenticated Users in Remote Desktop Users");
    assert_eq!(rdp.kind, "well-known group");

    let rights = f.rights.as_ref().unwrap_or_else(|| panic!("rights: {errors:?}"));
    let debug = rights.iter().find(|r| r.name == "SeDebugPrivilege").unwrap();
    assert!(debug.holders.iter().any(|h| h.sid == nopw_sid) && debug.holders.iter().any(|h| h.sid == "S-1-5-32-544"), "{debug:?}");

    // And the judgement on the real facts names each planted fault.
    let found = judge(&f, crate::clock::unix_now());
    let evidence = |id: &str| found.iter().filter(|x| x.id == id).map(|x| format!("{} | {}", x.title, x.evidence)).collect::<Vec<_>>().join(" || ");
    assert!(evidence("HF-ID-NO-PASSWORD-REQUIRED").contains("hf_nopw"), "{found:?}");
    assert!(evidence("HF-ID-ADMIN-PASSWORD-NEVER-EXPIRES").contains("hf_admin"), "{found:?}");
    assert!(evidence("HF-ID-REMOTE-GROUP-BROAD").contains("S-1-5-11"), "{found:?}");
    let right = evidence("HF-ID-RIGHT-UNEXPECTED");
    assert!(right.contains("SeDebugPrivilege") && right.contains(&nopw_sid), "{found:?}");
    assert!(!found.iter().any(|x| x.id == "HF-ID-ADMINS-BROAD-GROUP"), "{found:?}");
    // A right outside the judged eleven, given to the plain account: listed, and pointed out.
    let shutdown = rights.iter().find(|r| r.name == "SeRemoteShutdownPrivilege").unwrap();
    assert!(shutdown.holders.iter().any(|h| h.sid == nopw_sid), "{shutdown:?}");
    let by_hand = evidence("HF-ID-RIGHT-GIVEN-BY-HAND");
    assert!(by_hand.contains("SeRemoteShutdownPrivilege") && by_hand.contains(&nopw_sid) && !by_hand.contains("SeDebugPrivilege"), "{found:?}");
    // Windows itself says these are plain local accounts; the built-in ones have no password time.
    assert!(nopw.source == "local" && admin.source == "local", "{nopw:?} {admin:?} {errors:?}");
    assert!(f.accounts.iter().find(|a| a.rid == 501).unwrap().password_age_days.is_none());
}

#[test]
#[ignore = "needs the planted fixtures: .github\\fixtures.ps1 on a throw-away test machine"]
fn planted_defences() {
    let d = dir();
    use crate::defence::{judge, reasons};
    let mut errors = Vec::new();
    let f = super::defend::collect(&mut errors);
    let ex = f.exclusions.as_ref().unwrap_or_else(|| panic!("exclusions: {errors:?}"));
    // Set the way Group Policy sets it: found whether or not Defender itself is manageable here.
    assert!(ex.iter().any(|e| e.kind == "path" && e.source == "policy" && e.value == r"C:\hf-policy-excluded" && e.exists == Some(false)), "{ex:?} {errors:?}");
    assert!(d.join("defender.ok").exists(), "the Defender fixtures were not planted (see the fixtures step); a green run must mean they were tested");

    let find = |kind: &str, ends: &str| ex.iter().find(|e| e.kind == kind && e.source == "local" && e.value.to_lowercase().ends_with(ends)).unwrap_or_else(|| panic!("{kind} {ends}: {ex:?}"));
    let why = |e| reasons(e).into_iter().map(|(t, _)| t).collect::<Vec<_>>();
    // A folder Users can write to: said so, with who. The closed one: there, and nothing against it.
    let open = find("path", "excluded-open");
    assert!(open.exists == Some(true) && open.writers.iter().any(|w| w.contains("S-1-5-32-545")) && why(open).contains(&"it can be written to without administrator rights"), "{open:?}");
    let closed = find("path", "excluded-closed");
    assert!(closed.exists == Some(true) && closed.writers.is_empty() && why(closed).is_empty(), "{closed:?}");
    assert!(why(ex.iter().find(|e| e.kind == "extension" && e.value.trim_start_matches('.').eq_ignore_ascii_case("ps1")).expect("ps1")).contains(&"a file type that is a program or script"));
    assert!(why(ex.iter().find(|e| e.kind == "extension" && e.value.trim_start_matches('.').eq_ignore_ascii_case("hfx")).expect("hfx")).is_empty());
    assert_eq!(why(find("process", "powershell.exe")).len(), 2);
    assert!(find("asr", "asr.exe").exists == Some(false));

    let rule = f.asr.iter().find(|r| r.id == "d4f940ab-401b-4efc-aadc-ad5f3c50688a").unwrap_or_else(|| panic!("ASR rule: {:?} {errors:?}", f.asr));
    assert_eq!((rule.action, rule.source), (2, "local"));
    assert!(f.threats.iter().any(|t| t.threat == "2147519003" && t.action == 6), "{:?} {errors:?}", f.threats);

    let found = judge(&f, crate::clock::unix_now());
    let evidence = |id: &str| found.iter().filter(|x| x.id == id).map(|x| format!("{:?} | {}", x.severity, x.evidence)).collect::<Vec<_>>().join(" || ");
    assert!(evidence("HF-DEF-EXCLUSIONS").contains("excluded-closed") && evidence("HF-DEF-EXCLUSIONS").contains("hf-fixture.exe"), "{found:?}");
    let risky = evidence("HF-DEF-EXCLUSION-RISKY");
    assert!(risky.starts_with("High") && risky.contains("excluded-open") && risky.contains("powershell.exe") && !risky.contains("excluded-closed") && !risky.contains("hfx"), "{risky}");
    assert!(evidence("HF-DEF-THREAT-ALLOWED").contains("threat 2147519003 = allow"), "{found:?}");
}
