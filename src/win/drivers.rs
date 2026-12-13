//! Every kernel driver Windows has a service entry for: file, state, signature, version
//! information, and who can change the file. Registry, service manager and file reads only.

use std::path::Path;

use super::reg::{Key, Root, View};
use super::{acl, sign, svc, version};
use crate::clock::Budget;
use crate::drivers::{file_path, Driver, Facts};
use crate::perm;

/// Find the driver's device by the names such drivers usually give it (the service's name, the
/// file's name) and read who may open it. Only the permissions are asked for.
fn device(d: &mut Driver) {
    let stem = Path::new(&d.path).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let mut names = vec![d.name.clone(), stem.clone(), stem.trim_end_matches("64").to_string(), stem.trim_end_matches("_x64").to_string()];
    names.retain(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
    names.dedup();
    for name in names {
        if let Ok(sec) = acl::read(Path::new(&format!(r"\\.\{name}"))) {
            // Read or write access is enough to send the driver requests.
            let mut who: Vec<String> = perm::readers(&sec).into_iter().chain(perm::putters(&sec)).map(|w| acl::display(&w.sid)).collect();
            who.sort();
            who.dedup();
            (d.device, d.device_openers) = (Some(name), who);
            return;
        }
    }
}

pub fn collect(budget: &Budget, errors: &mut Vec<String>) -> Facts {
    let mut f = Facts { blocklist: Key::open(Root::Machine, r"SYSTEM\CurrentControlSet\Control\CI\Config", View::Native64).ok().flatten().and_then(|k| k.dword("VulnerableDriverBlocklistEnable")), ..Default::default() };
    let base = r"SYSTEM\CurrentControlSet\Services";
    let services = match Key::open(Root::Machine, base, View::Native64) {
        Ok(Some(k)) => k,
        Ok(None) => return f,
        Err(e) => {
            errors.push(format!("drivers: {e}"));
            return f;
        }
    };
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    for name in services.subkeys().unwrap_or_default() {
        let Ok(Some(k)) = Key::open(Root::Machine, &format!("{base}\\{name}"), View::Native64) else { continue };
        // 1 = kernel driver, 2 = file system driver. Everything else is an ordinary service.
        if !matches!(k.dword("Type"), Some(1 | 2)) {
            continue;
        }
        if budget.expired() {
            f.out_of_time = true;
            break;
        }
        let path = file_path(&k.string("ImagePath").unwrap_or_default(), &name, &root);
        let file = Path::new(&path);
        // A folder this run may not look into (Windows\Temp without administrator) is not "missing".
        let exists = match std::fs::metadata(file) {
            Ok(m) => m.is_file(),
            Err(e) => e.kind() == std::io::ErrorKind::PermissionDenied,
        };
        let mut d = Driver { state: svc::state(&name), start: svc::start(&name).unwrap_or("unknown"), exists, signature: "not checked", name, path: path.clone(), ..Default::default() };
        if exists {
            if let Ok(sig) = sign::check(file) {
                d.signature = sig.kind.name();
                d.signer = sig.signer;
            }
            if let Some(v) = version::info(file) {
                (d.company, d.description, d.version) = (v.company, v.description, v.version);
            }
            if let Ok(sec) = acl::read(file) {
                d.writers = perm::putters(&sec).into_iter().map(|w| acl::display(&w.sid)).collect();
            }
        } else if let Some(folder) = file.parent().filter(|p| p.is_dir()) {
            // The file is gone: can somebody below administrator put one there?
            if let Ok(sec) = acl::read(folder) {
                d.folder_writers = perm::putters(&sec).into_iter().map(|w| acl::display(&w.sid)).collect();
            }
        }
        // Every driver that is not Windows' own is hashed, to look it up in the built-in list.
        if exists && !crate::drivers::windows_own(&d) {
            d.sha256 = super::hash::sha256_file(file).ok();
        }
        if d.state == "running" && crate::drivers::is_raw_access(&d) {
            device(&mut d);
        }
        f.drivers.push(d);
    }
    f.drivers.sort_by_key(|d| d.name.to_lowercase());
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine() {
        let f = collect(&Budget::new(120), &mut Vec::new());
        // Windows' own drivers are there, running, signed by Windows, and closed to users.
        let acpi = f.drivers.iter().find(|d| d.name.eq_ignore_ascii_case("ACPI")).expect("the ACPI driver");
        assert!(acpi.exists && acpi.state == "running" && crate::drivers::windows_own(acpi) && acpi.writers.is_empty() && acpi.company.contains("Microsoft"), "{acpi:?}");
        assert!(f.drivers.len() > 100 && !f.out_of_time);
    }
}
