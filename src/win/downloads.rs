//! Recent files in the folders downloads land in, with their Mark of the Web and signature; and
//! named data streams under the user folders. Files are read (first bytes, the mark's small text
//! stream); nothing is written, and cloud-only files are never opened.

use std::ffi::c_void;
use std::io::Read;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Storage::FileSystem::{FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard, WIN32_FIND_STREAM_DATA};

use super::reg::{Key, Root, View};
use super::{from_wide, sign, wide};
use crate::clock::Budget;
use crate::downloads::{kind_of, ordinary_stream, parse_zone, stream_content, Facts, File, Stream};
use crate::harden::expand;
use crate::walk::walk;

/// Every user profile's folder.
fn profiles() -> Vec<PathBuf> {
    let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let Ok(Some(list)) = Key::open(Root::Machine, base, View::Native64) else { return Vec::new() };
    list.subkeys()
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-"))
        .filter_map(|sid| Key::open(Root::Machine, &format!("{base}\\{sid}"), View::Native64).ok().flatten().and_then(|k| k.string("ProfileImagePath")))
        .map(|p| PathBuf::from(expand(&p, &|n| std::env::var(n).ok())))
        .filter(|p| p.is_dir())
        .collect()
}

fn head(path: &Path, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    let got = std::fs::File::open(path).and_then(|mut f| f.read(&mut buf)).unwrap_or(0);
    buf.truncate(got);
    buf
}

/// The Mark of the Web, read from the file's own small stream.
fn zone(path: &Path) -> (Option<u32>, Option<String>) {
    let mut name = path.as_os_str().to_os_string();
    name.push(":Zone.Identifier");
    match std::fs::read(PathBuf::from(name)) {
        Ok(bytes) if bytes.len() < 64 * 1024 => parse_zone(&String::from_utf8_lossy(&bytes)),
        _ => (None, None),
    }
}

pub fn recent(days: u32, budget: &Budget, errors: &mut Vec<String>) -> Facts {
    let mut f = Facts { days, ..Default::default() };
    let since = crate::clock::unix_now().saturating_sub(u64::from(days) * 86_400);
    let mut places: Vec<(PathBuf, usize)> = Vec::new();
    for p in profiles() {
        places.push((p.join("Downloads"), 2));
        places.push((p.join("Desktop"), 1));
        places.push((p.join(r"AppData\Local\Temp"), 1));
        places.push((p.join(r"AppData\Local\Microsoft\Windows\INetCache\Content.Outlook"), 2));
        // Chat and collaboration apps: each keeps received files in its own folder.
        places.push((p.join(r"AppData\Local\Packages\Microsoft.SkypeApp_kzf8qxf38zg5c\LocalState\Downloads"), 2));
        places.push((p.join(r"Downloads\Telegram Desktop"), 2));
        // Teams (new): files land in Downloads by default (already covered).
        // Teams (classic): received files in a per-thread cache.
        places.push((p.join(r"AppData\Local\Microsoft\Teams\Downloads"), 2));
        // Slack: downloaded files.
        places.push((p.join(r"AppData\Local\Slack\downloads"), 2));
        // Discord: cached attachments.
        places.push((p.join(r"AppData\Local\Discord\downloads"), 2));
        // Signal: received files.
        places.push((p.join(r"AppData\Local\Signal\downloads"), 2));
    }
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    places.push((PathBuf::from(format!(r"{drive}\Users\Public")), 2));
    places.push((PathBuf::from(format!(r"{drive}\PerfLogs")), 1));
    // The root of each fixed drive, and only what lies directly in it: every user can put a
    // file there on a stock Windows, and nothing an installer makes belongs there. Looked at
    // first, so the few files there get their signatures checked before the limit is reached.
    let roots: Vec<PathBuf> = super::fixed_drives().into_iter().map(|d| d.0).collect();
    for root in &roots {
        places.insert(0, (root.clone(), 0));
    }
    let mut checked = 0u32;
    let mut hashed = 0u32;
    let mut unreadable = 0u64;
    recycle_bins(&mut f, since, budget);
    for (root, depth) in places {
        if !root.is_dir() {
            continue;
        }
        let w = walk(&root, depth, budget, |e| {
            if e.is_dir || e.link {
                return !e.link;
            }
            f.scanned += 1;
            let when = e.modified.unwrap_or(0).max(e.created.unwrap_or(0));
            if when < since {
                return true;
            }
            let name = e.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            // Windows' own files in a drive's root (the page and hibernation files and their like) are not arrivals.
            if depth == 0 && crate::downloads::windows_root_file(&name) {
                return true;
            }
            // A cloud-only file is judged by its name alone: opening it would download it.
            let first = if e.cloud_only || e.len == 0 { Vec::new() } else { head(&e.path, 8) };
            let (kind, mismatch) = kind_of(&name, &first);
            if kind.is_empty() {
                f.other_recent += 1;
                return true;
            }
            let (zone, from) = if e.cloud_only { (None, None) } else { zone(&e.path) };
            let mut file = File { path: e.path.display().to_string(), len: e.len, when, kind, mismatch, zone, from, signature: "", signer: None, sha256: None };
            if matches!(kind, "program" | "installer") && !e.cloud_only {
                file.signature = "not checked";
                // Signature checks cost time: the first 300 recent programs get one.
                if checked < 300 {
                    checked += 1;
                    if let Ok(sig) = sign::check(&e.path) {
                        (file.signature, file.signer) = (sig.kind.name(), sig.signer);
                    }
                }
            }
            // Without a trusted signature the file's hash is what identifies it (the first 60, up to 256 MB each).
            if matches!(file.signature, "unsigned" | "untrusted") && hashed < 60 && e.len <= 256 * 1024 * 1024 {
                hashed += 1;
                file.sha256 = super::hash::sha256_file(&e.path).ok();
            }
            // Signed by a trusted maker and not downloaded: an installer's own unpacked files. Counted.
            // Never one with a misleading name: that is reported whoever signed it.
            if matches!(file.signature, "embedded" | "catalog") && file.zone.is_none() && !file.mismatch && crate::downloads::name_trick(&name).is_none() {
                f.signed_unmarked += 1;
                return true;
            }
            f.files.push(file);
            true
        });
        unreadable += w.error_count;
        f.out_of_time |= w.out_of_time;
    }
    if unreadable > 0 {
        errors.push(format!("{unreadable} folder(s) or file(s) in the download places could not be read (other users' folders need administrator)"));
    }
    f.files.sort_by(|a, b| b.when.cmp(&a.when).then(a.path.cmp(&b.path)));
    f
}

/// Programs and scripts in every user's Recycle Bin on every fixed drive letter, deleted since
/// `since`. Only the small record files are read, never the deleted files themselves.
fn recycle_bins(f: &mut Facts, since: u64, budget: &Budget) {
    for letter in b'A'..=b'Z' {
        let root = PathBuf::from(format!(r"{}:\$Recycle.Bin", letter as char));
        let Ok(users) = std::fs::read_dir(&root) else { continue };
        for user in users.flatten().map(|e| e.path()).filter(|p| p.is_dir()) {
            // The folder is named for the account's SID: show the name with it.
            let by = super::acl::display(&user.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
            let Ok(items) = std::fs::read_dir(&user) else { continue };
            for item in items.flatten().map(|e| e.path()) {
                let name = item.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                if !name.starts_with("$I") || std::fs::metadata(&item).map_or(true, |m| m.len() > 4096) {
                    continue;
                }
                let Some((path, len, when)) = std::fs::read(&item).ok().and_then(|b| crate::downloads::parse_recycle_info(&b)) else { continue };
                if when < since {
                    continue;
                }
                // The deleted thing itself lies beside its record, as $R with the same ending.
                let kept = user.join(format!("$R{}", &name[2..]));
                if std::fs::symlink_metadata(&kept).is_ok_and(|m| m.is_dir()) {
                    // A deleted folder: what kinds of file are in it, by name alone. Nothing is opened.
                    let (mut files, mut programs) = (0u64, 0u64);
                    walk(&kept, 8, budget, |e| {
                        if !e.is_dir {
                            files += 1;
                            let kind = kind_of(&e.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), &[]).0;
                            programs += u64::from(!kind.is_empty() && kind != "archive");
                        }
                        !e.link
                    });
                    if programs > 0 && f.deleted.len() < 500 {
                        f.deleted.push(crate::downloads::Deleted { path, len, when, kind: "folder", files, programs, by: by.clone() });
                    } else {
                        f.deleted_other += 1;
                    }
                    continue;
                }
                let kind = kind_of(path.rsplit('\\').next().unwrap_or(&path), &[]).0;
                if !kind.is_empty() && kind != "archive" && f.deleted.len() < 500 {
                    f.deleted.push(crate::downloads::Deleted { path, len, when, kind, files: 0, programs: 0, by: by.clone() });
                } else {
                    f.deleted_other += 1;
                }
            }
        }
    }
    f.deleted.sort_by(|a, b| b.when.cmp(&a.when).then(a.path.cmp(&b.path)));
}

/// The named streams of one file or folder: (name as Windows gives it, size).
pub(crate) fn streams_of(path: &Path) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let w = wide(path);
    // SAFETY: the path is NUL-terminated; `data` is a valid buffer of the type the call fills;
    // the handle is closed once, here.
    unsafe {
        let mut data: WIN32_FIND_STREAM_DATA = std::mem::zeroed();
        let h = FindFirstStreamW(w.as_ptr(), FindStreamInfoStandard, &mut data as *mut _ as *mut c_void, 0);
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return out;
        }
        loop {
            out.push((from_wide(&data.cStreamName), data.StreamSize.max(0) as u64));
            if FindNextStreamW(h, &mut data as *mut _ as *mut c_void) == 0 {
                break;
            }
        }
        FindClose(h);
    }
    out
}

/// Named streams under every user profile and the shared data folders; with `full`, on every
/// fixed NTFS drive instead (Windows' own component store is left out: it holds hundreds of
/// thousands of files that only Windows writes).
pub fn streams(budget: &Budget, errors: &mut Vec<String>, full: bool) -> Facts {
    let mut f = Facts::default();
    let mut roots = profiles();
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    roots.push(PathBuf::from(format!(r"{drive}\Users\Public")));
    roots.push(PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| format!(r"{drive}\ProgramData"))));
    let depth = if full { 40 } else { 12 };
    if full {
        // Streams exist only on NTFS (and ReFS): other drives are named as not searched.
        let drives = super::fixed_drives();
        roots = drives.iter().filter(|d| matches!(d.1.as_str(), "NTFS" | "ReFS")).map(|d| d.0.clone()).collect();
        f.whole_drives = roots.iter().map(|r| r.display().to_string()).collect();
        for (root, fs) in drives.iter().filter(|d| !matches!(d.1.as_str(), "NTFS" | "ReFS")) {
            errors.push(format!("{} was not searched: its file system ({}) has no named streams", root.display(), if fs.is_empty() { "not named by Windows" } else { fs }));
        }
    }
    let mut unreadable = 0u64;
    for root in roots {
        let w = walk(&root, depth, budget, |e| {
            if e.link {
                return false;
            }
            // Package caches hold millions of files and nothing of the user's.
            let lower = e.path.to_string_lossy().to_lowercase();
            if e.is_dir && (lower.ends_with(r"\node_modules") || lower.ends_with(r"\.git") || lower.ends_with(r"\windowsapps") || lower.ends_with(r"\packages") && lower.contains(r"\appdata\local\") || lower.ends_with(r"\windows\winsxs") || lower.ends_with(r"\windows\servicing")) {
                return false;
            }
            if e.cloud_only {
                return true;
            }
            f.scanned += 1;
            for (name, len) in streams_of(&e.path) {
                if ordinary_stream(&name) {
                    if name != "::$DATA" {
                        f.ordinary_streams += 1;
                    }
                    continue;
                }
                let short = name.strip_suffix(":$DATA").unwrap_or(&name);
                let mut full = e.path.as_os_str().to_os_string();
                full.push(short);
                let first = if len == 0 { Vec::new() } else { head(Path::new(&full), 2048) };
                if f.streams.len() < 2000 {
                    f.streams.push(Stream { path: format!("{}{}", e.path.display(), crate::downloads::visible(short)), len, content: stream_content(&first) });
                }
            }
            true
        });
        unreadable += w.error_count;
        f.out_of_time |= w.out_of_time;
        if f.out_of_time {
            break;
        }
    }
    if unreadable > 0 {
        errors.push(format!("{unreadable} folder(s) or file(s) could not be read"));
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stream_is_found_and_read() {
        let dir = std::env::temp_dir().join(format!("huntfacts-ads-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("note.txt");
        std::fs::write(&file, "plain").unwrap();
        // Needs NTFS, as every Windows system drive is: on anything else this test fails instead of passing on nothing.
        {
            std::fs::write(format!("{}:hidden", file.display()), b"MZ\x90\0payload").expect("a named stream can be written (the temporary folder must be on NTFS)");
            std::fs::write(format!("{}:Zone.Identifier", file.display()), "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://dl.example/x?k=1\r\n").unwrap();
            let names: Vec<String> = streams_of(&file).into_iter().map(|s| s.0).collect();
            assert!(names.contains(&":hidden:$DATA".to_string()) && names.contains(&":Zone.Identifier:$DATA".to_string()), "{names:?}");
            assert_eq!(zone(&file), (Some(3), Some("https://dl.example".into())));
            assert_eq!(stream_content(&head(Path::new(&format!("{}:hidden", file.display())), 2048)), "program");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
