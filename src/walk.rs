//! The file walker every file section uses, with the scan rules in one place:
//! - links and junctions are reported, never followed (no loops, no wandering onto other volumes);
//! - cloud-only files (OneDrive and similar placeholders) are reported and marked, so a caller
//!   never opens one: opening it would download it;
//! - what cannot be read is counted with its reason and the walk goes on;
//! - the time budget is asked between entries.

use std::fs;
use std::path::{Path, PathBuf};

use crate::clock::Budget;

#[derive(Debug)]
pub struct Entry {
    pub path: PathBuf,
    pub is_dir: bool,
    pub len: u64,
    /// A symbolic link, junction or other reparse point. Not followed.
    pub link: bool,
    /// The content is not on this disk. Do not open.
    pub cloud_only: bool,
    /// Seconds since 1970, when the file system gave them.
    pub modified: Option<u64>,
    pub created: Option<u64>,
}

#[derive(Debug, Default)]
pub struct Walked {
    pub entries: u64,
    pub out_of_time: bool,
    /// Up to 50 "path: reason" lines, and the full count.
    pub errors: Vec<String>,
    pub error_count: u64,
}

impl Walked {
    fn error(&mut self, path: &Path, e: &std::io::Error) {
        self.error_count += 1;
        if self.errors.len() < 50 {
            self.errors.push(format!("{}: {e}", path.display()));
        }
    }
}

#[cfg(windows)]
fn flags(md: &fs::Metadata) -> (bool, bool) {
    use std::os::windows::fs::MetadataExt;
    // FILE_ATTRIBUTE_REPARSE_POINT; OFFLINE, RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS.
    let a = md.file_attributes();
    (a & 0x400 != 0, a & (0x1000 | 0x4_0000 | 0x40_0000) != 0)
}

#[cfg(not(windows))]
fn flags(md: &fs::Metadata) -> (bool, bool) {
    (md.file_type().is_symlink(), false)
}

fn secs(t: std::io::Result<std::time::SystemTime>) -> Option<u64> {
    t.ok()?.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// Walk `root` to `max_depth` folders below it (0 = only what is directly in it), calling `visit`
/// for every entry. `visit` returns false for a folder it does not want entered.
pub fn walk(root: &Path, max_depth: usize, budget: &Budget, mut visit: impl FnMut(&Entry) -> bool) -> Walked {
    let mut w = Walked::default();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                w.error(&dir, &e);
                continue;
            }
        };
        // Sorted, so two runs over the same folder report in the same order.
        let mut items: Vec<_> = rd.filter_map(|r| r.map_err(|e| w.error(&dir, &e)).ok()).map(|d| d.path()).collect();
        items.sort();
        let mut subdirs = Vec::new();
        for path in items {
            if budget.expired() {
                w.out_of_time = true;
                return w;
            }
            // Of the entry itself, not of what a link points at.
            let md = match fs::symlink_metadata(&path) {
                Ok(md) => md,
                Err(e) => {
                    w.error(&path, &e);
                    continue;
                }
            };
            let (link, cloud_only) = flags(&md);
            let e = Entry { is_dir: md.is_dir(), len: md.len(), link, cloud_only, modified: secs(md.modified()), created: secs(md.created()), path };
            w.entries += 1;
            if visit(&e) && e.is_dir && !e.link && depth < max_depth {
                subdirs.push((e.path, depth + 1));
            }
        }
        // Reversed onto the stack so folders come off it in name order.
        stack.extend(subdirs.into_iter().rev());
    }
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(root: &Path, depth: usize) -> (Vec<String>, Walked) {
        let mut seen = Vec::new();
        let w = walk(root, depth, &Budget::new(60), |e| {
            seen.push(format!("{}{}", e.path.strip_prefix(root).unwrap().display(), if e.link { "@" } else { "" }).replace('\\', "/"));
            !e.path.ends_with("skipme")
        });
        (seen, w)
    }

    #[test]
    fn rules() {
        let root = std::env::temp_dir().join(format!("huntfacts-walk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("a/deep/deeper")).unwrap();
        fs::create_dir_all(root.join("skipme/inside")).unwrap();
        fs::write(root.join("a/file.txt"), b"12345").unwrap();
        fs::write(root.join("a/deep/deeper/bottom"), b"").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&root, root.join("a/loop")).unwrap();

        let (seen, w) = names(&root, 10);
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut want = vec!["a", "skipme", "a/deep", "a/file.txt", "a/deep/deeper", "a/deep/deeper/bottom"];
        #[cfg(unix)]
        want.insert(4, "a/loop@"); // reported as a link, and not entered: the walk ends
        assert_eq!(seen, want);
        assert_eq!((w.entries as usize, w.out_of_time, w.error_count), (want.len(), false, 0));

        // Depth 1: what is in the root and in its folders, nothing below.
        let (seen, _) = names(&root, 1);
        assert!(seen.contains(&"a/deep".to_string()) && !seen.iter().any(|s| s.contains("deeper")), "{seen:?}");

        // No time left: stops at once and says so. A folder that is not there: an error, not a panic.
        assert!(walk(&root, 10, &Budget::new(0), |_| true).out_of_time);
        let w = walk(&root.join("nope"), 1, &Budget::new(60), |_| true);
        assert_eq!((w.entries, w.error_count, w.errors.len()), (0, 1, 1));
        fs::remove_dir_all(&root).unwrap();
    }
}
