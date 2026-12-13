//! Known vulnerable and malicious drivers by the SHA-256 of the file, from the LOLDrivers
//! project (https://www.loldrivers.io, Apache License 2.0; see NOTICE). The list is built into
//! the program and is as old as `LIST_DATE`: a match is proof, no match is not (a newer sample,
//! or the same driver signed again, has another hash).

/// The day the list was taken.
pub const LIST_DATE: &str = "2026-12-09";

/// One line per sample, sorted by hash: hash, "vulnerable" or "malicious", file name, CVE.
const LIST: &str = include_str!("../data/loldrivers.tsv");

#[derive(Clone, Debug, PartialEq)]
pub struct Known {
    pub malicious: bool,
    /// The file name the list has for this sample; may be empty.
    pub name: &'static str,
    /// A CVE number where the list gives one; may be empty.
    pub cve: &'static str,
}

pub fn count() -> usize {
    LIST.lines().count()
}

/// Whether this exact file is on the list. `sha256` in hex, either case.
pub fn lookup(sha256: &str) -> Option<Known> {
    let want = sha256.trim().to_lowercase();
    if want.len() != 64 {
        return None;
    }
    let lines: Vec<&'static str> = LIST.lines().collect();
    let i = lines.binary_search_by(|l| l.get(..64).unwrap_or("").cmp(want.as_str())).ok()?;
    let mut f = lines[i].split('\t');
    let (_, kind, name, cve) = (f.next()?, f.next()?, f.next().unwrap_or(""), f.next().unwrap_or(""));
    Some(Known { malicious: kind == "malicious", name, cve })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list() {
        // Well-formed and sorted, or the search above would miss entries.
        let lines: Vec<&str> = LIST.lines().collect();
        assert!(lines.len() > 2000, "{}", lines.len());
        assert!(lines.iter().all(|l| l.split('\t').count() == 4 && l.split('\t').next().is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))));
        assert!(lines.windows(2).all(|w| w[0][..64] < w[1][..64]));
        // A sample seen loaded on a real PC (MsIo64.sys from a lighting suite), in either case.
        let k = lookup("A7261F13F11C3B845C27CFEEB1CDC6A9400090CEBD8E5ADBF8C506C1FD9811DE").unwrap();
        assert_eq!((k.malicious, k.name), (false, "msio64.sys"));
        // A file of the same name with another hash is not on it, nor is nonsense.
        assert_eq!(lookup("e8be57f7ebdaa6a1dca95f90ba2e39be689eb080d0c30979219d286c1e6607c8"), None);
        assert_eq!(lookup("not a hash"), None);
        assert!(lines.iter().any(|l| l.contains("\tmalicious\t")));
    }
}
