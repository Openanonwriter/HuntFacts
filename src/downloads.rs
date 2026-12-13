//! Recently arrived files that can run or carry something that runs, in the folders downloads
//! land in, and named data streams hidden behind files. The judgement is here and is tested on
//! any machine. Documents, pictures and other personal files are counted, never listed: the aim
//! is what could have brought an intruder in, not what the user keeps.

use crate::model::{Finding, Severity};

#[derive(Clone, Debug, Default)]
pub struct File {
    pub path: String,
    pub len: u64,
    /// Seconds since 1970: the later of created and modified.
    pub when: u64,
    /// "program", "installer", "script", "disk image", "shortcut", "archive".
    pub kind: &'static str,
    /// The name says one thing and the content another: a program under a document's extension.
    pub mismatch: bool,
    /// Mark of the Web: 3 is the internet, 4 restricted sites. None: no mark.
    pub zone: Option<u32>,
    /// The site it came from: scheme and host only (the rest of an address can hold secrets).
    pub from: Option<String>,
    /// For programs and installers: "embedded", "catalog", "untrusted", "unsigned", "not checked".
    pub signature: &'static str,
    pub signer: Option<String>,
    /// SHA-256 of the file, for programs without a trusted signature: what to look up elsewhere.
    pub sha256: Option<String>,
}

/// A program or script that was deleted and is still in the Recycle Bin.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Deleted {
    /// Where it was before it was deleted.
    pub path: String,
    pub len: u64,
    /// Seconds since 1970.
    pub when: u64,
    /// As `File::kind`, judged by the name alone.
    pub kind: &'static str,
    /// For a deleted folder: how many files it holds and how many of them are programs or
    /// scripts (both zero for a deleted file).
    pub files: u64,
    pub programs: u64,
    /// Whose Recycle Bin: the SID of the user who deleted it.
    pub by: String,
}

/// One Recycle Bin record (a `$I...` file): where the file was, its size, when it was deleted.
/// Version 1 (Vista to 8.1) has a fixed 520-byte name; version 2 (Windows 10 and later) says
/// how long the name is.
pub fn parse_recycle_info(b: &[u8]) -> Option<(String, u64, u64)> {
    let q = |at: usize| b.get(at..at + 8).map(|x| u64::from_le_bytes(x.try_into().unwrap()));
    let (version, size, deleted) = (q(0)?, q(8)?, q(16)?);
    let name = match version {
        1 => b.get(24..)?,
        2 => {
            let chars = u32::from_le_bytes(b.get(24..28)?.try_into().ok()?) as usize;
            b.get(28..28 + chars.checked_mul(2)?)?
        }
        _ => return None,
    };
    let units: Vec<u16> = name.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect();
    let path = String::from_utf16_lossy(&units);
    // Windows counts time in 100-nanosecond steps from 1601.
    let unix = (deleted / 10_000_000).checked_sub(11_644_473_600)?;
    (!path.is_empty()).then_some((path, size, unix))
}

/// A named stream on a file or folder that is not one of the ordinary ones.
#[derive(Clone, Debug, Default)]
pub struct Stream {
    /// "C:\path\file.txt:name"
    pub path: String,
    pub len: u64,
    /// "program", "script", "text", "data".
    pub content: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub days: u32,
    pub files: Vec<File>,
    /// Programs and scripts deleted within the look-back window and still in a Recycle Bin.
    pub deleted: Vec<Deleted>,
    /// Deleted in the window and still in a Recycle Bin, but not listed: personal files, and
    /// folders with no program or script in them. Counted only.
    pub deleted_other: u64,
    /// The drives the stream search covered whole (`--ads full`); empty for the usual folders.
    pub whole_drives: Vec<String>,
    /// Recent files of other kinds (documents, pictures, ...), counted only.
    pub other_recent: u64,
    /// Recent programs with a trusted signature and no download mark (installers unpacking
    /// themselves into Temp, mostly), counted only.
    pub signed_unmarked: u64,
    pub streams: Vec<Stream>,
    /// Ordinary streams seen (Mark of the Web and other known ones), counted only.
    pub ordinary_streams: u64,
    pub scanned: u64,
    pub out_of_time: bool,
}

/// Files Windows itself keeps in the root of a drive: not arrivals, and some cannot be opened.
pub fn windows_root_file(name: &str) -> bool {
    let n = name.to_lowercase();
    matches!(n.as_str(), "pagefile.sys" | "hiberfil.sys" | "swapfile.sys" | "bootmgr" | "bootnxt" | "bootsect.bak" | "dumpstack.log" | "dumpstack.log.tmp" | "$winre_backup_partition.marker" | "desktop.ini")
}

fn ext(name: &str) -> String {
    name.rsplit_once('.').map(|x| x.1.to_lowercase()).unwrap_or_default()
}

/// What a file is, from its name and its first bytes. "" for what is not listed.
pub fn kind_of(name: &str, head: &[u8]) -> (&'static str, bool) {
    let e = ext(name);
    let program_ext = matches!(e.as_str(), "exe" | "dll" | "scr" | "com" | "pif" | "sys" | "cpl" | "ocx");
    if head.starts_with(b"MZ") {
        // A program whatever it is called; a mismatch when the name does not say so.
        return ("program", !program_ext && !matches!(e.as_str(), "msi" | "tmp" | "mui" | "node" | "pyd" | "bin" | "dat" | "efi" | "drv" | "ax" | "acm" | "tlb" | "winmd" | ""));
    }
    // Nothing to read (a deleted file's record, a cloud-only file): the name is all there is.
    if head.is_empty() && program_ext {
        return ("program", false);
    }
    let kind = match e.as_str() {
        "msi" | "msix" | "appx" | "msixbundle" | "appxbundle" | "msp" => "installer",
        "ps1" | "psm1" | "bat" | "cmd" | "vbs" | "vbe" | "js" | "jse" | "wsf" | "wsh" | "hta" | "jar" | "py" | "sct" | "reg" | "chm" => "script",
        "iso" | "img" | "vhd" | "vhdx" => "disk image",
        "lnk" | "url" | "scf" | "library-ms" | "search-ms" => "shortcut",
        "zip" | "7z" | "rar" | "cab" | "gz" | "tar" | "one" | "xll" | "docm" | "xlsm" | "pptm" => "archive",
        _ => "",
    };
    (kind, false)
}

/// Scheme and host of an address: "https://example.com". The path and query are dropped.
pub fn site(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    (!host.is_empty() && scheme.chars().all(|c| c.is_ascii_alphanumeric())).then(|| format!("{}://{}", scheme.to_lowercase(), host.to_lowercase()))
}

/// The Mark of the Web stream's text: (zone, site it came from).
pub fn parse_zone(text: &str) -> (Option<u32>, Option<String>) {
    let get = |key: &str| text.lines().find_map(|l| l.trim().strip_prefix(key)).map(str::trim);
    (get("ZoneId=").and_then(|v| v.parse().ok()), get("HostUrl=").and_then(site).or_else(|| get("ReferrerUrl=").and_then(site)))
}

/// Tricks in a name: a document's extension before the real one, a character that makes the
/// name read backwards, many spaces before the extension.
pub fn name_trick(name: &str) -> Option<&'static str> {
    if name.chars().any(|c| matches!(c, '\u{202E}' | '\u{202D}' | '\u{2066}'..='\u{2069}')) {
        return Some("a hidden character that reverses how the name reads");
    }
    if name.contains("     .") {
        return Some("spaces that push the real extension out of sight");
    }
    let lower = name.to_lowercase();
    let parts: Vec<&str> = lower.rsplitn(3, '.').collect();
    let runs = |e: &str| matches!(e, "exe" | "scr" | "com" | "pif" | "bat" | "cmd" | "vbs" | "js" | "hta" | "lnk" | "ps1" | "msi" | "jar" | "wsf");
    let doc = |e: &str| matches!(e.trim(), "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "rtf" | "jpg" | "jpeg" | "png" | "gif" | "zip" | "mp3" | "mp4" | "htm" | "html" | "csv");
    (parts.len() == 3 && runs(parts[0]) && doc(parts[1])).then_some("a document's extension in front of the real one")
}

/// A name with its invisible characters written out, so a report shows what a listing hides.
pub fn visible(name: &str) -> String {
    name.chars().map(|c| if invisible(c) { format!("<U+{:04X}>", c as u32) } else { c.to_string() }).collect()
}

fn invisible(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}' | '\u{00AD}') || (c.is_control() && c != '\t')
}

/// What a stream holds, from its first bytes.
pub fn stream_content(head: &[u8]) -> &'static str {
    if head.starts_with(b"MZ") {
        return "program";
    }
    let text = String::from_utf8_lossy(&head[..head.len().min(2048)]).to_lowercase();
    let printable = head.iter().take(512).filter(|b| b.is_ascii_graphic() || b.is_ascii_whitespace()).count() * 10 >= head.len().min(512) * 9;
    if ["powershell", "wscript", "<script", "function ", "cmd /c", "cmd.exe", "invoke-", "createobject", "#!/", "frombase64string", "eval("].iter().any(|w| text.contains(w)) {
        "script"
    } else if printable && !head.is_empty() {
        "text"
    } else {
        "data"
    }
}

/// Streams programs put on files for ordinary reasons.
pub fn ordinary_stream(name: &str) -> bool {
    let n = name.strip_suffix(":$DATA").unwrap_or(name).trim_start_matches(':').to_lowercase();
    n.is_empty()
        || matches!(n.as_str(), "zone.identifier" | "smartscreen" | "oecustomproperty" | "encryptable" | "favicon" | "afp_afpinfo" | "afp_resource" | "ms-properties" | "wofcompresseddata" | "$cmdtcid" | "$cmdznid" | "mbam.zone.identifier" | "com.apple.quarantine" | "com.apple.lastuseddate#ps" | "{4c8cc155-6c1e-11d1-8e41-00c04fb9386d}")
        || n.starts_with("com.dropbox.")
        || n.starts_with("\u{5}") // Office's summary streams
        || n.starts_with("win32app_")
        || n.starts_with("com.apple.")
}

fn finding(id: &'static str, severity: Severity, title: &str, evidence: String, why: &'static str, fix: &'static str, attack: &'static str, section: &'static str) -> Finding {
    Finding { id, severity, title: title.into(), evidence, why, fix, attack, section, shared: "" }
}

fn name_of(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

fn shown(f: &File) -> String {
    let from = match (&f.from, f.zone) {
        (Some(s), _) => format!("from {s}"),
        (None, Some(z)) if z >= 3 => "from the internet".into(),
        _ => "no download mark".into(),
    };
    let sig = match f.kind {
        "program" | "installer" => format!("; {}{}", f.signer.as_deref().map_or(f.signature.to_string(), |s| format!("signed by {s}")), f.sha256.as_ref().map_or(String::new(), |h| format!("; SHA-256 {h}"))),
        _ => String::new(),
    };
    format!("{} ({}; {from}{sig}; {})", f.path, f.kind, crate::clock::iso(f.when))
}

fn joined(mut v: Vec<String>, max: usize) -> String {
    let more = v.len().saturating_sub(max);
    v.truncate(max);
    if more > 0 {
        v.push(format!("and {more} more (DOWNLOAD lines in the report)"));
    }
    v.join(" | ")
}

pub fn judge(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    let s = "downloads";
    let web = |x: &File| x.zone.is_some_and(|z| z >= 3);
    let tricks: Vec<String> = f.files.iter().filter_map(|x| name_trick(name_of(&x.path)).map(|t| format!("{} ({t})", shown(x))).or_else(|| x.mismatch.then(|| format!("{} (a program under another kind of name)", shown(x))))).collect();
    if !tricks.is_empty() {
        out.push(finding(
            "HF-DL-DISGUISED",
            Severity::High,
            "Recent file(s) dressed up as something else",
            joined(tricks, 15),
            "A program named like a document, or with its real extension hidden, is made to be opened by mistake. Honest software has no reason to do it.",
            "Do not open it. Get its SHA-256 (HuntFacts.exe probe hash <file>) and look it up; find out how it arrived and whether it was run.",
            "T1036.007",
            s,
        ));
    }
    // A recent file whose hash is on the built-in list of vulnerable and malicious drivers.
    let listed: Vec<String> = f.files.iter().filter_map(|x| x.sha256.as_deref().and_then(crate::vulndrivers::lookup).map(|k| format!("{} (listed as {}{})", shown(x), if k.malicious { "malicious" } else { "vulnerable" }, if k.name.is_empty() { String::new() } else { format!(" {}", k.name) }))).collect();
    if !listed.is_empty() {
        out.push(finding(
            "HF-DL-KNOWN-BAD-DRIVER",
            Severity::High,
            "A recently arrived file is a known vulnerable or malicious driver",
            joined(listed, 10),
            "Intruders bring a signed driver with a known hole along, load it, and use it to switch off security software or take the kernel. A copy lying in a download or temporary folder is that step prepared, or a tool that ships such a driver.",
            "Find out what put it there. If no installed product explains it, treat the machine as attacked: check the drivers and events sections for the same file being loaded.",
            "T1068",
            s,
        ));
    }
    let gone: Vec<String> = f
        .deleted
        .iter()
        .map(|d| {
            let what = if d.kind == "folder" { format!("folder with {} file(s), {} of them programs or scripts", d.files, d.programs) } else { format!("{}; {} bytes", d.kind, d.len) };
            format!("{} ({what}; deleted {}; in the recycle bin of {})", d.path, crate::clock::iso(d.when), d.by)
        })
        .collect();
    if !gone.is_empty() {
        out.push(finding(
            "HF-DL-DELETED-PROGRAMS",
            Severity::Info,
            "Programs and scripts deleted lately that are still in the Recycle Bin",
            joined(gone, 20),
            "What was run and then thrown away is often what matters: a tool used once, an installer, a dropped script. The Recycle Bin keeps the file and where it was.",
            "Nothing to fix by itself. A file nobody remembers can be restored to a safe place and its SHA-256 looked up.",
            "T1070.004",
            s,
        ));
    }
    let unsigned: Vec<String> = f.files.iter().filter(|x| matches!(x.kind, "program" | "installer") && web(x) && matches!(x.signature, "unsigned" | "untrusted")).map(shown).collect();
    if !unsigned.is_empty() {
        out.push(finding(
            "HF-DL-UNSIGNED-FROM-INTERNET",
            Severity::Medium,
            "Recent program(s) from the internet without a trusted signature",
            joined(unsigned, 15),
            "Nothing vouches for who made these. Small free tools look like this; so does most malware that arrives by download.",
            "For each: is the site the maker's own, was it wanted, was it run. Look the SHA-256 up if in doubt, and delete what is not needed.",
            "T1204.002",
            s,
        ));
    }
    let carriers: Vec<String> = f.files.iter().filter(|x| matches!(x.kind, "script" | "disk image" | "shortcut") && web(x)).map(shown).collect();
    if !carriers.is_empty() {
        out.push(finding(
            "HF-DL-CARRIER-FROM-INTERNET",
            Severity::Medium,
            "Recent script(s), disk image(s) or shortcut(s) from the internet",
            joined(carriers, 15),
            "These are the usual wrappers for an intruder's first step: a script runs at a double-click, a disk image hides its contents from the download mark, a shortcut can start any command.",
            "For each: was it expected, and from whom. Open scripts in a text editor, not by double-click.",
            "T1204.002",
            s,
        ));
    }
    let unmarked: Vec<String> = f.files.iter().filter(|x| matches!(x.kind, "program" | "installer") && !web(x) && matches!(x.signature, "unsigned" | "untrusted")).map(shown).collect();
    if !unmarked.is_empty() {
        out.push(finding(
            "HF-DL-UNSIGNED-NO-MARK",
            Severity::Low,
            "Recent unsigned program(s) in download and temporary folders with no download mark",
            joined(unmarked, 20),
            "A browser marks what it downloads. A program without the mark got here another way: unpacked from an archive, copied from a share or a stick, built on this machine, or dropped by another program. Most are harmless tools; it is also what an intruder's tools look like.",
            "For each: does somebody know where it came from. Look the SHA-256 up if not (HuntFacts.exe probe hash <file>).",
            "T1105",
            s,
        ));
    }
    let signed: Vec<String> = f.files.iter().filter(|x| matches!(x.kind, "program" | "installer") && web(x) && !matches!(x.signature, "unsigned" | "untrusted")).map(shown).collect();
    if !signed.is_empty() {
        out.push(finding(
            "HF-DL-PROGRAMS-FROM-INTERNET",
            Severity::Info,
            "Recent signed program(s) and installer(s) from the internet",
            joined(signed, 15),
            "What was brought onto the machine lately, with who signed it and which site it came from.",
            "Nothing to fix by itself: check that each was wanted.",
            "T1105",
            s,
        ));
    }
    let hidden: Vec<String> = f.streams.iter().filter(|x| matches!(x.content, "program" | "script")).map(|x| format!("{} ({}, {} bytes)", x.path, x.content, x.len)).collect();
    if !hidden.is_empty() {
        out.push(finding(
            "HF-ADS-HIDDEN-CODE",
            Severity::High,
            "A program or script is hidden in a named data stream",
            joined(hidden, 15),
            "A named stream rides behind a file or folder: Explorer and dir do not show it and the file's size does not change. Windows can still run what is in it. Nothing ordinary stores a program there.",
            "Look at it without running it: Get-Item <file> -Stream *, then Get-Content <file> -Stream <name> -TotalCount 20. Find out what created it.",
            "T1564.004",
            "streams",
        ));
    }
    // A stream whose name carries characters that do not show is named to be overlooked.
    let masked = |x: &Stream| x.path.contains("<U+");
    let odd: Vec<String> = f.streams.iter().filter(|x| !matches!(x.content, "program" | "script")).map(|x| format!("{} ({}, {} bytes{})", x.path, x.content, x.len, if masked(x) { "; the name has invisible characters, written out here" } else { "" })).collect();
    if !odd.is_empty() {
        out.push(finding(
            "HF-ADS-UNKNOWN-STREAMS",
            if f.streams.iter().any(|x| masked(x) || x.content == "data" && x.len > 1024 * 1024) { Severity::Low } else { Severity::Info },
            "Named data streams this tool does not recognise",
            joined(odd, 20),
            "Some programs keep notes about a file in a stream of their own. A large one, or one on a file where nothing should be, can also be a hiding place.",
            "Check the large ones and those in odd places: Get-Item <file> -Stream *.",
            "T1564.004",
            "streams",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_file_is() {
        assert_eq!(kind_of("setup.exe", b"MZ\x90\0"), ("program", false));
        assert_eq!(kind_of("invoice.pdf", b"MZ\x90\0"), ("program", true));
        assert_eq!(kind_of("invoice.pdf", b"%PDF-1.7"), ("", false));
        // With no bytes to go by, the name decides; with bytes that are not a program's, it does not.
        assert_eq!((kind_of("tool.exe", b""), kind_of("ann@example.com", b"not a program"), kind_of("notes.txt", b"")), (("program", false), ("", false), ("", false)));
        assert_eq!((kind_of("a.ISO", b"\0\0").0, kind_of("x.lnk", b"L\0").0, kind_of("run.ps1", b"wr").0, kind_of("p.msi", b"\xd0\xcf").0), ("disk image", "shortcut", "script", "installer"));
        // Only the site is kept: the rest of an address can hold a token.
        assert_eq!(site("https://dl.Example.com/a/b.exe?token=SECRET"), Some("https://dl.example.com".into()));
        assert_eq!(site("https://user:pw@host.example/x"), Some("https://host.example".into()));
        assert_eq!(site("about:internet"), None);
        assert_eq!(parse_zone("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://a.example/page\r\nHostUrl=https://cdn.example/f.exe?k=1\r\n"), (Some(3), Some("https://cdn.example".into())));
        assert_eq!(parse_zone("[ZoneTransfer]\r\nZoneId=3\r\n"), (Some(3), None));
        assert!(name_trick("report.pdf.exe").is_some() && name_trick("photo\u{202E}gpj.exe").is_some() && name_trick("a.tar.gz").is_none() && name_trick("setup.exe").is_none());
        assert_eq!((stream_content(b"MZ\x90"), stream_content(b"powershell -enc AAAA"), stream_content(b"just a note"), stream_content(&[0u8, 1, 2, 255, 254])), ("program", "script", "text", "data"));
        assert!(ordinary_stream(":Zone.Identifier:$DATA") && ordinary_stream("::$DATA") && ordinary_stream(":com.dropbox.attrs:$DATA") && !ordinary_stream(":payload:$DATA"));
    }

    #[test]
    fn recycle_bin_records() {
        // Version 2: header, size 1234, a deletion time, then the name's length and the name.
        let path = r"C:\Users\ann\Downloads\tool.exe";
        let mut v2 = Vec::new();
        v2.extend(2u64.to_le_bytes());
        v2.extend(1234u64.to_le_bytes());
        v2.extend(((1_800_000_000u64 + 11_644_473_600) * 10_000_000).to_le_bytes());
        v2.extend((path.encode_utf16().count() as u32 + 1).to_le_bytes());
        v2.extend(path.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        assert_eq!(parse_recycle_info(&v2), Some((path.to_string(), 1234, 1_800_000_000)));
        // Version 1: the name in a fixed field.
        let mut v1 = Vec::new();
        v1.extend(1u64.to_le_bytes());
        v1.extend(9u64.to_le_bytes());
        v1.extend(((1_700_000_000u64 + 11_644_473_600) * 10_000_000).to_le_bytes());
        let mut name: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
        name.resize(520, 0);
        v1.extend(name);
        assert_eq!(parse_recycle_info(&v1), Some((path.to_string(), 9, 1_700_000_000)));
        assert_eq!((parse_recycle_info(&v2[..20]), parse_recycle_info(&[0u8; 64]), parse_recycle_info(b"")), (None, None, None));
        let who = r"PC\ann (S-1-5-21-1-2-3-1001)";
        let f = Facts { deleted: vec![Deleted { path: path.into(), len: 1234, when: 1_800_000_000, kind: "program", files: 0, programs: 0, by: who.into() }, Deleted { path: r"C:\Users\ann\Desktop\kit".into(), len: 9_000, when: 1_800_000_000, kind: "folder", files: 14, programs: 3, by: who.into() }], ..Default::default() };
        let got = judge(&f);
        assert_eq!((got[0].id, got[0].severity), ("HF-DL-DELETED-PROGRAMS", Severity::Info));
        assert!(got[0].evidence.starts_with(r"C:\Users\ann\Downloads\tool.exe (program; 1234 bytes; deleted 2027-01-15T08:00:00Z; in the recycle bin of PC\ann (S-1-5-21-1-2-3-1001))"), "{}", got[0].evidence);
        assert!(got[0].evidence.contains(r"C:\Users\ann\Desktop\kit (folder with 14 file(s), 3 of them programs or scripts; deleted 2027-01-15T08:00:00Z; in the recycle bin of PC\ann (S-1-5-21-1-2-3-1001))"), "{}", got[0].evidence);
        // Windows' own files in a drive's root are not arrivals; a program put there is.
        assert_eq!(["pagefile.sys", "HIBERFIL.SYS", "DumpStack.log.tmp", "bootmgr", "setup.exe", "run.bat"].map(windows_root_file), [true, true, true, true, false, false]);
        // A driver file in Downloads whose hash is on the built-in list.
        let bad = File { path: r"C:\Users\ann\Downloads\x.sys".into(), kind: "program", signature: "untrusted", sha256: Some("a7261f13f11c3b845c27cfeeb1cdc6a9400090cebd8e5adbf8c506c1fd9811de".into()), when: 1_800_000_000, ..Default::default() };
        let got = judge(&Facts { files: vec![bad], ..Default::default() });
        assert!(got.iter().any(|x| x.id == "HF-DL-KNOWN-BAD-DRIVER" && x.severity == Severity::High && x.evidence.contains("listed as vulnerable msio64.sys")), "{:?}", got.iter().map(|x| x.id).collect::<Vec<_>>());
    }

    #[test]
    fn what_is_pointed_out() {
        let file = |path: &str, kind: &'static str, zone: Option<u32>, signature: &'static str| File { path: path.into(), kind, zone, signature, from: zone.map(|_| "https://dl.example".into()), when: 1_800_000_000, ..Default::default() };
        let mut fake = file(r"C:\Users\ann\Downloads\invoice.pdf", "program", Some(3), "unsigned");
        fake.mismatch = true;
        let f = Facts {
            files: vec![
                fake,
                file(r"C:\Users\ann\Downloads\tool.exe", "program", Some(3), "unsigned"),
                file(r"C:\Users\ann\Downloads\vendor.msi", "installer", Some(3), "embedded"),
                file(r"C:\Users\ann\Downloads\x.iso", "disk image", Some(3), ""),
                file(r"C:\Users\ann\Desktop\mine.ps1", "script", None, ""),
                file(r"C:\Users\ann\Downloads\built-here.exe", "program", None, "unsigned"),
            ],
            streams: vec![Stream { path: r"C:\Users\ann\notes.txt:payload".into(), len: 90_000, content: "program" }, Stream { path: r"C:\Users\ann\a.txt:tag".into(), len: 12, content: "text" }],
            ..Default::default()
        };
        let got: Vec<_> = judge(&f).into_iter().map(|x| (x.id, x.severity, x.section)).collect();
        assert_eq!(got, [
            ("HF-DL-DISGUISED", Severity::High, "downloads"),
            ("HF-DL-UNSIGNED-FROM-INTERNET", Severity::Medium, "downloads"),
            ("HF-DL-CARRIER-FROM-INTERNET", Severity::Medium, "downloads"),
            ("HF-DL-UNSIGNED-NO-MARK", Severity::Low, "downloads"),
            ("HF-DL-PROGRAMS-FROM-INTERNET", Severity::Info, "downloads"),
            ("HF-ADS-HIDDEN-CODE", Severity::High, "streams"),
            ("HF-ADS-UNKNOWN-STREAMS", Severity::Info, "streams"),
        ]);
        assert!(judge(&Facts::default()).is_empty());
        // A stream named to look like the ordinary one, with a character that does not show.
        assert_eq!(visible(":$DATA\u{200B}"), ":$DATA<U+200B>");
        let odd = Facts { streams: vec![Stream { path: format!(r"C:\Users\ann\AppData\Local\Temp{}", visible(":$DATA\u{200B}")), len: 16, content: "data" }], ..Default::default() };
        let got = judge(&odd);
        assert!(got[0].severity == Severity::Low && got[0].evidence.contains("Temp:$DATA<U+200B> (data, 16 bytes; the name has invisible characters"), "{}", got[0].evidence);
    }
}
