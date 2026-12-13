//! Gives HuntFacts.exe what an honest Windows program carries: its file details (name, version,
//! who made it) and a manifest that says it runs with the rights it is started with.
//!
//! Why: a program with none of these is anonymous. Antivirus products rate anonymous, unsigned
//! programs by guesswork, and a tool that reads what this one reads is then easily guessed wrong
//! (Microsoft Defender called earlier builds Trojan:Win32/Bearfoos.A!ml, a machine-learning
//! verdict). The answer is to say plainly what the file is, to sign it when there is a
//! certificate, and to report a wrong verdict to the vendor: never to disguise the program.
//!
//! No crate is used. The resource is compiled by the Windows SDK's rc.exe (MSVC builds) or by
//! windres (GNU builds); if neither is found the build goes on and says so in a warning, and
//! `HuntFacts.exe selftest` shows that the file details are missing.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Who the file says made it. A description, not proof: only a signature proves.
const MAKER: &str = "Openanonwriter";
const DESCRIPTION: &str = "HuntFacts: read-only Windows security collector";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=RC");
    println!("cargo:rerun-if-env-changed=WINDRES");
    let var = |name: &str| std::env::var(name).unwrap_or_default();
    if var("CARGO_CFG_TARGET_OS") != "windows" {
        return;
    }
    let out = PathBuf::from(var("OUT_DIR"));
    // 0.1.0 becomes 0,1,0,0: Windows wants four numbers.
    let mut numbers: Vec<u16> = var("CARGO_PKG_VERSION").split(['.', '-', '+']).take(3).map(|p| p.parse().unwrap_or(0)).collect();
    numbers.resize(4, 0);
    let dotted = numbers.iter().map(u16::to_string).collect::<Vec<_>>().join(".");
    let commas = dotted.replace('.', ",");
    let arch = match var("CARGO_CFG_TARGET_ARCH").as_str() {
        "x86_64" => "amd64".to_string(),
        "aarch64" => "arm64".to_string(),
        other => other.to_string(),
    };

    // The manifest: runs as whoever starts it (it never asks to be elevated), and is written for
    // Windows 10 and 11, so Windows tells it the real version.
    let manifest = out.join("HuntFacts.exe.manifest");
    let manifest_text = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n\
         <assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n\
         \x20 <assemblyIdentity type=\"win32\" name=\"{MAKER}.HuntFacts\" version=\"{dotted}\" processorArchitecture=\"{arch}\"/>\r\n\
         \x20 <description>{DESCRIPTION}</description>\r\n\
         \x20 <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\r\n\
         \x20   <security>\r\n\
         \x20     <requestedPrivileges>\r\n\
         \x20       <requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/>\r\n\
         \x20     </requestedPrivileges>\r\n\
         \x20   </security>\r\n\
         \x20 </trustInfo>\r\n\
         \x20 <compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">\r\n\
         \x20   <application>\r\n\
         \x20     <supportedOS Id=\"{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}\"/>\r\n\
         \x20   </application>\r\n\
         \x20 </compatibility>\r\n\
         </assembly>\r\n"
    );
    std::fs::write(&manifest, manifest_text).expect("write the manifest");

    // The resource script: the version block (numbers written out, so no header file is needed)
    // and the manifest as resource 1 of type 24, which is where Windows looks for it.
    let script = out.join("huntfacts.rc");
    let script_text = format!(
        "1 VERSIONINFO\r\n\
         FILEVERSION {commas}\r\n\
         PRODUCTVERSION {commas}\r\n\
         FILEFLAGSMASK 0x3fL\r\n\
         FILEFLAGS 0x0L\r\n\
         FILEOS 0x40004L\r\n\
         FILETYPE 0x1L\r\n\
         FILESUBTYPE 0x0L\r\n\
         BEGIN\r\n\
         \x20 BLOCK \"StringFileInfo\"\r\n\
         \x20 BEGIN\r\n\
         \x20   BLOCK \"040904b0\"\r\n\
         \x20   BEGIN\r\n\
         \x20     VALUE \"CompanyName\", \"{MAKER}\\0\"\r\n\
         \x20     VALUE \"FileDescription\", \"{DESCRIPTION}\\0\"\r\n\
         \x20     VALUE \"FileVersion\", \"{dotted}\\0\"\r\n\
         \x20     VALUE \"InternalName\", \"HuntFacts\\0\"\r\n\
         \x20     VALUE \"LegalCopyright\", \"Copyright (C) 2026 {MAKER}\\0\"\r\n\
         \x20     VALUE \"OriginalFilename\", \"HuntFacts.exe\\0\"\r\n\
         \x20     VALUE \"ProductName\", \"HuntFacts\\0\"\r\n\
         \x20     VALUE \"ProductVersion\", \"{dotted}\\0\"\r\n\
         \x20   END\r\n\
         \x20 END\r\n\
         \x20 BLOCK \"VarFileInfo\"\r\n\
         \x20 BEGIN\r\n\
         \x20   VALUE \"Translation\", 0x409, 1200\r\n\
         \x20 END\r\n\
         END\r\n\
         1 24 \"{}\"\r\n",
        manifest.display().to_string().replace('\\', "/")
    );
    std::fs::write(&script, script_text).expect("write the resource script");

    let compiled = if var("CARGO_CFG_TARGET_ENV") == "msvc" { with_rc(&script, &out) } else { with_windres(&script, &out) };
    match compiled {
        // Only the program gets it: the test programs are not HuntFacts.exe.
        Ok(file) => println!("cargo:rustc-link-arg-bins={}", file.display()),
        Err(why) => println!("cargo:warning=HuntFacts.exe is being built WITHOUT its file details and manifest ({why}). It will run the same; antivirus products are more likely to misjudge it."),
    }
}

fn run(tool: &Path, args: &[&std::ffi::OsStr]) -> Result<(), String> {
    match Command::new(tool).args(args).output() {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!("{} failed: {}{}", tool.display(), String::from_utf8_lossy(&o.stdout).trim(), String::from_utf8_lossy(&o.stderr).trim())),
        Err(e) => Err(format!("{} could not be started: {e}", tool.display())),
    }
}

/// The Windows SDK's resource compiler: named in `RC`, on the path, or in the newest SDK found.
fn with_rc(script: &Path, out: &Path) -> Result<PathBuf, String> {
    let mut candidates: Vec<PathBuf> = std::env::var_os("RC").map(PathBuf::from).into_iter().collect();
    candidates.push(PathBuf::from("rc.exe"));
    let host = match std::env::var("PROCESSOR_ARCHITECTURE").unwrap_or_default().to_uppercase().as_str() {
        "ARM64" => "arm64",
        "X86" => "x86",
        _ => "x64",
    };
    for root in ["ProgramFiles(x86)", "ProgramFiles"].iter().filter_map(std::env::var_os) {
        let bin = PathBuf::from(root).join(r"Windows Kits\10\bin");
        let mut versions: Vec<PathBuf> = std::fs::read_dir(&bin).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("10."))).collect();
        versions.sort();
        candidates.extend(versions.into_iter().rev().map(|v| v.join(host).join("rc.exe")).filter(|p| p.is_file()));
    }
    let res = out.join("huntfacts.res");
    let mut last = "no rc.exe was found: install the Windows SDK or set RC to its path".to_string();
    for tool in candidates {
        match run(&tool, &["/nologo".as_ref(), "/fo".as_ref(), res.as_os_str(), script.as_os_str()]) {
            Ok(()) => return Ok(res),
            Err(e) if tool.is_file() => last = e,
            Err(_) => {}
        }
    }
    Err(last)
}

/// GNU builds (cross-compiled with mingw-w64): windres makes an object file the linker takes.
fn with_windres(script: &Path, out: &Path) -> Result<PathBuf, String> {
    let mut candidates: Vec<PathBuf> = std::env::var_os("WINDRES").map(PathBuf::from).into_iter().collect();
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    candidates.push(PathBuf::from(format!("{arch}-w64-mingw32-windres")));
    candidates.push(PathBuf::from("windres"));
    let object = out.join("huntfacts_res.o");
    for tool in candidates {
        if run(&tool, &["-O".as_ref(), "coff".as_ref(), "-i".as_ref(), script.as_os_str(), "-o".as_ref(), object.as_os_str()]).is_ok() {
            return Ok(object);
        }
    }
    Err("no windres was found: install mingw-w64's binutils or set WINDRES to its path".into())
}
