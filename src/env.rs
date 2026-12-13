//! Environment variables: the machine's and each signed-in user's, as stored in the registry.
//! The judgement is here and is tested on any machine. A value whose name says it is a secret is
//! never written to the report: only that it is there, and how long it is.

use crate::escalate::Step;
use crate::model::{Finding, Severity};

#[derive(Clone, Debug, Default)]
pub struct Var {
    /// "machine" or "user S-1-5-21-..."
    pub scope: String,
    pub name: String,
    pub value: String,
}

/// One folder on a search path (PATH, PSModulePath).
#[derive(Clone, Debug, Default)]
pub struct PathEntry {
    pub scope: String,
    pub variable: String,
    pub folder: String,
    pub exists: Option<bool>,
    /// Who below administrator level can write there (names).
    pub writers: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub vars: Vec<Var>,
    pub paths: Vec<PathEntry>,
}

/// A name that says the value is a credential.
pub fn secret_name(name: &str) -> bool {
    let n = name.to_uppercase();
    ["PASSWORD", "PASSWD", "PWD", "SECRET", "TOKEN", "APIKEY", "API_KEY", "ACCESS_KEY", "PRIVATE_KEY", "CREDENTIAL", "CONNECTIONSTRING", "CONNECTION_STRING", "SAS_", "_KEY"].iter().any(|w| n.contains(w)) || n.ends_with("KEY") || n.contains("AUTH_")
}

/// What goes in the report for a variable: the value, or for a secret only its length.
pub fn shown(v: &Var) -> String {
    if secret_name(&v.name) && !v.value.is_empty() {
        format!("(not written: the name says it is a secret; {} characters)", v.value.chars().count())
    } else {
        v.value.clone()
    }
}

/// Variables that make a runtime load extra code into every program it starts.
const CODE_LOADING: &[&str] = &[
    "COR_PROFILER", "COR_PROFILER_PATH", "CORECLR_PROFILER", "CORECLR_PROFILER_PATH", "DOTNET_STARTUP_HOOKS", "DOTNET_ADDITIONAL_DEPS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "NODE_OPTIONS",
    "PYTHONSTARTUP", "PYTHONPATH", "PERL5OPT", "RUBYOPT", "__COMPAT_LAYER", "COMPLUS_ETWENABLED", "DOTNET_ETWENABLED",
];

pub fn is_code_loading(name: &str) -> bool {
    CODE_LOADING.contains(&name.to_uppercase().as_str())
}

/// A folder on the machine's search path that users can write to: what is put there under the
/// right name is run by whatever looks the name up, services and administrators included.
pub fn escalations(f: &Facts) -> Vec<Step> {
    f.paths
        .iter()
        .filter(|p| p.scope == "machine" && !p.writers.is_empty())
        .map(|p| Step { who: p.writers.clone(), becomes: "whatever finds its programs by the machine's search path (services, administrators)".into(), via: "a search-path folder is writable", object: format!("{}: {}", p.variable, p.folder), when: "when a program of that name is next looked up" })
        .collect()
}

fn finding(id: &'static str, severity: Severity, title: &str, evidence: String, why: &'static str, fix: &'static str, attack: &'static str) -> Finding {
    Finding { id, severity, title: title.into(), evidence, why, fix, attack, section: "environment", shared: "" }
}

pub fn judge(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    let writable: Vec<String> = f.paths.iter().filter(|p| p.scope == "machine" && !p.writers.is_empty()).map(|p| format!("{} in {} (writable by {})", p.folder, p.variable, p.writers.join(", "))).collect();
    if !writable.is_empty() {
        out.push(finding(
            "HF-ENV-PATH-WRITABLE",
            Severity::High,
            "A folder on the machine's search path can be written to by users without administrator rights",
            writable.join("; "),
            "Programs and services find other programs and libraries by walking this list. Whoever can write to a folder on it can put a file there with a name something privileged asks for, and have it run as that something.",
            "Take the folder off the machine's PATH, or correct its permissions so only administrators can write to it.",
            "T1574.007",
        ));
    }
    let loading: Vec<String> = f.vars.iter().filter(|v| is_code_loading(&v.name) && !v.value.trim().is_empty()).map(|v| format!("{}={} [{}]", v.name, shown(v), v.scope)).collect();
    if !loading.is_empty() {
        out.push(finding(
            "HF-ENV-CODE-LOADING",
            Severity::Medium,
            "An environment variable makes programs load extra code when they start",
            loading.join("; "),
            "Set for the machine or a user, such a variable puts code into every .NET, Java, Node or Python program started afterwards, or switches off their event tracing. Profilers and monitoring agents set these; so do implants that want to ride along.",
            "Identify the product that set it; remove it if there is none.",
            "T1574.012",
        ));
    }
    let secrets: Vec<String> = f.vars.iter().filter(|v| secret_name(&v.name) && !v.value.is_empty()).map(|v| format!("{} [{}]", v.name, v.scope)).collect();
    if !secrets.is_empty() {
        out.push(finding(
            "HF-ENV-SECRET",
            Severity::Low,
            "Environment variable(s) that look like stored credentials",
            secrets.join("; "),
            "A variable set for the machine can be read by every user and every program on it; one set for a user by everything that user runs. The values are not in this report.",
            "Move the secret to a credential store, and change it if others had access to this machine.",
            "T1552.001",
        ));
    }
    let gone: Vec<String> = f.paths.iter().filter(|p| p.scope == "machine" && p.exists == Some(false)).map(|p| format!("{} in {}", p.folder, p.variable)).collect();
    if !gone.is_empty() {
        out.push(finding(
            "HF-ENV-PATH-MISSING",
            Severity::Info,
            "Folder(s) on the machine's search path that are not there",
            gone.join("; "),
            "Leftovers of removed software. A missing folder that a user could create would be a place to plant a program; the PATHENTRY lines give the paths.",
            "Remove the entries.",
            "",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn var(scope: &str, name: &str, value: &str) -> Var {
        Var { scope: scope.into(), name: name.into(), value: value.into() }
    }

    #[test]
    fn secrets_are_never_shown() {
        for name in ["DB_PASSWORD", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "ApiKey", "AZURE_CLIENT_SECRET", "SIGNING_KEY", "OPENAI_API_KEY"] {
            assert!(secret_name(name), "{name}");
            let s = shown(&var("machine", name, "hunter2!"));
            assert!(!s.contains("hunter2") && s.contains("8 characters"), "{name}: {s}");
        }
        for name in ["Path", "TEMP", "OS", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "ComSpec", "JAVA_HOME", "KEYBOARD_LAYOUT_NAME", "Author"] {
            assert!(!secret_name(name), "{name}");
        }
        assert_eq!(shown(&var("machine", "TEMP", r"C:\Windows\TEMP")), r"C:\Windows\TEMP");
    }

    #[test]
    fn what_is_pointed_out() {
        let ordinary = Facts {
            vars: vec![var("machine", "Path", r"C:\Windows\system32;C:\Windows"), var("machine", "JAVA_HOME", r"C:\Program Files\Java\jdk")],
            paths: vec![PathEntry { scope: "machine".into(), variable: "Path".into(), folder: r"C:\Windows\system32".into(), exists: Some(true), writers: vec![] }],
        };
        assert!(judge(&ordinary).is_empty());
        let f = Facts {
            vars: vec![var("machine", "COR_PROFILER", "{1234}"), var("user S-1-5-21-1-2-3-1001", "GITHUB_TOKEN", "ghp_abcdef"), var("machine", "NODE_OPTIONS", "  ")],
            paths: vec![
                PathEntry { scope: "machine".into(), variable: "Path".into(), folder: r"C:\Tools".into(), exists: Some(true), writers: vec!["BUILTIN\\Users".into()] },
                PathEntry { scope: "machine".into(), variable: "Path".into(), folder: r"C:\Gone\bin".into(), exists: Some(false), writers: vec![] },
                // A user's own PATH folder in their own profile is theirs to write: not a way up.
                PathEntry { scope: "user S-1-5-21-1-2-3-1001".into(), variable: "Path".into(), folder: r"C:\Users\ann\bin".into(), exists: Some(true), writers: vec!["PC\\ann".into()] },
            ],
        };
        assert_eq!(escalations(&f).iter().map(|s| s.object.as_str()).collect::<Vec<_>>(), [r"Path: C:\Tools"]);
        assert!(escalations(&ordinary).is_empty());
        let got: Vec<_> = judge(&f).into_iter().map(|x| (x.id, x.severity, x.evidence)).collect();
        assert_eq!(got, [
            ("HF-ENV-PATH-WRITABLE", Severity::High, r"C:\Tools in Path (writable by BUILTIN\Users)".to_string()),
            ("HF-ENV-CODE-LOADING", Severity::Medium, "COR_PROFILER={1234} [machine]".to_string()),
            ("HF-ENV-SECRET", Severity::Low, "GITHUB_TOKEN [user S-1-5-21-1-2-3-1001]".to_string()),
            ("HF-ENV-PATH-MISSING", Severity::Info, r"C:\Gone\bin in Path".to_string()),
        ]);
    }
}
