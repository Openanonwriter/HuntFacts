//! The sections of a run. Each reads one area of the box and adds records and findings; none
//! changes anything. `system`, `identity`, `defences`, `hardening`, `software`, `drivers`, `browsers`, `persistence`, `processes`, `environment`, `credentials`, `lateral`, `downloads`, `events`, `streams` and `programs` are built; PLAN.md lists the rest.

use crate::cli::Opts;
use crate::clock::Budget;
use crate::model::{Finding, Record};

pub mod browsers;
pub mod credentials;
pub mod defences;
pub mod downloads;
pub mod drivers;
pub mod environment;
pub mod events;
pub mod hardening;
pub mod identity;
pub mod lateral;
pub mod persistence;
pub mod processes;
pub mod programs;
pub mod software;
pub mod system;

/// What a section is given.
pub struct Ctx<'a> {
    pub opts: &'a Opts,
    pub budget: &'a Budget,
    /// None when it could not be determined.
    pub elevated: Option<bool>,
    /// The accounts named in `--privileged-list`; empty when none was given.
    pub privileged: &'a [String],
}

/// What a section hands back. An error is one thing that could not be read; the section goes on.
#[derive(Default)]
pub struct Out {
    pub records: Vec<Record>,
    pub findings: Vec<Finding>,
    pub errors: Vec<String>,
    /// Set by a section that stopped because `Ctx::budget` ran out.
    pub out_of_time: bool,
}

pub struct Section {
    pub name: &'static str,
    /// Part of `--quick`: registry and API reads only, seconds at most.
    pub quick: bool,
    pub about: &'static str,
    pub run: fn(&Ctx, &mut Out),
}

/// In the order they run and are reported.
pub const ALL: &[Section] = &[
    Section { name: "system", quick: true, about: "the machine, the Windows build, and the rights this run has", run: system::run },
    Section { name: "identity", quick: true, about: "accounts, groups and their members, password policy, domain and Entra join, user rights, sessions, profiles", run: identity::run },
    Section { name: "defences", quick: true, about: "antivirus products, Microsoft Defender's state, and everything Defender is told to ignore (exclusions, rules, allowed threats)", run: defences::run },
    Section { name: "hardening", quick: true, about: "UAC, Secure Boot, firewall profiles and risky rules, exposed services, logging, update source, printer drivers, SmartScreen, application control", run: hardening::run },
    Section { name: "software", quick: true, about: "every installed program on record (64-bit, 32-bit, per user) and packaged apps; remote access tools; install folders users can change", run: software::run },
    Section { name: "drivers", quick: true, about: "kernel drivers: file, state, signer, maker; known vulnerable or malicious ones by hash (built-in list); unsigned, user-writable, out of place, and raw hardware access drivers with who may open them", run: drivers::run },
    Section { name: "browsers", quick: true, about: "Chrome, Edge and Brave extensions per profile with what they ask for; extensions forced by policy", run: browsers::run },
    Section { name: "persistence", quick: true, about: "everything that starts by itself: services, Run keys, startup folders, scheduled tasks, WMI subscriptions, sign-in and boot hooks", run: persistence::run },
    Section { name: "processes", quick: true, about: "running programs: file, signer, parent; a Windows system name outside Windows' folders, unsigned programs in user-writable places, programs whose file is gone (command lines are not read)", run: processes::run },
    Section { name: "environment", quick: true, about: "environment variables (secret values never written) and who can write to each folder on the search paths", run: environment::run },
    Section { name: "credentials", quick: true, about: "credentials that let somebody move to another machine, an administrator or a cloud tenant: where they are stored, whose they are, who else can read them (no value is written); LSA protection, WDigest, Group Policy passwords, signs of an admin workstation", run: credentials::run },
    Section { name: "lateral", quick: true, about: "ways onto and off the machine over the network: file-sharing and sign-in settings, Remote Desktop, Remote Management (WinRM listeners, TrustedHosts, CredSSP), SSH, LAPS, shares and who may use them, every listening port with its program and whether the firewall lets it in, firewall profile defaults", run: lateral::run },
    Section { name: "downloads", quick: true, about: "recent programs, installers, scripts, disk images and shortcuts in Downloads, Desktop, Temp, the mail attachment cache and chat-app folders (Teams, Slack, Discord, Signal, Telegram, Skype): where each came from, who signed it, names made to mislead; programs deleted lately (--days sets how far back)", run: downloads::run },
    Section { name: "events", quick: true, about: "event logs in the look-back window: a log wiped or too short, audit changes, accounts created or made administrator, services and tasks installed, Defender detections, switch-offs and exclusions, failed, network and Remote Desktop sign-ins (--days sets how far back)", run: events::run },
    Section { name: "streams", quick: false, about: "named data streams hidden behind files in every user profile and ProgramData; a program or script in one is pointed out (walks the disk: give it --budget)", run: downloads::run_streams },
    Section { name: "programs", quick: false, about: "program files in user-writable places with their signatures; Program Files folders not on the installed list (walks the disk: give it --budget)", run: programs::run },
];
