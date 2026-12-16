# HuntFacts: plan

## Where the plan stands (updated 2026-12-10)

This file is the design and the schedule. Nothing in it is deleted: what was changed or
dropped is ~~struck through~~ with the date and the reason beside it. What each check has been
proven with is in `TRACKING.md`; how to use the tool is in `docs/HELP.md`.

| Phase | State on 2026-12-09 | What is left |
|---|---|---|
| 0 Foundation | **Done**, run on a real PC | resume (dropped), signing (phase 10) |
| 1 Identity | **Done** for a workgroup PC | `--ad`, Entra join details, domain and Entra machines |
| 2 Defences and hardening | **Done**, run on a real PC | third-party antivirus, most High findings never seen firing |
| 3 Software, drivers, browsers | **Done**, run on a real PC; known-bad driver list added; editor extensions added 2026-12-13 (Office add-ins are in `persistence`) | Firefox, package managers |
| 4 Persistence | **Done**, run on a real PC; the quieter places added 2026-12-13 (Active Setup, print monitors and processors, time providers, netsh helpers, logon script, screensaver, shortcut targets, the startup list's switch) | shell extensions, Winsock providers, task triggers |
| Escalation paths (ways up) | **Done**, run and corrected three times on a real PC; named pipes added 2026-12-10 | shell extensions, print monitors |
| 5 Live state and lateral movement | **Mostly done** (sections `lateral`, `processes`), run on a real PC 2026-12-09; packaged apps fixed 2026-12-10; WinRM listeners, TrustedHosts, CredSSP added 2026-12-10; services behind shared svchost ports and the firewall profiles in each listener's note 2026-12-12, run on a real PC | open connections, VPN profiles, Kerberos and LDAP settings (saved Wi-Fi networks and two Remote Desktop switches built 2026-12-13) |
| 6 Files, downloads, hidden data | **About three quarters done** (`downloads`, `streams`); chat-app folders and PerfLogs added 2026-12-10; `--ioc` built and run 2026-12-12 | `--ads full`, timestamp tricks, shadow copies |
| 7 Credentials | **Done within the owner's scope** (section `credentials`); copies of the password hives, dumps of the sign-in process, directory database copies and saved Remote Desktop files added 2026-12-13 | Kerberos tickets, browser saved-login counts, IIS and SCCM files |
| 8 Event log | **Done but for Sysmon** (section `events`); run elevated and not on a real PC 2026-12-12 | Sysmon if present, firewall profile changes; seven of the newer checks have had no real event to fire on (see TRACKING.md) |
| 9 Correlation, scoring, fleet | **Mostly done**: seven joined findings, the fleet comparison (2026-12-15), score (redone 2026-12-12), baseline, allowlist, timeline, ATT&CK map; run on a real PC 2026-12-12 | a real fleet to try the comparison on (`fleet`, built 2026-12-15; `--jsonl` built 2026-12-13) |
| 10 Release | **Not started**, except the Defender finding and the allowlisting decision | signing, security-team notes, other kinds of machine, performance record |

**Are we on track?** Against the owner's original nine-item list (2026-12-06), on 2026-12-09:

| Original item | State |
|---|---|
| 1. All users: AD, Entra, local | Local: done. AD and Entra: join state and cloud-linked accounts only; `--ad` not built; no domain or Entra machine has been available. |
| 2. Antivirus status | Done. |
| 3. Defender allowed list | Done (exclusions, attack-surface rules, allowed threats; exclusions added, from the event log). |
| 4. Every program installed (folders, registered, AppData, ProgramData, registry) | Done (`software`, `programs`, `drivers`, `browsers`). |
| 5. Environment variables | Done. |
| 6. Recent downloads | Done for the usual folders, with origin, signer, hash and deleted files. |
| 7. Alternate data streams | Done for user profiles and ProgramData; whole volumes not built. |
| 9. Credentials for Global Administrator, and easy ways to move laterally | Done as far as a box can show it: token caches, admin-tool signs, saved sessions, network settings, listeners against the firewall, SSH, sign-ins from other machines. Which role an account holds in the tenant cannot be read from a box. |

So every item of the original list has a working section that has run on a real PC. What the
schedule still owes is breadth (phases 5, 6 and 8 each about a third open), the two phases
not started (9 and 10), and proof on machines other than one workgroup PC. The largest risk to
the schedule is not code: it is that no domain-joined, Entra-joined, Windows 10 or Server
machine has been available, so a third of the checks have never seen the data they are for.

**Order from here** (the owner said on 2026-12-09: confirm what is built, then new checks, in
the order that makes most sense):

1. ~~Finish the open test on the test PC (OpenSSH server), and put the PC back.~~ (done
   2026-12-09: stopped, running and key cases proven; the PC verified back as it was.)
2. ~~Phase 5 rest: processes (path, signer, account, unsigned or user-writable), port proxy,
   hosts file, proxy settings, mapped drives.~~ (built 2026-12-09, not yet run; the account a
   process runs as and its command line are not read.)
2a. ~~Added 2026-12-09 after the last run: packaged apps (`Program Files\WindowsApps`) are
   reported as unsigned because they are signed as a package, not file by file. Fix it in
   `processes`, and check `programs`, `persistence` and `downloads` for the same.~~ (fixed
   2026-12-10 for `processes` and `persistence`, which share one check now; `programs` and
   `downloads` do not look inside WindowsApps. The package's own signature is not verified.)
3. ~~Phase 8 rest: PowerShell script-block log, explicit-credential sign-ins, password resets.~~
   (built 2026-12-10, not yet run. The first real sample changed it: 437 flagged blocks on the
   test PC were nearly all Windows' own generated code, so that is set aside and the rest is
   named by kind; the script text is never kept.)
4. ~~Phase 9 first step: joined findings (a known-bad driver that is also loaded and open to
   users; a download that is also a persistence target; an excluded folder holding an
   unsigned program that starts by itself). This is what turns a list into a hunt.~~ (built
   2026-12-10 as `src/joined.rs`, five findings, not yet run. The known-bad driver case was
   left as it is: `HF-DRV-KNOWN-BAD` already says loaded and open in one finding.)
4a. ~~Next: the score and verdict line for rcalink (`assess_box`), `--baseline`, `--allow`.~~
   (built 2026-12-10 as `src/score.rs`, `src/baseline.rs`, `src/allow.rs`; wired into `run.rs`,
   `model.rs`, `human.rs`; not yet run. Score: 0-100 from finding severity and ways up, with a
   risk word; `SCORE` tab line and JSON object. REDONE 2026-12-12: the first score called a PC
   with no Critical or High finding 0/100 "critical"; the word now comes from the worst finding
   alone and the count moves the number within that word's band. Baseline: loads a previous JSON, tags findings
   as new/unchanged/changed, lists resolved. Allowlist: `HF-ID` or `HF-ID<TAB>pattern` per
   line, suppressed findings listed in the report and the JSON.)
5. ~~Phase 10: `selftest` and a full run on a second kind of machine as soon as one exists;
   the notes for a security team (name, hash, why an antivirus may flag it); performance record.~~
   (built 2026-12-10: performance record added to human report section 4 "WHAT RAN" with
   per-section timing and total; security team notes added as section 5 "ABOUT THIS TOOL" with
   tool name, SHA-256, read-only note and AV flagging explanation. Selftest already comprehensive
   at 26 checks. Second machine still needed.)
6. ~~Escalation gaps~~, then the rest of phases 3 and 4.
   (built 2026-12-10, reworked 2026-12-12 to list the pipe directory with instance limits,
   skip single-client pipes and open each of the others once: named pipe permissions checked via pipe
   enumeration + GetNamedSecurityInfoW; `HF-LAT-WEAK-PIPES` finding for Everyone/Anonymous-
   writable pipes; run on real PC and found pipes of a hardware maker, a graphics driver and a remote-access tool open to
   Everyone. PowerShell profile detection added to persistence section. DLL search-path planting
   and service-account privileges were already covered by `persist.rs` and `identity.rs`.
   Rest of phases 3 and 4 still open: shell extensions, print monitors, BITS jobs, shortcuts,
   Firefox, package managers, Office add-ins.)

## The status as it was written on 2026-12-07 (superseded 2026-12-09, kept for the record)

~~Status (2026-12-07): phase 0 is done. Tested on GitHub's Windows machine (Server 2025, elevated)~~
~~and, on 2026-12-07, on a real PC (Windows 11 Pro 26H2, not elevated): every check passed; README.md~~
~~has what ran and what has not (a run through rcalink). Phase 1 (identity) is built except for~~
~~the parts its section below lists as not built; it has run on GitHub's Windows machine only, where~~
~~its output was compared with Get-LocalUser, Get-LocalGroupMember, secedit and Win32_UserProfile~~
~~and agreed, then on a real PC (Windows 11 Pro 26H2, elevated and not; the reports showed four~~
~~gaps, fixed since: see phase 1 below). Not yet run on a domain- or Entra-joined box. The first~~
~~part of phase 2 (antivirus, Defender, its allowed list) is built and has run on GitHub's Windows~~
~~machine only. Next: the rest of phase 2 (hardening, services, logging, certificates, firewall).~~
~~Since 2026-12-07 (the user's decision) GitHub only builds the program and tests nothing; the~~
~~Windows tests and comparisons stay in the repository to be run by hand on a test machine, so~~
~~from here on a change to the Windows code is unverified until it has run on a real Windows box.~~
~~Built in phase 0: the report model, JSON and text output, the command line,~~
~~the time budget, the file walker with the scan rules, the Windows plumbing (registry, SIDs,~~
~~rights, SHA-256, signature check with catalogs, permissions reader), report files only~~
~~administrators can open, one section (`system`), `selftest`, `probe`, CI with planted~~
~~misconfigurations, and the split with rcalink's `security_posture`~~
~~(docs/SECURITY_POSTURE.md). Left out on purpose: resume state (section 2 says why).~~
~~"HuntFacts" is still a working name.~~

A read-only Windows collector in Rust that audits one box, start to finish, for the
misconfigurations and leftovers an attacker would use, and writes one JSON file and one text
file. It runs through rcalink's `run_tool`. The goal is threat hunting through misconfigured
Windows boxes.

## 1. Decisions

| Question | Answer | State |
| --- | --- | --- |
| One app or several | One app with sections (`--only`, `--skip`, `--quick`). Execution evidence (Prefetch, Amcache, SRUM) becomes a separate tool later. | proposed 2026-12-06 |
| Name | HuntFacts | ~~proposed~~ in use since 2026-12-06; still a working name |
| Repo | Private, GitHub account `Openanonwriter`, local `~/Projects/HuntFacts` | ~~proposed, not created~~ created 2026-12-06 |
| Build | Native Windows x64 `.exe`, Rust, `windows-sys` crate. Not an APE: Windows-only, many Win32 calls. `x86_64-pc-windows-gnu` is installed on the build machine. | proposed |
| Dependencies | As few as possible; each crate gets a written reason (same rule as rcalink). | holds: one crate, `windows-sys`; a few Windows functions are declared by hand rather than adding features |
| Changes to the box | None, except its own output files. No LSASS access, no hive loading, no service or driver install. | fixed |
| Secrets | Reports where a credential is, its kind and owner. Never the value. | fixed. 2026-12-15: a stored command line broke this (a service started with `--key VALUE` was written out whole); such values are now taken out before anything is judged or written, and a test on the real machine holds it |
| Network | None by default. The optional AD query (`--ad`) is the only traffic. | holds; `--ad` not built. 2026-12-09: the known-bad driver list is built in for this reason, no online lookups |
| Rights | Runs elevated or not; every section lists what it skipped and why. | fixed |
| Minimum Windows | Windows 10 1809 / Server 2019 and later; ARM64 Windows through x64 emulation. | proposed |
| GitHub | Builds the exe only; tests nothing. | fixed by the owner 2026-12-07 |
| Proof of a check | Four kinds: unit tests, agreement with Windows' own answer, a positive case that fired, quiet on stock settings (`TRACKING.md`). Twice the breadth and twice the testing per phase. | fixed by the owner 2026-12-09 |
| Credential scope | Only what moves through the network, reaches an administrator, or reaches a cloud tenant. Personal and developer secrets are out. | fixed by the owner 2026-12-09 |
| Antivirus | The tool never works around a verdict. In production it is allowlisted by name and hash (ThreatDown, AVG Cloud Business, Defender). | fixed by the owner 2026-12-09 |
| Output | The default output is a report a person can act on without an assistant; nothing is shortened to save words. `--lines` and `--paths` are the short forms. | fixed by the owner 2026-12-09 |
| Known-bad drivers | LOLDrivers list built in (Apache 2.0, `NOTICE`). Microsoft's block policy and VirusTotal: "we will explore more in the future". | fixed by the owner 2026-12-09 |

## 2. Facts checked on 2026-12-06 (rcalink source)

Corrected the same day: the first version of this section was read from the `license-gate`
checkout, which is old. The installed rcalink is built from the `windows-tpm` line.

- `run_tool` time limit: up to 50 s the answer comes back in the call; longer runs as a
  background job whose output is saved as `stdout.txt` in the job folder. The ceiling was
  3600 s; the branch `run-tool-session-length` (2026-12-06, not merged or installed yet) makes
  it the box's remaining session time. `--budget` therefore matters for the 50 s case and for
  stopping cleanly before a session ends; `--resume` is no longer needed for a first version.
- The agent keeps up to 4 MB of a tool's stdout; a reply longer than 120 KB comes back as its
  first 80 KB plus a file path. The stdout summary must stay far below that.
- A tool can be up to 23 MB, takes up to 64 arguments of up to 4096 characters, no shell.
- Only a version the technician approved (by SHA-256, in the app's Settings > Tools) is sent
  to a box, and the box reports the hash it ran.
- The tool goes into the agent's temp folder, which is deleted when the agent exits. When the
  session ends the agent kills a running tool and its process tree.
- Library layout: `~/rca/tools/<Name>.exe` plus notes in `~/rca/tools/<Name>.exe.txt`.
- Sibling tools print tab-separated lines, one fact per line, with a record type first
  (`DISK`, `INFO`, `ERROR` ...), offer `--json`, and print help when run with no arguments.
- rcalink has a `security_posture` tool (PowerShell). A line-by-line comparison is a phase 0
  task; HuntFacts must not report the same setting differently.

Checked 2026-12-06 against Microsoft Learn ("How to manage the local administrators group on
Microsoft Entra joined devices"): at join time the Global Administrator role and the Microsoft
Entra Joined Device Local Administrator role are added to the device's local administrators
group, together with the user performing the join. It happens at join only, and does not apply
to hybrid joined devices. Members of the device administrator role are not listed in the group
one by one: they get the right through their sign-in token. Not checked: the exact form of the
SIDs that stand for those roles in the group (to be read off a real Entra-joined box in phase 1).

## 3. Limits to state in the README

- Entra: a box cannot list the directory or say who holds Global Administrator without a
  Graph credential, and the tool never uses a user's token. On-box evidence only, plus an
  optional operator list of privileged sign-in names (`--privileged-list FILE`).
- AD: local evidence by default. `--ad` queries the domain over LDAP as the machine account.
- Credential Manager: SYSTEM sees only SYSTEM's entries.
- Users who are not signed in: their registry hive is not loaded; their folders are scanned.
- ~~The tool cannot know that a hash is malicious. It takes an indicator list as input;
  online lookups belong on the operator side.~~ (changed 2026-12-09: for drivers it now knows,
  from the built-in LOLDrivers list; for every other file it takes the operator's own list
  (`--ioc`, built 2026-12-12),
  and online lookups still belong on the operator side.)

## 4. Output

- `HuntFacts-<host>-<UTC>.json`: schema version, run record, one object per section, and a
  `findings` list.
- ~~`HuntFacts-<host>-<UTC>.txt`: tab-separated, findings first and worst first, then the
  section records.~~ (changed 2026-12-09: the file starts with the report a person reads; the
  tab-separated facts follow the line beginning `==== DATA`.)
- ~~stdout: a verdict line, the findings, and the names of the sections that ran, were
  skipped or ran out of time. Kept small for `run_tool`; the files come home with `fetch_file`.~~
  (changed 2026-12-09 at the owner's wish: stdout is the full report in four parts: ways up,
  findings, checked and in order, what ran. `--lines` gives the old short form, `--paths` only
  the ways up.)
- Finding: stable id, severity (Critical, High, Medium, Low, Info), title, evidence, why it
  matters, fix, MITRE ATT&CK technique, the sections it came from.
- Run record: tool version and SHA-256, command line, account and elevation, start and end
  time, time zone, OS build, join state, every collection error, per-section duration.
- Stable ids and sorted output, so two runs or two boxes can be compared line by line.
- Output files get an administrators-only ACL when the tool runs elevated.

## 5. Running it

```
HuntFacts.exe                     help, reads nothing
HuntFacts.exe --quick             registry and API sections only (target: under 30 s)
HuntFacts.exe --all               everything; stops cleanly at the budget (resume: not built)
HuntFacts.exe --resume            NOT BUILT (refused by name; rcalink runs long jobs instead)
HuntFacts.exe --only streams,downloads     (the section is called "streams", not "ads")
HuntFacts.exe --skip credentials
HuntFacts.exe --paths             BUILT 2026-12-08: only the verdict and the ways up
HuntFacts.exe --lines             BUILT 2026-12-09: tab-separated summary instead of the report
HuntFacts.exe selftest            BUILT: checks the build's Windows plumbing on this machine
HuntFacts.exe probe sig|acl|hash  BUILT: one building block on given paths
  --out DIR          where the two files go (default: the tool's own folder)
  --budget SECS      stop and save progress after this long (default 45)
  --days N           look-back for files and events (default 30)
  --ads full         every fixed NTFS volume instead of the default folders (built 2026-12-13)
  --json             print the JSON document to stdout instead of the summary
  --allow FILE       BUILT 2026-12-10: known-good items to leave out of the findings
  --ioc FILE         BUILT 2026-12-12: SHA-256s, certificate thumbprints, file names, paths,
                     domains, addresses and text to match against every record; running and
                     self-starting programs are hashed for it
  --privileged-list FILE   sign-in names to treat as privileged (built 2026-12-13)
  --ad               NOT BUILT: query the domain over LDAP (off by default)
  --baseline FILE    BUILT 2026-12-10: an earlier JSON; report only what is new or changed
(Every option the tool has today, with defaults and limits: docs/HELP.md.)
```

Scan rules for every file walk: never hydrate cloud-only files (OneDrive placeholders are
listed, not opened); open in backup mode so last-access times do not change; long paths;
skip locked files with a note; do not follow junctions or symlinks; fixed local volumes
only; low CPU and I/O priority; a size cap per hashed file.

## 6. Phases

Every phase ends the same way: unit tests for the parsers, a run on a real box (through rcalink
where possible), and the notes file updated. Up to 2026-12-07 each phase also had a test run on
GitHub's Windows machine against planted misconfigurations; GitHub now only builds, so those
tests are run by hand on a test machine when one is at hand. A phase is not "done" until it has
run on real Windows.

### Phase 0: foundation
- Private repo, Cargo project, licence, README with the authorization statement.
- Shared code: registry reader (64-bit, 32-bit and per-user views), SID to name, signature
  check including catalog-signed files, SHA-256, file walker with the scan rules, ACL reader
  ("writable by non-admins"), time budget and resume state, JSON and text writers.
- Findings model, severity rules, run record.
- GitHub Actions: build, lint, tests on `windows-latest`; a fixture script that plants
  misconfigurations and a test that asserts each is found.
- rcalink: notes file, a copy in `~/rca/tools/`, first `run_tool` on a real box (help only).
- Compare with rcalink `security_posture` and write down which tool owns which check.
- Check the three "not checked yet" items in section 2.

### Phase 1: identity and accounts
Built (section `identity`, part of `--quick`): everything below except the three items marked
NOT BUILT. Findings: Guest enabled, no password required, unused accounts (those three shared
with `security_posture`), built-in Administrator enabled, a broad group or an unnameable SID or an
Entra principal in Administrators, administrator password never expires, a broad group in a
remote-access group, members of Backup Operators / Hyper-V Administrators / Print Operators, no
lockout, minimum password length under 8, a control right held by an account a stock Windows does
not give it to, disconnected desktop sessions, orphaned profiles.
Learned on the way: `New-LocalUser` leaves "password not required" set even on an account it
gives a password, so that finding says "may"; Server 2025 gives SeImpersonatePrivilege to
`RESTRICTED SERVICES\PrintSpoolerService` (S-1-5-99-...) out of the box, which is treated as a
service identity. User rights need administrator; unelevated the section says so and goes on.
Members are the group's direct members: a domain or Entra group inside a local group is reported
as that group, and who is in it cannot be read from the box without asking the directory.
After the first real-PC reports (2026-12-07): all 45 user rights are listed, not 11, with an Info
finding for rights given to accounts or groups that are not built in; each account has its source
(local, Microsoft account, Entra, domain) from the call `Get-LocalUser` uses, with an Info finding
for cloud-linked accounts (the Microsoft-account case itself has not been seen yet); a password
with no time of last change shows no age instead of "0 days"; a section that met an error no
longer counts as "ran in full".
- Local accounts and flags: disabled, password never expires, no password required, last
  logon, password age; built-in Administrator and Guest state.
- Local groups and members: Administrators, Remote Desktop Users, Remote Management Users,
  Backup Operators, Hyper-V Administrators, others with members.
- Profiles on disk with SID, type (local, AD, Entra), last use, orphaned profiles.
- Join state: workgroup, domain, Entra, hybrid; tenant and domain names; device id.
- Logon sessions: interactive, RDP (also disconnected), service, with logon time.
- Password and lockout policy.
- User rights assignments: SeDebug, SeImpersonate, SeBackup, SeRestore, SeTakeOwnership,
  SeLoadDriver, remote logon rights.
- Entra evidence: Entra role SIDs in local Administrators (built: any S-1-12-1 SID there is an
  Info finding). BUILT 2026-12-13: `--privileged-list`, matched against sign-in sessions and
  profiles (`HF-ID-PRIVILEGED-SESSION`, `HF-ID-PRIVILEGED-PROFILE`). NOT BUILT: signed-in work
  accounts and primary refresh token state (the test PC has no work account, so there is no
  real data to write them from).
- NOT BUILT: `--ad` (optional): domain users, privileged groups, stale and never-expiring accounts.

### Phase 2: defences
Built (section `defences`, part of `--quick`): the first two items below, except "last scans",
Defender detection history and the EDR drivers (services only). Read from the registry and the
service manager, each setting with where it comes from (local or policy). Findings: the five
shared with `security_posture` (real-time off, tamper protection off, old definitions, has
exclusions, network protection off), and own: an exclusion that gives malware a place to run
(whole drive, Temp, Downloads, AppData, Public, a program or script file type, a script host, a
program named without its folder, and any excluded place a user below administrator can write
to, checked on the disk), Defender switched off for good with no other antivirus, parts of
real-time protection off, cloud protection off, threats set to "allow".
Learned on CI: GitHub's machines set the ForceDefenderPassiveMode policy while Defender runs in
normal mode, so passive mode is reported as raw values and not judged; a policy exclusion written
to the registry showed up in `Get-MpPreference` at once.
Second part, section `hardening` (part of `--quick`), built 2026-12-07 and NOT YET RUN ON
WINDOWS: UAC (off, no prompt, remote filtering off), Secure Boot, memory integrity and Credential
Guard as configured, firewall profiles (off, or on but allowing all inbound) and inbound allow
rules for programs in user-writable folders (missing program, or present), Remote Registry,
WebClient and Telnet running, Security log size, PowerShell script block / module / transcript
logging, command line in process events, WSUS over HTTP, Point and Print driver installation,
SmartScreen, PowerShell execution policy, Windows Script Host, AppLocker / WDAC / software
restriction presence. Nine findings are shared with `security_posture`.
Third part, added to `hardening` 2026-12-07 and NOT YET RUN ON WINDOWS: a small WMI reader
(src/win/wmi.rs: COM by table position, SELECT queries only) feeding BitLocker state per volume,
the TPM, the security services virtualization-based security is running (so memory integrity is
now judged as `security_posture` judges it, with the configured value as fallback) and the
newest installed update; the audit policy per subcategory; Office macro settings of signed-in
users; the root certificates in the machine, Group Policy and enterprise stores (listed, not
judged). New shared findings: BitLocker system drive, data drives, updates older than 45 days,
connection auditing noise. Own: successful sign-ins not audited, Office runs all macros.
Phase 2 is built with that. Moved or left out, with the reason:
- LSA protection and WDigest: phase 7, with the other credential checks.
- Firewall rules by port, SMBv1, Remote Desktop exposure: phase 5, with the listeners.
- Whether the Security log reaches back three days, and log clearing: phase 8 (needs the log).
- End-of-life build: needs a table of builds and dates that would go stale; not planned.
- PowerShell v2, AutoRun, Sysmon configuration, certificates with exportable private keys,
  judging the root certificates: not built; no source checked for them yet.
- AV: registered products, Defender state (real-time, tamper protection, passive mode,
  signature age, last scans), third-party EDR services and drivers, Defender for Endpoint
  onboarding.
- Defender allowed list: path, extension, process and IP exclusions (local and policy),
  attack surface reduction rules and their exclusions, controlled folder access allowed apps,
  threats set to allow, cloud protection, network protection, PUA, sample submission.
  Flags: whole drive, user-writable folder, Temp, Downloads, script and binary extensions,
  script hosts.
- Defender detection and quarantine history.
- Hardening: patch level, last update, end-of-life build, WSUS over HTTP; BitLocker (state
  only), Secure Boot, TPM, virtualization-based security, Credential Guard, LSA protection;
  UAC level and remote UAC filtering; AppLocker, WDAC, software restriction policies;
  PowerShell v2, language mode, execution policy; Office macro settings; SmartScreen;
  AutoRun and AutoPlay; Windows Script Host.
- Risky services and features: Print Spooler and Point and Print, WebClient, Remote
  Registry, SMBv1, Telnet, TFTP, IIS, OpenSSH server, WSL, Hyper-V, Sandbox.
- Logging: audit policy, log sizes and retention, PowerShell script block, module and
  transcript logging, process command-line capture, Sysmon.
- Certificates: non-Microsoft roots, user and machine certificates with exportable private
  keys, client-authentication certificates.
- Firewall: profile state, default actions, inbound allow rules for 445, 3389, 5985, 5986,
  22, 135; rules added in the look-back window.

### Phase 3: software inventory
Built 2026-12-08, NOT YET RUN ON WINDOWS, as two sections:
`software` (part of `--quick`): the uninstall lists (64-bit, 32-bit, each user whose registry is
loaded) with name, version, publisher, install day, install folder, whether the folder exists
and who below administrator level can write to it; packaged apps registered for the machine
(only those outside Windows' app folders get a line). Findings: an everybody's program in a
folder users can change (Medium), remote access software by name (Low), tools intruders also use
(Info), packaged apps from outside the Store folders (Low), entries whose folder is gone (Info).
`programs` (not in `--quick`; walks until the time budget ends): .exe, .scr, .com and .pif files
in the Public folders, ProgramData, every profile's AppData and top folder, and odd folders at
the root of the system drive; each checked for a trusted signature; those without one listed
with size, date and SHA-256; signed ones counted per signer. Findings: changed after signing
(High), a Windows system program's name outside Windows (High, Medium for a Microsoft-signed
copy), named like a document (High), unsigned and loose in a shared or profile folder (Medium),
the count of unsigned ones by folder (Info), Program Files folders the installed list does not
account for (Info).
Second part, built 2026-12-08, NOT YET RUN ON WINDOWS:
`drivers` (part of `--quick`): every service entry of type kernel or file system driver, with
its file (the entry's path forms made into a normal path), state, start type, signature, the
maker's name and description from the file's version information, and who below administrator
level can change the file. A line each for drivers that are not Windows' own. Findings: no
trusted signature (High when running), a file users can change (High), a file outside Windows
and Program Files (Medium), raw hardware and memory access drivers by file name (Medium when
running; the kind attackers bring along, without a claim that the copy is a vulnerable one),
entries whose file is missing (Info). Prompted by the first real run: a lighting suite had
installed memory-lighting modules for hardware the PC does not have, with such a driver running.
`browsers` (part of `--quick`): Chrome, Edge and Brave extensions per Windows profile and
browser profile, from each manifest (name, version, what it asks for, where it updates from),
and `ExtensionInstallForcelist` policy entries (machine and loaded users). Findings: forced by
policy (Medium), not updating from the browser's store (Low), access to every website (Info).
NOT BUILT: matching drivers against a published vulnerable-driver list by hash; Firefox;
MSI records and App Paths; Program Files itself is not walked for signatures; package managers
and runtimes; OpenSSH `authorized_keys`. BUILT 2026-12-13: editor extensions (VS Code and the
editors built on it), with one installed from a file pointed out. Remote access tools
are recognised by installed name only, not by service or running process (phase 5).
- Registry: uninstall keys (64-bit, 32-bit, per-user), MSI records, Store packages, App Paths.
- Folders: Program Files, Program Files (x86), ProgramData, each user's AppData Local,
  LocalLow, Roaming and Local\Programs, folders at drive roots. Per executable: version,
  signer, size, dates.
- Cross-check: executables with no registered entry; unsigned executables in user-writable
  places; registered entries whose files are gone.
- Package managers and runtimes: winget, Chocolatey, Scoop, Python, Node, Java, .NET.
- Browser extensions, Office add-ins, VS Code extensions.
- Drivers: third-party, unsigned, and matches against a known-vulnerable driver list.
- Remote access tools: AnyDesk, TeamViewer, ScreenConnect, RustDesk, Splashtop, VNC, Chrome
  Remote Desktop, Quick Assist, ngrok, Tailscale, ZeroTier, other RMM agents, OpenSSH server
  and `authorized_keys`.
- Dual-use tools: PsExec, rclone, MEGAsync, AdFind, network scanners, archive tools in
  odd places.
- Hiding places: WSL distros, Docker, local virtual machines.
- Server roles: domain controller, Entra Connect, certificate authority, ADFS, Exchange,
  SQL Server, IIS, SCCM, Azure Arc, cloud VM identity.
- Built-in lists (remote tools, vulnerable drivers, dual-use tools) live in data files with
  a date and a documented update step.

### Phase 4: persistence
Built 2026-12-08, NOT YET RUN ON WINDOWS, as two sections in `--quick`:
`persistence`: services (the program, or for a Windows-hosted service its DLL; account; start
type; state), Run / RunOnce / policy Run keys (machine 64- and 32-bit, each loaded user), startup
folders (machine and every profile), scheduled task files (each "start a program" action,
account, enabled), WMI command-line and script event consumers, and the hooks: Winlogon Shell
and Userinit, AppInit DLLs, Image File Execution Options debuggers, SilentProcessExit monitors,
LSA authentication / notification / security packages, BootExecute, AppCert DLLs, and the
signature of the programs reachable from the sign-in screen (sethc, utilman, osk and others).
Each target file is checked: there or not, signed by whom, changeable by whom. Findings: a hook
not as shipped (High), a WMI subscription (High), a command built the way attackers build them
(High), a machine-wide autorun whose file users can change (High), a missing target users could
supply (Medium), no trusted signature (Medium), unquoted service paths (Low, shared with
`security_posture`), missing targets (Info). Windows' own services and tasks are counted, not
listed.
`environment`: machine and per-user variables from the registry, each PATH and PSModulePath
folder with whether it exists and who can write to it. Findings: a machine search-path folder
users can write to (High), code-loading variables (Medium), secret-looking variables (Low; the
value is never written), missing folders (Info).
BUILT 2026-12-13: Active Setup, print monitors and print processors, time providers, netsh
helpers, a user's logon script (`UserInitMprLogonScript`) and screensaver, where a startup
shortcut points (the shortcut file is read: location block, environment-variable block, or
its list of shell items), and StartupApproved (an entry switched off in the startup list is
marked and left out of the findings). COM class overrides and PowerShell profiles were built
earlier.
BUILT 2026-12-15: shell extensions (icon-overlay and right-click-menu handlers, one entry per
library) and Winsock providers (name-lookup and protocol providers, both catalogs).
NOT BUILT: BITS jobs as persistence, Group Policy logon
scripts, the filters and bindings of WMI
subscriptions, process environment. BUILT 2026-12-13: what starts each task (its triggers),
whether it signs in with a stored password (`HF-PERS-TASK-STORED-PASSWORD`, High when the
account is on `--privileged-list`), Office add-ins (also Click-to-Run's own registry) and files
in Word's and Excel's startup folders.
~~NOT BUILT: Active Setup, COM class overrides, shell extensions, print and port monitors, time~~
~~providers, netsh helpers, Winsock providers, BITS jobs, PowerShell profiles, logon scripts,~~
~~screensaver, where a startup shortcut points, the task's triggers and stored credentials, the~~
~~filters and bindings of WMI subscriptions, StartupApproved (entries a user switched off still~~
~~show as enabled), process environment.~~
- Run and RunOnce keys (machine, 32-bit, per-user), startup folders, Active Setup.
- Services: binary path, account, start type, signer, binary present, unquoted paths.
- Scheduled tasks: action, account, trigger, hidden flag, stored credentials, signer.
- WMI event subscriptions.
- Image File Execution Options debuggers, SilentProcessExit, AppInit DLLs, AppCert DLLs.
- Winlogon Shell, Userinit and notify; LSA authentication, notification and security
  packages; boot execute.
- COM class overrides in user hives; Explorer shell extensions.
- Print monitors, port monitors, time providers, netsh helper DLLs, Winsock providers.
- BITS jobs, PowerShell profiles, logon and Group Policy scripts, screensaver.
- Accessibility programs replaced (`sethc.exe`, `utilman.exe`, `osk.exe`).
- Environment variables: system, per-user, process. Flags: PATH entries missing or writable
  by non-admins, entries ahead of System32, code-loading variables (`COR_PROFILER`,
  `DOTNET_STARTUP_HOOKS` and similar), writable `PSModulePath`. Secret-looking values redacted.

### Escalation paths (across phases; started 2026-12-08, ~~NOT YET RUN ON WINDOWS~~ run on a real PC from 2026-12-09)
The user's aim: the tool should point out nearly every way up by itself, in few words.
Built: `src/escalate.rs` (one `Step` per way up; `reach` sorts by who can take it); every
judgement module has `escalations(&Facts)`; sections add `ESCALATION` records; the summary prints
`WAYSUP` and `ESC` lines; `--paths` prints only those. Sources of steps so far: a machine-wide
autorun's program replaceable, its folder writable, its file missing in a writable folder, a
service's settings or registry key changeable, an unquoted service path with a creatable
prefix, the machine's Run keys / Winlogon key / Startup folder writable, a driver file
replaceable or missing in a writable folder, an installed program's folder writable, a machine
search-path folder writable, a control right or privileged group held by a non-administrator,
AlwaysInstallElevated, Point and Print, readable SAM / SYSTEM / SECURITY files.
Learned on the first real run (2026-12-09): "can write" must mean "can put content there".
Every user may create folders in `C:\` and nobody may create a file; a group may be allowed to
create subkeys under a service's key without being able to change its settings; a leftover
permission may allow deleting only. `perm::putters` is the question now asked everywhere a
planted file or a changed setting is the point. One real Windows behaviour is left out on
purpose and noted here: Network Configuration Operators may create subkeys under the Dnscache
service key, which has been shown to lead to SYSTEM; the tool does not report it.
Added 2026-12-09 (NOT YET RUN ON WINDOWS). The user: the tool itself must say what is wrong
and how to patch it, readable by a person without an assistant; output is not to be made
smaller. So the default output is now `src/human.rs`: ways up grouped by who can take them,
each with How / Where / When / Check / Fix (`escalate::advice`, keyed by the `via` text and
guarded by a test), then every finding with Seen / Why / Fix / Id, then what ran. The same
report heads the `.txt` file, before the `==== DATA` line; `--lines` prints the tab-separated
summary. New steps: UAC off or never asking, Winlogon DefaultPassword present (HF-HARD-AUTOLOGON-PASSWORD), setup answer files
with a password (HF-HARD-ANSWER-FILE-PASSWORD), running raw-access drivers as one
administrators-only entry.
First real run of that build (2026-12-09, elevated): the report read as intended. One new step
was false and is removed: "a scheduled task's file can be changed". Stock Windows 11 gives
Users full control of the MareBackup task file, and the Schedule service checks a task file
against a hash kept in the registry, so rewriting the file is no way up (source: scrt.ch,
2025-05-20; the permissions were confirmed on the PC with Get-Acl). A way up open only to a
group without members no longer makes a High finding (`persist::Facts.nobody`).
Second batch 2026-12-09 (NOT YET RUN ON WINDOWS): `credentials` section (`src/creds.rs`,
`src/win/creds.rs`; this is the file-and-registry half of phase 7 and the user's item 9: cloud
token caches for the Global Administrator question, SSH keys, saved sessions, Group Policy
passwords, WDigest, LSA protection); who may open each loaded raw-access driver's device
(`win/drivers.rs::device`, names guessed from the service and file name); per-user COM class
overrides of machine classes (a persistence finding, not a way up).
Same batch: `lateral` section (`src/lateral.rs`, `src/win/lateral.rs`): the registry half of
phase 5 (SMB signing, SMB 1, LLMNR, NetBIOS, LmCompatibilityLevel, anonymous access, Remote
Desktop and NLA, LAPS, shares). Listeners, sessions and share permissions are still phase 5.
Third batch 2026-12-09 (NOT YET RUN ON WINDOWS). The user set the credential scope: only what
moves through the network, reaches any administrator, or goes "up and out" to a tenant (Global
Administrator); personal and developer secrets are out, so Git, npm, Docker and netrc were
removed from the list. Added: Entra Connect and admin-module signs; driver SHA-256 and the
blocklist switch; and the first half of phase 6: `downloads` (quick) and `streams` (deep) in
`src/downloads.rs` / `src/win/downloads.rs` (the user's items 6 and 7). Phase 6 still lacks:
hashes of downloads, Teams/Slack/Discord folders, drive roots, `--ads full`, entropy, streams
on system folders, timestamp tricks, shadow copies, Recycle Bin. (`--ioc` built 2026-12-12.)
Hands-on check by the owner, 2026-12-09: no easy escalation through a game launcher's updater
service, which the tool had rated High. The tool's grouping was right (administrators only:
it skips the elevation prompt) and its severity was not; a program only an administrator's
account can replace is now Medium (`persist::Facts.admins`).
NOT BUILT (known ways up the tool does not look for yet): DLLs a service or program asks for
that are missing from the search path, COM classes in user hives that elevated programs load,
the Tasks folder's own permissions, named pipes and shared objects with open permissions,
who may open a raw-access driver's device, other stored credentials (saved sessions, the
credential manager, Group Policy preference passwords; phase 7), token privileges of the running services' accounts, a known-vulnerable installed
version (drivers by hash, software by version), UAC bypasses beyond "prompt off".

### Phase 5: live state and lateral movement paths
State 2026-12-09: about two thirds built, as section `lateral` (`src/lateral.rs`,
`src/win/lateral.rs`); run on a real PC and corrected once (firewall rules for one service
were read as opening others).
- BUILT 2026-12-09 (section `processes`, through Windows' management service so no process
  is opened): path, signer, parent, session; unsigned or in a user-writable location; a
  Windows system name outside Windows' folders; file gone. NOT BUILT: command line (left out
  on purpose: it can hold secrets), account.
- BUILT (listening ports with program, service and firewall note). BUILT 2026-12-13: the TCP
  connections open at the moment of the run, by program; a Windows launcher or script host
  connected to the internet is a finding, and so (joined with `processes`) is an unsigned
  program from a user-writable folder.
- BUILT 2026-12-09: `netsh portproxy` rules, hosts file, proxy and PAC settings (the script's
  site only). NOT BUILT: DNS cache, named pipes, routes.
- BUILT: SMB signing, SMBv1, shares and their permissions (permissions never exercised: the
  test PC has no share), guest logons, null sessions. NOT BUILT: admin shares as such, open sessions.
- BUILT: LLMNR, NetBIOS over TCP/IP. NOT BUILT: mDNS, WPAD.
- BUILT: RDP enabled, network level authentication, security layer, Remote Assistance, saved
  targets (in `credentials`), sign-ins (in `events`). BUILT 2026-12-13: Restricted Admin mode
  accepted (`DisableRestrictedAdmin` = 0), shadowing without consent.
- BUILT: WinRM running, basic and unencrypted sign-in, TrustedHosts, CredSSP, HTTP and HTTPS
  listeners (added 2026-12-10). Findings: TrustedHosts wildcard or entries (Medium/Low),
  CredSSP delegation enabled (Medium/Low). NOT BUILT: credential delegation settings beyond CredSSP.
- BUILT: NTLM level, LM hashes stored, blank passwords over the network, anonymous access.
  BUILT 2026-12-13: LDAP client signing, Kerberos encryption types allowed by policy, NTLM
  minimum session security; the outgoing NTLM restriction is recorded, not judged.
- PARTLY: PuTTY and WinSCP sessions, Remote Desktop targets (in `credentials`). BUILT
  2026-12-09: mapped drives. BUILT 2026-12-13: each user's SSH `known_hosts` (names; hashed
  entries counted) and `config` (connections set up, and settings that switch a check off).
  NOT BUILT: recent network targets.
- BUILT 2026-12-13: saved Wi-Fi networks (name, security, joined by itself or when asked,
  hidden), from the wireless service's profile files; the key is never read. Findings: an open
  network joined by itself (Medium), WEP/TKIP/open networks (Low), the list (Info). Profiles
  of adapters no longer present are listed as leftovers only. Counted, not judged: profiles
  that make this machine an access point. NOT BUILT: VPN profiles and connection sharing (the
  test PC has neither, so there is no real data to write them from).
- ADDED 2026-12-09, not in the first plan: SSH server (OpenSSH and others, settings, accepted
  keys); LAPS on domain machines; which network profile the last network has; exposure on the
  Public profile; a part of the report for what was checked and is in order.
- ADDED 2026-12-10, CORRECTED 2026-12-12: firewall profile defaults. The two findings added
  here on 2026-12-10 (`HF-LAT-FIREWALL-OFF`, `HF-LAT-FIREWALL-ALLOW-INBOUND`) repeated the
  hardening section's `HF-HARD-FIREWALL-OFF` and `HF-HARD-FIREWALL-ALLOWS-INBOUND` and are
  REMOVED, with the `FWPROFILE` records. Hardening's own check read the default action
  backwards since it was built (1 taken as Allow; Microsoft documents 0 = Allow, 1 = Block)
  and is fixed. `lateral` now takes the profiles from hardening's reader (policy first) and
  uses them in each listener's note: "no allow rule found, so blocked by the profiles'
  default", or reachable whatever the rules say when a profile is off or allows by default.
  "Checked and in order" still reports all profiles on with Block.
- ADDED 2026-12-12: listeners behind a shared `svchost.exe` are matched to firewall rules by
  service as well as by port and program. Named pipes: the check opens each pipe once and does
  not open single-client pipes at all (it was connecting to every pipe twice).

### Phase 6: files, downloads and hidden data
State 2026-12-10: about three quarters built, as sections `downloads` (quick) and `streams` (deep)
(`src/downloads.rs`, `src/win/downloads.rs`); proven with two rounds of planted files on a
real PC.
- BUILT: recent downloads in each user's Downloads, Desktop, Temp, Outlook attachment cache
  and `C:\Users\Public`. BUILT 2026-12-10: Teams (classic), Slack, Discord, Signal, Telegram and
  Skype download folders, and `C:\PerfLogs`. BUILT 2026-12-13: what lies directly in the root
  of each fixed drive (Windows' own files there are left out).
  BUILT per file: size, signer, real type from its first bytes, Mark of the Web (zone and
  site; ~~source URL, referrer~~ changed 2026-12-09: only the site is kept, the rest of an
  address can hold a token), SHA-256 for files without a trusted signature. Flags BUILT:
  executable, script, ISO, LNK from the internet; double extension; extension that does not
  match content; right-to-left override in a name. NOT a flag: archives from the internet
  (listed only).
- NOT BUILT: executables and scripts created anywhere on fixed volumes in the look-back window
  (the `programs` section covers user-writable places without a date filter).
- BUILT: alternate data streams in user profiles and ProgramData; harmless streams counted,
  not listed; flags for executable header, script text, large, invisible characters in the
  name. BUILT 2026-12-13: `--ads full` (every fixed NTFS drive). NOT BUILT: high entropy, "in
  a system directory" as a flag.
- NOT BUILT: other hiding tricks: extended attributes, junctions and symlinks into odd places,
  hidden plus system attributes in user folders, names ending in a dot or space.
- NOT BUILT: timestamp tampering signs (creation later than modification, zeroed sub-seconds).
- PARTLY: Recycle Bin contents (BUILT for programs and scripts, names and dates; folders and
  other kinds not listed). BUILT 2026-12-13: deleted folders that hold programs or scripts,
  with how many; other deleted things counted; shadow copy state (how many, oldest, newest; in
  `hardening`, as administrator).
- BUILT 2026-12-12 (`src/ioc.rs`): `--ioc` matching for hashes, names, paths, domains,
  addresses and text, against every record of the run and against the SHA-256 of every running
  and self-starting program. A hash match is Critical, any other High; the report says what
  was compared. It is NOT a disk sweep: files the report does not list are not hashed.

### Phase 7: credential exposure and privilege escalation
State 2026-12-09: built within the scope the owner set that day (only what moves through the
network, reaches an administrator, or reaches a tenant), as section `credentials`
(`src/creds.rs`, `src/win/creds.rs`) and the escalation checks; proven with planted files on
a real PC, where no secret value appeared in the reports.
Presence, kind, owner and age only. Never values. (Age: NOT BUILT.)
- PARTLY: privileged footprint: admin accounts with profiles or live sessions (in `identity`).
  BUILT 2026-12-13: privileged names from `--privileged-list`. NOT BUILT: Kerberos tickets per session.
- BUILT: Credential Manager (files counted; ~~entry names~~ not read 2026-12-09: listing them
  would hand the tool the stored secrets), autologon, cached logon count, WDigest, LAPS. NOT
  BUILT: `runas /savecred` as such, services and tasks running as domain accounts as a finding.
- BUILT: Azure CLI, Az PowerShell, AWS, gcloud and kube files; Entra Connect; signs of an
  admin workstation (added 2026-12-09). NOT BUILT: Graph SDK, Azure Arc and VM identity.
- BUILT: PuTTY, WinSCP, FileZilla, SSH private keys and whether they are encrypted, saved
  Remote Desktop servers. BUILT 2026-12-13: saved Remote Desktop connection files (where to,
  as whom, whether a password is saved in them). NOT BUILT: RDCMan, mRemoteNG, VNC registry
  passwords, SSH agent keys.
- ~~Developer files: `.git-credentials`, `.netrc`, `.npmrc`, `.env`, Docker `config.json`,
  GitHub CLI hosts file, Terraform state.~~ (dropped 2026-12-09 by the owner: "We dont need
  more creds than movement in the network ... We dont care about personal or work things".
  Git, npm, Docker and netrc were built that morning and taken out again.)
- BUILT: `unattend.xml` and sysprep files, cached Group Policy passwords. NOT BUILT: IIS
  `web.config` and `applicationHost.config` connection strings, SCCM network access account.
- BUILT: PowerShell history lines that look like passwords (~~line number only~~ a count).
  ~~User files: password manager databases, files named like password lists, Outlook PST
  files, Sticky Notes~~ (out of scope 2026-12-09: personal things).
- ~~Browsers: saved-login count per profile.~~ (out of scope 2026-12-09 unless the owner asks:
  personal things.)
- PARTLY: readable SAM, SYSTEM or SECURITY files (BUILT for the live files). NOT BUILT:
  backups and shadow copies of them. BUILT 2026-12-13: copies of the SAM, SECURITY and SYSTEM
  hives (told by the hive's own top-level keys, whatever the file is called), dumps of the
  sign-in process (told by the dump's own module list), and `ntds.dit` copies, in the drive
  roots, the temporary and shared folders and each user's desktop, download and document folders.
- BUILT (see "Escalation paths" above): AlwaysInstallElevated; service permissions and service
  registry keys writable by users; writable service, task and autorun binaries; writable
  Program Files subfolders and folders on PATH; rights such as SeImpersonate held by accounts
  that are not services.
- NOT BUILT: build feature `creds` (the section can be left out of a build if an EDR blocks
  the tool). 2026-12-09: Defender did flag a build; the owner's answer is allowlisting.

### Phase 8: event log summary
State 2026-12-09: about two thirds built, as section `events` (`src/events.rs`,
`src/win/events.rs`); run on a real PC and corrected once (an event number means something
only together with its provider). Its unit tests use events exported from that PC.
Counts, first and last time, and the top few examples per item, within the look-back window.
- BUILT: failures by account and source, RDP logons with source address, network logons from
  other machines. NOT BUILT: explicit-credential logons, admin logons as such.
- BUILT: new accounts, additions to Administrators. BUILT 2026-12-12: accounts deleted, lockouts, additions to other local groups.
- BUILT: new services and drivers (repeats grouped), new scheduled tasks. BUILT 2026-12-12: Windows Installer installs, removals and failures.
- BUILT: cleared logs, audit policy changes, Defender exclusions added, Defender turned off.
  BUILT 2026-12-12: clock changes by a program or person of five minutes or more (not the
  time service, not waking from sleep); Defender protection settings changed; settings that
  tamper protection put back.
- BUILT: Defender detections and actions.
- BUILT 2026-12-10: PowerShell script blocks flagged as suspicious, named by kind (encoded and
  run, downloads, memory writes, script-scanning bypass, Defender changes, account changes);
  explicit-credential use toward other machines; password resets and accounts enabled.
- BUILT 2026-12-12: permanent WMI subscriptions registered (5861), BITS jobs and transfers
  (odd ones apart from updaters'), AppLocker and WDAC blocks, files refused into protected
  processes, inbound firewall allow rules added (by hand apart from by programs), Remote
  Desktop sessions from Remote Desktop's own log when the Security log cannot be read.
  NOT BUILT: Sysmon if present, firewall profile changes.
- BUILT 2026-12-12: the same event many times is one line with a count and the first time; a
  PowerShell script logged in parts is one script; every log that is shorter than the
  look-back is named, not only the Security log.
- ADDED 2026-12-09, not in the first plan: how far back the Security log really reaches
  (without it "nothing in 30 days" can mean "the log holds six").

### Phase 9: correlation, scoring and fleet use
State 2026-12-10: started. BUILT (`src/joined.rs`, not yet run): a recent arrival that starts
by itself; a recent unsigned arrival that is running; an unsigned program active under a
Defender exclusion; a file Defender flagged that is still active; an unsigned program from a
user folder that listens on the network. ~~State 2026-12-09: not started.~~ A first form of the verdict line exists (counts and coverage);
the report's "At a glance" block is a step toward the score.
BUILT 2026-12-10 (`src/score.rs`, `src/baseline.rs`, `src/allow.rs`; not yet run):
- Score (REDONE 2026-12-12; the weights below are the first version and are gone: the risk
  word now comes from the worst finding alone, bands 0-19, 20-49, 50-74, 75-89, 90-100, and
  further findings and ways up move the number within the band; docs/HELP.md part 4).
  First version: 0-100 from finding severity weights and ways-up count, with a risk word (low,
  moderate, elevated, high, critical). A `SCORE` tab line, a JSON `score` object, and a line
  in the human report. Weights: Critical 40, High 15, Medium 5, Low 1, Info 0; ways up: 20
  for any, 10 extra per named user.
- `--baseline FILE`: loads a previous HuntFacts JSON, tags each finding as New, Unchanged or
  Changed (by id and evidence), lists resolved findings; a `BASELINE` tab line, JSON objects,
  and a section in the human report. Since 2026-12-12 a file that cannot be used stops the
  run (exit 3) for `--baseline`, `--allow` and `--ioc` alike, and the report warns when the
  baseline is from another machine. (Before: errors printed to stderr and the run would
  continue without a baseline.)
- `--allow FILE`: `# comment`, `HF-ID` (suppress all with that id), `HF-ID<TAB>pattern`
  (suppress only when the evidence contains the pattern). Suppressed findings are listed in
  the JSON, the text file and the human report so they cannot hide a problem silently.
  2026-12-12: `HF-CHECK-NAME-*` covers a family (a rule as wide as `HF-*` is refused); a rule
  with text covers a finding only when every item it lists is covered, otherwise the finding
  stays whole; rules that matched nothing or only part are reported.
- BUILT 2026-12-12: timeline (`src/timeline.rs`): every dated fact on one clock, in the
  report, as `TIMELINE` lines and in the JSON. ATT&CK map (`src/attack.rs`): findings by
  technique. Sixth joined finding: Defender's protection lowered within an hour of a
  detection (fired on real data).
- Joined findings across sections, for example: an excluded folder that holds an unsigned
  executable that a service or task runs; a remote access tool installed in the look-back
  window by an account with a failed-logon burst; a download with Mark of the Web that is
  also a persistence target.
- Overall score and verdict line, shaped to feed rcalink `assess_box`.
- `--baseline`: only new or changed items since an earlier run.
- `--allow`: known-good items, with every suppression listed in the run record.
- BUILT 2026-12-13: `--jsonl`, one JSON object per line (run, finding, section, record,
  timeline, attack), each with the host and the run's start time, for a SIEM.
- BUILT 2026-12-15 (`src/fleet.rs`, command `fleet PATH...`): the JSON reports of many machines
  compared: machines worst first, each finding with the machines that have it, and what few
  machines have (compared among machines that ran with the same rights, with machine names,
  user folders, version numbers and random ports taken out of what is compared). Rare items
  marked. Run on real reports of one PC only; a real fleet has not been seen.
- JSON schema documented for RCALink.

### Phase 10: release readiness
State 2026-12-09: not started, with two facts in hand. Defender began removing the unsigned
exe that day (`Trojan:Win32/Bearfoos.A!ml`, a machine-learning verdict; cause not established),
and the owner decided on allowlisting by name and hash instead of evasion. 2026-12-13: the
log shows only copies dropped into a temporary folder by the agent were flagged, never the
build itself; the program now carries its file details and a manifest (`build.rs`); signing
and the report to Microsoft are still open (TRACKING.md section 0a). Real-box runs so
far: one workgroup PC only.
- Code signing decision and, if chosen, signed builds.
- Notes for a security team: what the tool does, its hash, why an EDR may flag it. The
  tool never adds its own exclusion.
- Real-box runs: workgroup PC, domain-joined PC, Entra-joined PC, hybrid, Windows Server,
  Server Core, domain controller, ARM64 Windows. Results recorded in the README test table.
- Performance record: time per section on each box, largest output size.
- Data handling notes: the report is sensitive and holds personal data; where it is kept
  and for how long.

### Later, outside this tool
- Execution evidence as its own tool: Prefetch, Amcache, Shimcache, BAM, UserAssist, SRUM,
  jump lists, USB device history.
- Whole-volume stream scan through the NTFS file table (reader exists in DiskSizeFacts).
- Browser download and visit history (needs a SQLite reader).
- A background-job mode in rcalink for tools, so deep scans do not need resume.

## 7. Open questions for the user

1. ~~Name and repo visibility.~~ (settled in use: HuntFacts, private repository; still called
   a working name.)
2. Is `--ad` wanted at all, and off by default? (still open)
3. ~~Code signing: buy a certificate, or run unsigned and document the hash?~~ (answered
   2026-12-09 for now: run unsigned, publish the hash, allowlist by name and hash in
   ThreatDown, AVG Cloud Business and Defender. Signing stays a phase 10 question.)
4. The original list skipped number 8. Was there an item? (still open)
5. Added 2026-12-09: can a domain-joined, an Entra-joined, a Windows 10 and a Server machine
   be made available for testing? A third of the checks have never seen their data.
6. Added 2026-12-09: Microsoft's block policy and VirusTotal for hashes ("we will explore more
   in the future"): when?
