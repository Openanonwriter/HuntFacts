# HuntFacts help

HuntFacts is one Windows program, `HuntFacts.exe`. It reads a Windows machine and reports the
misconfigurations and leftovers an attacker would use: the ways one account can become a more
powerful one, the ways onto and off the machine over the network, and signs that somebody has
been there. It changes nothing on the machine except the two report files it writes.

This document lists every command, option, section and finding the current source has. It is
the start of the help document: where a check has never fired on real data, `TRACKING.md` says
so, and this document does not repeat that for each one.

Written 2026-12-09 for the source at that date. `HuntFacts.exe --help` prints the short form.

## 1. Quick start

```
HuntFacts.exe selftest                      does this build work on this machine? reads only, writes nothing
HuntFacts.exe --quick --out C:\hf-out       the fast sections (seconds), report on the screen and in two files
HuntFacts.exe --all --budget 600 --out C:\hf-out    every section, including the two that walk the disk
HuntFacts.exe --paths                       only the ways up, a few lines
```

Run it from an elevated prompt ("Run as administrator") for full coverage. Without that it
still runs, says what it could not read, and adds the finding `HF-RUN-NOT-ELEVATED`.

Use it only on machines you are authorized to examine.

## 2. Commands

One of these says what to do. With no arguments at all, HuntFacts prints its help and reads nothing.

| Command | What it does |
|---|---|
| `--quick` | Runs the sections marked *quick* in part 5: registry, service-manager, event-log and small file reads. Seconds. |
| `--all` | Runs every section, including the *deep* ones that walk the disk. Give it `--budget`. |
| `--only a,b` | Runs only the named sections (names from `--list`, comma-separated, no spaces). |
| `--paths` | Runs sections and prints only the verdict and the ways up. Alone it means the quick sections; it can be combined with `--all` or `--only`. |
| `--list` | Prints every section this build has: name, quick or deep, and what it covers. Reads nothing from the machine. |
| `selftest` | Checks this build's Windows plumbing on this machine, one line per check (`ok` or `FAIL`), ending `SELFTEST passed` or the number failed. Reads only, writes no file. Run it first on any new kind of machine. |
| `probe sig FILE...` | How each file is signed, by whom, and whether this machine trusts the signature. |
| `probe acl PATH...` | Who below administrator level can change each file or folder. |
| `probe hash FILE...` | SHA-256 of each file. |
| `fleet PATH...` | Compares the JSON reports of many machines: files, or folders of them. See *Many machines* in part 4. It reads the reports only, touches no machine, and writes nothing. `--json` prints the comparison as JSON. |
| `--version` | Prints the version. |
| `--help`, `-h`, `/?` | Prints the short help. |

Give only one of `--quick`, `--all`, `--only`. `probe`, `selftest` and `fleet` read only and write no file.

## 3. Options

| Option | Default | What it does |
|---|---|---|
| `--out DIR` | the folder `HuntFacts.exe` is in | Where the two report files go. The folder is created if needed. |
| `--skip a,b` | none | Leaves these sections out of `--quick` or `--all`. |
| `--budget SECS` | `45` | Stops cleanly after this many seconds (1 to 604800) and reports what it did not reach. The deep sections need more: `--budget 600` is a good start. |
| `--days N` | `30` | How far back the `downloads` and `events` sections look (1 to 3650). |
| `--lines` | off | Prints tab-separated lines (`VERDICT`, `SCORE`, `WAYSUP`, `ESC`, `FINDING`, `ATTACK`, `IOC`, `SECTION`) instead of the report for a person. For scripts and for an assistant reading the output. |
| `--json` | off | Prints the whole JSON document instead. The files are still written. |
| `--jsonl` | off | Prints one JSON object per line instead, for a log pipeline or a SIEM. See *Lines for a SIEM* in part 4. The files are still written. |
| `--baseline FILE` | none | A previous HuntFacts `.json` file. Each finding is tagged new, changed or unchanged against it, and findings that are gone are listed as resolved. The report warns when the baseline is from another machine. |
| `--allow FILE` | none | Known-good findings to leave out of the report and the score. See *The allowlist* below. |
| `--privileged-list FILE` | none | Your own list of accounts that should never be signed in on an ordinary machine (domain administrators and the like), one per line as `DOMAIN\name`, `name` (any domain) or a SID; `#` starts a comment. A sign-in session of one of them here is `HF-ID-PRIVILEGED-SESSION` (High; Low when it is only a network sign-in, which leaves no reusable secret), a profile is `HF-ID-PRIVILEGED-PROFILE` (Medium). A file that cannot be used stops the run. |
| `--ads full` | off | With the `streams` section: search every fixed NTFS drive for hidden data streams, not only user profiles and ProgramData. |
| `--ioc FILE` | none | Your own indicators, compared with everything the run reads. See *Your indicators* below. |

A file given to `--baseline`, `--allow` or `--ioc` is read before anything on the machine is.
If it cannot be used the run stops with exit code 3 and writes nothing: a report made without
the list its reader asked for would look complete and not be.

**The allowlist** (`--allow`). One rule per line; `#` starts a comment.

| Line | Covers |
|---|---|
| `HF-LAT-RDP-ON` | Every finding with this id. |
| `HF-HARD-FIREWALL-*` | Every finding whose id starts so. A `*` is understood at the end only, and a rule as wide as `HF-*` or `HF-HARD-*` is refused. |
| `HF-PROC-UNSIGNED<TAB>C:\Tools\mytool.exe` | The finding only when **every** thing it saw contains the text of some rule for that id. A finding lists several things; a rule written for one of them does not hide the others, or one that turns up later. |

Nothing is hidden: suppressed findings are listed in the report's SUPPRESSED part (and as
`SUPPRESSED` lines), with the rule that covered each. So are rules that matched nothing (a
mistyped id, or something no longer there: `ALLOWUNUSED`) and rules that covered only part of
a finding, which is then kept whole (`ALLOWPARTIAL`). Keep the file where only administrators
can change it: whoever can edit it can quieten the report.

**Your indicators** (`--ioc`). One per line; `#` starts a comment; a tab and then a note is
kept and shown with any match.

| Line | Read as |
|---|---|
| 64 hex characters | The SHA-256 of a file. |
| 40 hex characters | A SHA-1, compared with **certificate thumbprints only** (root certificates). Files are not hashed with SHA-1. |
| 32 hex characters | An MD5: **not compared**, and the report says how many were left out. |
| `evil-updater.exe` | A file name (by its ending). Matches that name at the end of a path, not `myevil-updater.exe`. |
| `\AppData\Roaming\upd\` | A path fragment (it has a slash). Matches anywhere in a path. |
| `bad.example.net`, `https://bad.example.net/x` | A domain. Sub-domains match; `notbad.example.net` does not. |
| `203.0.113.7` | An address. |
| `name:` `path:` `domain:` `ip:` `sha256:` `sha1:` `text:` | Says which it is when the line alone does not (`text:` matches anywhere, four characters or more). A line HuntFacts cannot place stops the run with the line number. |

Everything is compared without regard to case against every field of every record the run
wrote (programs that start by themselves, running programs, downloads, listed program files,
services installed, events, settings, certificates). When the list has SHA-256 values,
HuntFacts also hashes every running program and everything that starts by itself, which the
sections do not do; that may take up to 60 seconds beyond `--budget`. A hash match is the
Critical finding `HF-IOC-HASH-MATCH` (exit code 2); any other match is the High finding
`HF-IOC-MATCH`. **No match is an answer about what was compared, not about the whole
machine**: the report's YOUR INDICATORS part says exactly what that was. Other files on the
disks are not hashed; this is not a disk sweep.

Planned and **not built** (HuntFacts refuses them by name rather than ignoring them):
`--resume`, `--ad`.

## 4. What comes out

**On the screen** (unless `--lines`, `--paths`, `--json` or `--jsonl`): a report meant to be read and
acted on without anybody explaining it.

| Part | Content |
|---|---|
| Header and "At a glance" | Machine, time, who ran it and whether elevated; counts; the risk word and score with what they rest on; the ways-up count; the five worst findings; coverage; with `--ioc`, whether anything matched. |
| 1. Ways up | Every way an account can become a more powerful one, grouped: open to any user; open to a named account; administrators only (it skips the elevation prompt); not usable at present. Each has How, Where, When, Check (a command to confirm it by hand) and Fix. |
| 2. Findings | Everything wrong or worth a look, worst first, each with what was seen (one line per item), why it matters, the fix, its id and MITRE ATT&CK technique. |
| Your indicators (only with `--ioc`) | Match or no match, and exactly what the list was compared with. |
| Timeline | Every dated fact the sections read, on one clock, newest first, in UTC: Defender detections and protection switched off, exclusions added, services installed, tasks created, accounts created and added to groups, logs cleared, flagged PowerShell, files that arrived, programs deleted, open sign-in sessions. The same thing several times in a row is one line with a count. The screen shows the newest 150; the files have all of them. It holds only what could be read: a cleared or unreadable log leaves a gap, not a quiet hour. |
| Attack techniques | The findings grouped by MITRE ATT&CK technique, worst first: the bridge to the detections in your own tooling. |
| Checked and in order | Checks that passed and say so (no SSH server, signed file sharing, LSA protection on, ...). Only some checks report here. |
| What ran | Each section: ran in full, could not read something (and what), stopped by the budget, or not run. |
| Resolved (only with `--baseline`), Suppressed (only with `--allow`) | Findings gone since the baseline; findings the allowlist covered, and rules that matched nothing or only part of a finding. |
| About this tool | Version and the SHA-256 of the program that ran. |

Parts 1 and 2 always have those numbers. The later parts are numbered as they come, because
some are only there when asked for; this document names them.

**The risk word and the score.** The word comes from the worst finding alone: Critical gives
*critical*, High *high*, Medium *elevated*, Low *moderate*, nothing above Info *low*. Many
small findings never add up to a worse word than the worst of them earns. The score (0 worst,
100 best) is for sorting machines: it lies in the band of that word (0-19, 20-49, 50-74,
75-89, 90-100), and within the band it falls with each further finding at the worst level,
each finding one level below (a quarter as much) and each way up open to a non-administrator.
The report says in words what the score rests on, and says so when coverage was partial
(not elevated, a section stopped or something unreadable): a good score then proves less.
Findings covered by the allowlist are not counted.

**Two files**, `HuntFacts-<host>-<UTC time>.txt` and `.json`:

- The `.txt` file starts with the same report. After the line beginning `==== DATA` every line
  is one fact: a record type in capitals, then tab-separated `name=value` fields.
- The `.json` file has the same facts as one document (`schema`, `verdict`, `score`, `run`,
  `findings`, `attack`, `timeline`, with `--ioc` `indicators`, with `--baseline` `baseline`,
  with `--allow` `suppressed`,
  `sections` with their `records` and `errors`).

**Severity**: Critical, High, Medium, Low, Info.

**Exit code**: `0` nothing at Medium or above; `1` Medium or High findings; `2` Critical
findings (a hash from your `--ioc` list counts); `3` bad option, or a file given to `--allow`,
`--baseline` or `--ioc` that cannot be used; `4` the report files could not be written.

**Finding ids** (`HF-...`) name the check, never the machine, and stay the same across
versions, so two runs can be compared.

**Many machines** (`HuntFacts.exe fleet PATH...`): give it the `.json` reports of several
machines, as files or as folders of them. It prints:

| Part | Content |
|---|---|
| 1. Machines | Each machine, worst first: risk word and score, findings by severity, whether its run was elevated, the report's date. Where a machine has several reports the newest is used and the others are named. |
| 2. Findings across the machines | Each finding id with how many machines have it and which, by severity and then the fewest machines first. With three machines or more, a finding only one has is marked. |
| 3. What few machines have | Programs that start by themselves, running programs, listening ports, installed programs, drivers, browser and editor extensions, administrators and shared folders that one machine has and the others do not (in a large fleet: no more than one machine in twenty). Needs three machines or more. |
| 4. What the comparison could not see | Machines not run as administrator, and sections that did not read everything. |

Two things are the same thing when they differ only by what differs between machines for no
reason: the machine's own name, the user's folder, version numbers and ids in folder names,
and port numbers Windows hands out at random. Things are compared only among machines that ran
with the same rights, so what a run without administrator could not see is not counted as
missing. Reports made by different builds of HuntFacts are named as such: a newer build reads
more, and a thing only its machines show may be rare for that reason alone. Rare is where to
look first; it is not a verdict.

**Lines for a SIEM** (`--jsonl`): one JSON object per line, nothing else on the screen. Every
line has `line` (what kind it is), `host`, `run_started`, `tool` and `schema`, so a line can
be understood, and joined to the rest of its run, without the others.

| `line` | What else is on it |
|---|---|
| `run` | `verdict`, `score`, and `run` (who ran it, elevated or not, Windows version, times). Always first. |
| `finding` | The finding's own fields beside the common ones: `id`, `severity`, `title`, `evidence`, `why`, `fix`, `attack`, `section`. |
| `section` | `section`, `status`, `reason`, `ms`, `errors`, and how many `records` it wrote. |
| `record` | `section`, `record` (the record type, as in part 8) and `data` (the record's fields). |
| `timeline`, `attack` | One timeline entry or one ATT&CK technique with its findings, under `data`. |
| `suppressed`, `allowlist_rule_unused`, `allowlist_rule_partial`, `baseline`, `indicators`, `indicator_match` | Only with `--allow`, `--baseline` or `--ioc`; content under `data`. |

## 5. Sections

*Quick* sections are part of `--quick`. *Deep* sections walk the disk and run only with
`--all` or `--only`.

### `system` (quick)
The machine, the Windows build, who is running HuntFacts and with what rights.
Findings: `HF-RUN-NOT-ELEVATED`, `HF-RUN-REPORT-NOT-PROTECTED`.

### `identity` (quick)
Local accounts and where each comes from, groups and members, password and lockout policy,
domain and Entra join, every user right and who holds it, sign-in sessions, profiles. With
`--privileged-list`, the accounts you name are looked for among the sign-in sessions and the
profiles. Without administrator Windows shows only your own sessions, and the
`PRIVILEGEDLIST` record says so.

| Finding | Meaning |
|---|---|
| `HF-ID-GUEST-ENABLED`, `HF-ID-BUILTIN-ADMIN-ENABLED` | The Guest or built-in Administrator account is enabled. |
| `HF-ID-NO-PASSWORD-REQUIRED`, `HF-ID-SHORT-PASSWORDS`, `HF-ID-NO-LOCKOUT` | An account needs no password; very short passwords are allowed; wrong passwords never lock an account. |
| `HF-ID-ADMIN-PASSWORD-NEVER-EXPIRES`, `HF-ID-UNUSED-ACCOUNT` | An administrator's password never expires; accounts nobody uses. |
| `HF-ID-ADMINS-BROAD-GROUP`, `HF-ID-ADMINS-ENTRA-PRINCIPAL`, `HF-ID-ADMINS-UNRESOLVED-SID` | Who is in Administrators: a group everybody is in, a cloud directory role, an account that no longer exists. |
| `HF-ID-PRIVILEGED-GROUP-MEMBER`, `HF-ID-REMOTE-GROUP-BROAD` | Members of groups that amount to control of the machine; broad groups allowed to sign in remotely. |
| `HF-ID-RIGHT-UNEXPECTED`, `HF-ID-RIGHT-GIVEN-BY-HAND` | A powerful user right held by somebody who should not have it; rights given to accounts that are not built in. |
| `HF-ID-CLOUD-LINKED-ACCOUNT`, `HF-ID-DISCONNECTED-SESSION`, `HF-ID-ORPHAN-PROFILE` | Accounts that sign in with a cloud identity; sessions left open; profiles whose account is gone. |
| `HF-ID-PRIVILEGED-SESSION`, `HF-ID-PRIVILEGED-PROFILE` | Only with `--privileged-list`: an account you named is signed in on this machine now; an account you named has a profile here, so it has signed in before. |

### `defences` (quick)
Registered antivirus products, Microsoft Defender's state, and everything Defender is told to
ignore.

| Finding | Meaning |
|---|---|
| `HF-DEF-REALTIME-OFF`, `HF-DEF-PART-OFF`, `HF-DEF-OFF-BY-POLICY` | Real-time protection, or a part of Defender, is off, or switched off by policy. |
| `HF-DEF-TAMPER-OFF`, `HF-DEF-CLOUD-OFF`, `HF-DEF-NETWORK-PROTECTION-OFF`, `HF-DEF-SIGNATURES-OLD` | Tamper protection, cloud protection or network protection off; old signatures. |
| `HF-DEF-EXCLUSIONS`, `HF-DEF-EXCLUSION-RISKY`, `HF-DEF-THREAT-ALLOWED` | What Defender does not scan; exclusions an intruder would choose (user-writable folders, whole drives, script hosts); threats set to "allow". |

### `hardening` (quick)
User Account Control, Secure Boot, memory integrity, firewall profiles and rules, BitLocker,
exposed Windows services, logging, updates, printer-driver installation, SmartScreen,
application control, Office macros, root certificates, setup leftovers.

| Finding | Meaning |
|---|---|
| `HF-HARD-UAC-OFF`, `HF-HARD-UAC-NO-PROMPT`, `HF-HARD-REMOTE-UAC-OFF` | UAC off; administrators elevated without being asked; local administrators get full rights over the network. |
| `HF-HARD-SECURE-BOOT-OFF`, `HF-HARD-MEMORY-INTEGRITY-OFF` | Secure Boot off; memory integrity not running. |
| `HF-HARD-FIREWALL-OFF`, `HF-HARD-FIREWALL-ALLOWS-INBOUND`, `HF-HARD-FIREWALL-STALE-RULES`, `HF-HARD-FIREWALL-USER-FOLDER-RULES` | A firewall profile is off, or its default for inbound connections is Allow (`DefaultInboundAction` 0; not set means Block, which is Windows' default); allow rules for programs that are gone, or that sit in user-writable folders. Policy settings are read before local ones. |
| `HF-HARD-BITLOCKER-SYSTEM-DRIVE`, `HF-HARD-BITLOCKER-DATA-DRIVES` | Drives not encrypted. |
| `HF-HARD-NO-SHADOW-COPIES` | No earlier state of any drive is kept (asked of Windows as administrator): nothing for System Restore or "previous versions" to go back to. Common on new installations; also what a machine looks like after ransomware deleted them. |
| `HF-HARD-INSTALL-ELEVATED`, `HF-HARD-POINT-AND-PRINT`, `HF-HARD-PASSWORD-FILES-READABLE` | Any user may install with full rights; any user may install a printer driver; the password database files are readable by users. Each is also a way up. |
| `HF-HARD-AUTOLOGON-PASSWORD`, `HF-HARD-ANSWER-FILE-PASSWORD` | A plain-text password stored for automatic sign-in; setup answer files that still hold a password. Each is also a way up. |
| `HF-HARD-REMOTE-REGISTRY`, `HF-HARD-TELNET`, `HF-HARD-WEBCLIENT-RUNNING` | Windows services running that should not be. |
| `HF-HARD-AUDIT-LOGON-OFF`, `HF-HARD-AUDIT-CONNECTION-NOISE`, `HF-HARD-SECURITY-LOG-SMALL`, `HF-HARD-PS-SCRIPT-LOGGING-OFF` | Sign-ins not recorded; an audit setting that floods the log; a small Security log; PowerShell script logging off. |
| `HF-HARD-UPDATES-OLD`, `HF-HARD-WSUS-HTTP` | No recent updates; updates fetched without encryption. |
| `HF-HARD-SMARTSCREEN-OFF`, `HF-HARD-OFFICE-MACROS-ALL`, `HF-HARD-ROOT-KEY-ON-MACHINE` | SmartScreen off; all Office macros allowed; a trusted root certificate whose private key is on this machine. |

### `software` (quick)
Every installed program on record (64-bit, 32-bit, per user), packaged apps, and the
extensions of code editors (VS Code and the editors built on it), from each editor's own list.
Findings: `HF-SW-INSTALL-DIR-WRITABLE` (also a way up), `HF-SW-REMOTE-ACCESS`,
`HF-SW-INTRUDER-TOOLS`, `HF-SW-PACKAGE-OUTSIDE-STORE`, `HF-SW-FOLDER-GONE`,
`HF-SW-EDITOR-EXTENSIONS` (the list), `HF-SW-EDITOR-EXTENSION-FROM-FILE` (one installed from a
file, not from the editor's marketplace).

### `drivers` (quick)
Every kernel driver Windows has an entry for: file, state, signer, maker, version; the
SHA-256 of every driver that is not Windows' own, looked up in a built-in list of known
vulnerable and malicious drivers (LOLDrivers; the report shows the list's date); for loaded
hardware-access drivers, who may open the driver's device.

| Finding | Meaning |
|---|---|
| `HF-DRV-KNOWN-BAD` | This exact file is a known vulnerable or malicious driver. |
| `HF-DRV-UNSIGNED`, `HF-DRV-FILE-WRITABLE` | A driver without a trusted signature; a driver file users can replace (a way up). |
| `HF-DRV-RAW-ACCESS`, `HF-DRV-ODD-PLACE` | Drivers that hand programs direct hardware and memory access; drivers loaded from temporary, data or user folders. |
| `HF-DRV-MISSING-FILE-PLANTABLE`, `HF-DRV-FILE-MISSING` | An entry whose file is gone from a folder users can write to (a way up); entries whose file is not there. |
| `HF-DRV-BLOCKLIST-OFF` | Windows' own blocklist of vulnerable drivers is switched off. |

### `browsers` (quick)
Chrome, Edge and Brave extensions per profile, with what each may do.
Findings: `HF-BRW-FORCED-EXTENSION`, `HF-BRW-EXTENSION-NOT-FROM-STORE`, `HF-BRW-EXTENSION-ALL-SITES`.

### `persistence` (quick)
Everything that starts by itself: services, Run keys of the machine and of every loaded user,
startup folders, scheduled tasks, WMI subscriptions (elevated only), sign-in and boot hooks,
COM classes a user's registry replaces, Active Setup, a user's logon script and screensaver,
shell extensions (the libraries Explorer loads for marks on icons and for right-click menus),
Winsock providers (libraries Windows loads into every program that uses the network), and the
libraries the print spooler, the Windows Time service and netsh load because the
registry names them; Office add-ins (Click-to-Run Office keeps its own in its own copy of the
registry, which is read too) and files in Word's and Excel's startup folders. For a scheduled
task the record says what starts it and whether it signs in with a stored password (task
files need administrator). A shortcut in a startup folder is read: the entry is the program it
points at and what it gives that program, not the shortcut file. An entry switched off in
Task Manager's or Settings' startup list is still listed, marked `enabled=no` and "switched
off in the startup list", and is left out of the findings: it does not start. Windows' own
services, tasks and libraries are counted, not listed.

| Finding | Meaning |
|---|---|
| `HF-PERS-TARGET-WRITABLE`, `HF-PERS-FOLDER-WRITABLE`, `HF-PERS-MISSING-PLANTABLE` | A program that starts by itself can be replaced, has a writable folder, or is missing from a writable folder. Each is a way up. |
| `HF-PERS-SERVICE-SETTINGS-WRITABLE`, `HF-PERS-UNQUOTED-PATH-PLANTABLE`, `HF-PERS-AUTORUN-PLACE-WRITABLE` | A service's settings, an earlier name on an unquoted path, or a machine-wide startup place can be written by users. Each is a way up. |
| `HF-PERS-UNQUOTED-SERVICE-PATH` | A service path with spaces and no quotes (where nothing can be planted today). |
| `HF-PERS-SUSPICIOUS-COMMAND`, `HF-PERS-UNSIGNED`, `HF-PERS-TARGET-MISSING` | Commands that look like an intruder's; unsigned programs that start by themselves; entries naming a file that is gone. |
| `HF-PERS-PS-PROFILE` | PowerShell profile scripts exist and run whenever PowerShell starts (Medium when machine-wide). |
| `HF-PERS-HOOK`, `HF-PERS-WMI-SUBSCRIPTION`, `HF-PERS-COM-OVERRIDE` | A sign-in or boot hook that is not as Windows ships it; WMI subscriptions; a user's registry replacing a machine COM class. |
| `HF-PERS-PRINT-MONITOR`, `HF-PERS-PRINT-PROCESSOR`, `HF-PERS-TIME-PROVIDER`, `HF-PERS-NETSH-HELPER` | A library that is not part of Windows is registered to be loaded by the print spooler (as SYSTEM), by the Windows Time service, or by netsh each time it runs. Low when a maker's trusted signature vouches for it (printer makers register monitors); High when it is unsigned, untrusted, or sits in a folder users' programs can write to. |
| `HF-PERS-WINSOCK-PROVIDER`, `HF-PERS-SHELL-EXTENSION` | A Winsock provider that is not part of Windows: loaded into every program that uses the network (Low when a maker's trusted signature vouches for it, High when unsigned or in a folder users' programs can write to). Shell extensions from makers other than Microsoft, loaded into Explorer (Info; an unsigned one is also under `HF-PERS-UNSIGNED`). |
| `HF-PERS-LOGON-SCRIPT`, `HF-PERS-SCREENSAVER` | A user's registry names a script to run at every sign-in (`UserInitMprLogonScript`); a user's screensaver is a program that is not part of Windows. |
| `HF-PERS-TASK-STORED-PASSWORD` | A scheduled task signs in with an account's stored password, which an administrator of the machine can read back. Low; High when the account is on your `--privileged-list`. |
| `HF-PERS-OFFICE-ADDIN`, `HF-PERS-OFFICE-STARTUP-FILE` | Office add-ins from makers other than Microsoft that load when the Office program starts (Info; an unsigned one is also under `HF-PERS-UNSIGNED`); a file in Word's STARTUP or Excel's XLSTART folder, which the program opens at every start (Medium). |

### `processes` (quick)
The running programs, as Windows' management service lists them (HuntFacts opens no process
itself): each one's file, signer, parent and session. Microsoft's own are counted, the others
listed. Command lines are not read. A file inside an installed app package
(`Program Files\WindowsApps`) has no signature of its own; it is shown as `package`, not as
unsigned, and the package's own signature is not verified.

| Finding | Meaning |
|---|---|
| `HF-PROC-WINDOWS-NAME` | A running program has the name of a Windows system program and is not in Windows' folders. |
| `HF-PROC-FILE-GONE` | A running program's file is no longer on the disk. |
| `HF-PROC-UNSIGNED-USER-PLACE`, `HF-PROC-UNSIGNED` | Programs with no signature, or one Windows does not trust (shown as "signed by X, but Windows does not trust the signature"), running from folders any user's programs can write to; the same running from anywhere else. HuntFacts's own process is marked as such. |

### `environment` (quick)
Environment variables of the machine and each loaded user, and every folder on the search
paths with who can write to it. A value whose name says it is a secret is never written.
Findings: `HF-ENV-PATH-WRITABLE` (a way up), `HF-ENV-PATH-MISSING`, `HF-ENV-CODE-LOADING`, `HF-ENV-SECRET`.

### `credentials` (quick)
Stored credentials that let somebody move: to another machine, up to an administrator, or out
to a cloud tenant. Where they lie, whose they are and who else can read them. **No value of a
credential is ever written.** Personal and developer secrets (source hosting, package
registries) are out of scope on purpose.

It looks at: Azure CLI and Azure PowerShell token caches, AWS keys and single sign-on cache,
Google Cloud, Kubernetes, SSH private keys (and whether each has a passphrase), FileZilla,
PowerShell history (lines that look like passwords are counted, not copied), Credential
Manager files, saved WinSCP, PuTTY and Remote Desktop sessions, Group Policy preference files,
WDigest, LSA protection, Entra Connect, and PowerShell modules for administering a tenant or
domain.

| Finding | Meaning |
|---|---|
| `HF-CRED-WDIGEST`, `HF-CRED-LSA-UNPROTECTED` | Passwords kept in memory in plain text; LSA protection off. |
| `HF-CRED-GPP-PASSWORD` | A Group Policy file on the machine holds a password (also a way up). |
| `HF-CRED-READABLE-BY-OTHERS` | One user's stored credentials can be read by other users (also a way up). |
| `HF-CRED-CLOUD-TOKENS`, `HF-CRED-PLAIN-STORED`, `HF-CRED-PS-HISTORY` | Cloud sign-in tokens on the machine; passwords or keys usable as they lie; command history that may hold passwords. |
| `HF-CRED-ENTRA-CONNECT`, `HF-CRED-ADMIN-TOOLS` | The machine synchronises the directory; tenant or domain administration tools are installed, so accounts used here are likely privileged. |
| `HF-CRED-SAVED-CONNECTIONS` | Where this machine's users can go from here, saved Remote Desktop connection files among them (where to, as whom, and whether a password is saved in the file). |
| `HF-CRED-HIVE-COPY`, `HF-CRED-LSASS-DUMP`, `HF-CRED-NTDS-COPY` | A copy of the SAM, SECURITY or SYSTEM registry hive, a memory dump of the Windows sign-in process, or a copy of an Active Directory database lies in a drive root, a temporary or shared folder, or a user's desktop, download or document folder. Each is told by what is inside the file (a hive's own top-level keys, a dump's own list of modules), so a renamed copy is found and a file that only has the name is not. High; a SYSTEM hive alone is Low. |

### `lateral` (quick)
What lets a sign-in be captured, passed on or reused across machines, and what this machine
offers to the network: file-sharing settings, name lookups, old sign-in protocols, anonymous
access, Remote Desktop, Windows Remote Management, SSH, LAPS, shared folders and who may use
them, port forwarding, the hosts file, proxies, mapped drives, every listening port with its
program and service, and what the firewall does with each one: whether a stored allow rule
lets it in (matched by port, program and, behind a shared `svchost.exe`, by service) and on
which profiles, and what the profiles do by default when no rule does. Block rules are not
weighed and nothing is tested from outside. Named pipes open to everyone are listed too (see
part 7 for how that check is made). Saved Wi-Fi networks are read from the wireless service's
profile files (name, security, whether joined by itself, whether hidden; the key in the file
is not looked at). Networks saved for an adapter that is no longer in the machine are listed
in the `WIFI` records as leftovers and are in no finding: they are never joined.

| Finding | Meaning |
|---|---|
| `HF-LAT-PUBLIC-EXPOSURE` | Remote Desktop, file sharing, RPC, remote management or a risky service is let through the firewall on public networks, from any address. |
| `HF-LAT-RISKY-LISTENER`, `HF-LAT-LISTENERS` | A remote-control tool, database or management interface listening for other machines; the list of everything listening, each with its firewall note. |
| `HF-LAT-SSH-TARGETS`, `HF-LAT-SSH-CLIENT-WEAK` | The machines each user's SSH client remembers (from `known_hosts` and `config`; hashed entries are counted, keys are not kept); a client setting that switches off host-key checking or lends the user's keys to the machine connected to. |
| `HF-LAT-CONNECTIONS`, `HF-LAT-CONNECTION-LAUNCHER` | The programs connected to internet addresses at the moment of the run (one moment, not a history); a Windows script host or launcher among them (Medium for mshta, rundll32, regsvr32, certutil and their like; Low for PowerShell and the command prompt). |
| `HF-LAT-LDAP-SIGNING-OFF`, `HF-LAT-KERBEROS-OLD-ENCRYPTION`, `HF-LAT-NTLM-SESSION-WEAK` | LDAP client signing set to none; a policy allowing DES or RC4 for Kerberos; NTLM sessions allowed without 128-bit encryption. As Windows ships them, none of these says anything. |
| `HF-LAT-SSH-SERVER` | An SSH server is installed or running, or something listens on port 22: state, ports, whether passwords are accepted, how many keys are accepted and for whom. |
| `HF-LAT-RDP-ON`, `HF-LAT-RDP-NO-NLA`, `HF-LAT-RDP-OLD-ENCRYPTION`, `HF-LAT-REMOTE-ASSISTANCE` | Remote Desktop accepts connections; without sign-in first; with the old encryption; Remote Assistance invitations allowed. |
| `HF-LAT-SMB-SIGNING-NOT-REQUIRED`, `HF-LAT-SMB1`, `HF-LAT-INSECURE-GUEST`, `HF-LAT-NULL-SESSION` | File sharing without required signing; SMB 1 on; guest connections to shares; shares or pipes open without sign-in. |
| `HF-LAT-OLD-NTLM`, `HF-LAT-LM-HASHES-STORED`, `HF-LAT-BLANK-PASSWORDS-REMOTE`, `HF-LAT-ANONYMOUS` | Old LM or NTLMv1 answers sent; LM password forms stored; empty passwords usable over the network; anonymous connections given too much. |
| `HF-LAT-RDP-RESTRICTED-ADMIN`, `HF-LAT-RDP-SHADOW-NO-CONSENT` | Remote Desktop accepts sign-ins made with an administrator's password hash alone (`DisableRestrictedAdmin` = 0; Medium when Remote Desktop is on); other people's sessions can be watched or controlled without their consent (shadowing policy 2 or 4). Neither is set on a stock Windows. |
| `HF-LAT-NAME-POISONING` | LLMNR or NetBIOS name lookups are on. |
| `HF-LAT-WIFI-OPEN-AUTO`, `HF-LAT-WIFI-WEAK`, `HF-LAT-WIFI-SAVED` | The machine joins an open Wi-Fi network by itself whenever one of that name is in range (anybody can broadcast the name); saved networks with WEP, WPA-TKIP or no encryption; the list of saved networks. |
| `HF-LAT-WINRM-WEAK`, `HF-LAT-WINRM-TRUSTED-HOSTS`, `HF-LAT-WINRM-CREDSSP` | Windows Remote Management accepts basic or unencrypted sign-in; its client trusts any or named hosts without checking who they are; CredSSP hands the user's whole credential to remote machines. |
| `HF-LAT-WEAK-PIPES` | Named pipes that Everyone or anonymous connections can write to, each with the program serving it. |
| `HF-LAT-NO-LAPS` | A domain machine without local-administrator password rotation. |
| `HF-LAT-PORT-PROXY` | The machine forwards connections on to another address (`netsh interface portproxy`). |
| `HF-LAT-HOSTS-SECURITY`, `HF-LAT-HOSTS-ENTRIES` | The hosts file redirects update or security services; the hosts file's other entries. |
| `HF-LAT-PROXY`, `HF-LAT-MAPPED-DRIVES` | Web traffic sent through a proxy; network drives users have mapped. |
| `HF-LAT-SHARE-WRITABLE`, `HF-LAT-SHARES` | A share that accounts without administrator rights may change; the shares this machine offers. |

### `downloads` (quick; `--days`)
Recent programs, installers, scripts, disk images, shortcuts and archives in each user's
Downloads, Desktop, Temp and mail attachment cache and in `C:\Users\Public`, and directly in the root of each fixed drive: where each came
from (only the site, never the full address), who signed it, its SHA-256 when unsigned; and
programs and scripts deleted in the same period that are still in a Recycle Bin. Documents,
pictures and other personal files are counted, never listed.

| Finding | Meaning |
|---|---|
| `HF-DL-DISGUISED` | A file dressed up as something else: a program under a document's name, a hidden second extension, a character that reverses the name. |
| `HF-DL-KNOWN-BAD-DRIVER` | A recent file is a known vulnerable or malicious driver. |
| `HF-DL-UNSIGNED-FROM-INTERNET`, `HF-DL-CARRIER-FROM-INTERNET` | Unsigned programs, or scripts, disk images and shortcuts, that came from the internet. |
| `HF-DL-UNSIGNED-NO-MARK` | Unsigned programs with no download mark: they arrived some other way. |
| `HF-DL-PROGRAMS-FROM-INTERNET`, `HF-DL-DELETED-PROGRAMS` | Signed programs brought in lately; programs and scripts deleted lately, and deleted folders that hold programs or scripts (with how many). Other deleted things are counted. |

### `events` (quick; `--days`)
What the event logs record in the look-back window that an intruder would cause, or that a
defender needs to put things in order: the Security, System and Application logs, and the
logs of Defender, PowerShell, the firewall, the Background Intelligent Transfer Service (BITS),
code integrity, AppLocker, WMI, Task Scheduler and Remote Desktop. The Security log needs
administrator; without it, Remote Desktop sign-ins are taken from Remote Desktop's own session
log, and the report says so. A log this Windows does not have is named in the `EVENTS` record
(`logs_not_on_this_machine`) and is not an error. Command lines are not read. Of a flagged
PowerShell script only its kind is kept, never its text; of a download address only the host.
The same thing logged many times is one line that says how often and since when.

| Finding | Meaning |
|---|---|
| `HF-EVT-LOG-CLEARED`, `HF-EVT-LOG-SHORT`, `HF-EVT-AUDIT-CHANGED` | A log was wiped; a log (Security, System, PowerShell, Defender) does not reach back as far as asked, so "nothing found" proves nothing for the earlier days; what is recorded was changed. |
| `HF-EVT-ADMIN-ADDED`, `HF-EVT-ACCOUNT-CREATED`, `HF-EVT-ACCOUNT-DELETED`, `HF-EVT-GROUP-MEMBER-ADDED`, `HF-EVT-LOCKOUT` | An account was made administrator; accounts were created or deleted; an account was added to another local group (Remote Desktop Users, Backup Operators, ...); an account was locked out after wrong passwords. |
| `HF-EVT-SERVICE-ODD-INSTALL`, `HF-EVT-SERVICE-INSTALLED`, `HF-EVT-TASK-CREATED` | Services or drivers installed from temporary or user folders or as a command; everything installed; scheduled tasks created. |
| `HF-EVT-DEFENDER-DETECTION`, `HF-EVT-DEFENDER-OFF`, `HF-EVT-DEFENDER-EXCLUSION-ADDED` | Defender found something; its protection was switched off; something was added to its exclusions. |
| `HF-EVT-DEFENDER-TAMPER-BLOCKED`, `HF-EVT-DEFENDER-SETTING-CHANGED` | Tamper protection put back a setting that something tried to change outside the Windows Security app; a protection setting was changed (real-time, behaviour, script and download scanning, cloud protection, sample submission, tamper protection, exploit guard). Defender's own housekeeping values, changed by the hundred, are left out. |
| `HF-EVT-FIREWALL-RULE-BY-HAND`, `HF-EVT-FIREWALL-RULES-ADDED` | An inbound allow rule was added with the firewall console, netsh, PowerShell or a script host (who, with what, for which program, ports and profiles); inbound allow rules added by programs, by which program. |
| `HF-EVT-BITS-ODD`, `HF-EVT-BITS-TRANSFERS` | A background download made by a script or command-line tool, by a program outside Windows' and Program Files' folders, or from a numeric address; the background downloads of installed programs, by program and host. |
| `HF-EVT-LOAD-REFUSED`, `HF-EVT-APP-CONTROL-BLOCKED` | Windows refused to load a file into a protected process (an old add-on, or an attempt to put code in); AppLocker or Windows Defender Application Control blocked a program or script. |
| `HF-EVT-PROGRAMS-INSTALLED` | Programs installed, removed or failing to install through Windows Installer. |
| `HF-EVT-CLOCK-CHANGED`, `HF-EVT-WMI-SUBSCRIPTION` | The clock was moved by five minutes or more by a program or person (not the time service, not waking from sleep); a permanent WMI event subscription was registered. |
| `HF-EVT-PS-FLAGGED` | PowerShell ran script that Windows flagged as suspicious. Windows' own generated module code is set aside; the rest is listed by where it ran from and by what kind of thing it does (downloads, decodes and runs, writes into memory, switches off script scanning, touches Defender, creates accounts). The kind is told from words in the script, so a script that only mentions a command is named as if it used it; a long script logged in parts counts once. The script's text is never copied. |
| `HF-EVT-EXPLICIT-CREDENTIALS`, `HF-EVT-ACCOUNT-TAKEN-OVER` | An account used another account's password toward another machine; a password reset by somebody else, or a disabled account switched on. |
| `HF-EVT-FAILED-SIGNINS`, `HF-EVT-NETWORK-SIGNINS` | Many failed sign-ins; accounts signing in over the network from other machines. |
| `HF-EVT-RDP-SIGNINS`, `HF-EVT-RDP-FROM-INTERNET` | Remote Desktop sign-ins; Remote Desktop sign-ins from internet addresses. From the Security log, or without administrator from Remote Desktop's own log (sessions opened or reconnected). |

### Joined findings (no section of their own)
Made after every section has run, from what the sections wrote: the same file or program
turning up in two places. A section that did not run contributes nothing, so these need
`--quick` or `--all` to be complete.

| Finding | Meaning |
|---|---|
| `HF-JOIN-ARRIVED-AND-STARTS` | A program that arrived lately (downloads) is already set to start by itself (persistence). |
| `HF-JOIN-ARRIVED-AND-RUNNING` | An unsigned program that arrived lately is running now (downloads and processes). |
| `HF-JOIN-EXCLUDED-AND-ACTIVE` | An unsigned program runs or starts by itself from a place Defender is told not to scan (defences with persistence or processes). |
| `HF-JOIN-DETECTED-STILL-ACTIVE` | A file Defender flagged is still running or still set to start (events with persistence or processes). |
| `HF-JOIN-UNSIGNED-LISTENER` | An unsigned program from a user-writable folder is waiting for connections from the network (processes and lateral). |
| `HF-JOIN-UNSIGNED-CONNECTED` | An unsigned program from a user-writable folder holds a connection to an internet address (processes and lateral). |
| `HF-JOIN-DEFENCE-LOWERED-AFTER-DETECTION` | Defender's real-time protection or scanning was switched off, or an exclusion added, within an hour after Defender flagged something. Defender's own temporary exclusions do not count. The events do not say who did it. |

### `streams` (deep)
Named data streams hidden behind files and folders in every user profile and ProgramData;
with `--ads full`, on every fixed NTFS drive instead (Windows' own component store is left
out, and a drive with another file system is named as not searched). A whole drive is
hundreds of thousands of files: give it `--budget 1800` or more, and the record says whether
it ran out of time.
Ordinary ones are counted; any other is listed with what its first bytes are, and invisible
characters in a stream's name are written out. Run it with `--only streams --budget 600`.
Findings: `HF-ADS-HIDDEN-CODE` (a program or script in a stream), `HF-ADS-UNKNOWN-STREAMS`.

### `programs` (deep)
Program files in places users can write to, with their signatures, and folders in Program
Files that nothing on the installed list accounts for. Run it with `--only programs --budget 300`.
Findings: `HF-PROG-UNSIGNED`, `HF-PROG-LOOSE-UNSIGNED`, `HF-PROG-CHANGED-AFTER-SIGNING`,
`HF-PROG-WINDOWS-NAME`, `HF-PROG-DOUBLE-EXTENSION`, `HF-PROG-NOT-ON-INSTALLED-LIST`.

## 6. Ways up

Several sections also say where one account can become a more powerful one. These appear in
part 1 of the report, as `WAYSUP` and `ESC` lines with `--lines` or `--paths`, and as
`ESCALATION` records in the files.

| Group | Meaning |
|---|---|
| Open to any user | A group every user is in can do it. |
| Open to a named account | An account that is not an administrator can do it. |
| Administrators only | Only accounts that are already administrators can, so it is no way up for a normal user; it lets something running as that user skip the elevation prompt. |
| Not usable at present | It needs a group that has no members or an account that was deleted. Kept in the report, not counted as a way up. |

Kinds of way up the tool reports: a program that starts by itself can be replaced; its folder
is writable; its file is missing from a writable folder; a service's settings or registry key
can be changed; an unquoted service path where an earlier name can be created; a machine-wide
startup place is writable; a driver file can be replaced or is missing from a writable folder;
a loaded hardware-access driver's device is open to users; an installed program's folder is
writable; a search-path folder is writable; a powerful user right or group held by a
non-administrator; "always install elevated"; any user may install a printer driver; the
password database files are readable; UAC off or never asking; a stored automatic sign-in
password; a setup answer file or Group Policy file with a password; another user's stored
credentials readable.

## 7. What HuntFacts promises, and its limits

- It changes nothing on the machine except its two report files.
- It never writes the value of a credential or secret: only where it is, what kind, and whose.
  That holds for command lines too: a service, task or Run entry started with a key, token or
  password (`--key VALUE`, `/token:VALUE`, `PASSWORD=VALUE`, or the password in a
  `scheme://user:password@host` address) is shown with `<secret-of-N-characters-not-written>`
  in its place, in every output and in the events that name service paths. What is recognised
  is the option's name; a secret passed with no telling name before it cannot be told from any
  other argument and is not taken out.
- It uses no network. The list of known-bad drivers is built in and as old as the build.
- It does not read the memory of other programs and does not open the sign-in process.
- One check touches something that is running: to read who may write to a named pipe,
  HuntFacts has to open the pipe, and to the program serving it that is a client connecting
  and leaving at once. It opens each pipe once, for reading its permissions only (nothing can
  be read from or written to the pipe through that handle), skips Windows' own core pipes, and
  does not open a pipe made for a single client at all, because that would take the place of
  the one client it waits for; the `PIPES` record counts those. `--skip lateral` leaves the
  check out.
- It never adds itself to an antivirus exclusion list. Antivirus products may flag an unsigned
  build; allowlisting by name and hash is done by whoever deploys it. The program says what
  it is in its file details (name, version, maker) and its manifest asks for no elevation;
  `HuntFacts.exe selftest` prints both. It is never packed, renamed or otherwise disguised to
  get past a product. A wrong verdict is reported to the product's maker.
- When HuntFacts reads a file that an antivirus product considers malicious (it hashes
  unsigned programs in download folders, drivers, and with `--ioc` running programs), the
  product scans that file at that moment and may alert, naming HuntFacts as the program that
  touched it. Such an alert is about the file that was read. Look at the file path in the
  alert: if it is not `HuntFacts.exe` itself, HuntFacts has found you something.
- **A finding is something to look at, not a verdict; no finding is not a clean bill.** WHAT RAN
  in the report says what ran and what could not be read. A check that is not listed in this
  document was not made.
- Other users' folders, the Security log, BitLocker, the TPM and WMI subscriptions need
  administrator.
- Never tested so far: domain-joined and Entra-joined machines, Windows 10, Windows Server,
  third-party antivirus, running as SYSTEM, ARM64. `TRACKING.md` lists which checks have fired
  on real data and which have only unit tests.

## 8. Record types in the files

For reading the `.txt` data part or the JSON `records`. One line or object per fact.

| Section | Record types |
|---|---|
| system | `OS`, `RIGHTS` |
| identity | `ACCOUNT`, `GROUP`, `MEMBER`, `POLICY`, `JOIN`, `RIGHT`, `LOGON`, `DESKTOP`, `PROFILE`, `PRIVILEGEDLIST` |
| defences | `AV`, `DEFENDER`, `EXCLUSION`, `ASR`, `AGENT` |
| hardening | `UAC`, `BOOT`, `VBS`, `FIREWALL`, `FWRULES`, `FWRULE`, `BITLOCKER`, `SHADOWCOPIES`, `TPM`, `SERVICE`, `LOGGING`, `AUDIT`, `UPDATE`, `UPDATES`, `PRINTING`, `APPCONTROL`, `SCRIPTS`, `OFFICE`, `ROOTCERT` |
| software | `SOFTWARE`, `PROGRAM`, `PACKAGE`, `EDITOREXT` |
| drivers | `DRIVERS`, `DRIVER` |
| browsers | `BROWSERS`, `EXTENSION` |
| persistence | `PERSISTENCE`, `AUTORUN`, `HOOK`, `PLACE`, `COMOVERRIDE`, `PSPROFILE` |
| processes | `PROCESSES`, `PROCESS` |
| environment | `ENV`, `PATHENTRY` |
| credentials | `LSA`, `ADMINSIGNS`, `GPPPASSWORD`, `CREDSTORE`, `SECRETCOPY` |
| lateral | `NETSETTINGS`, `SSH`, `SSHCLIENT`, `CONNECTION`, `NETWORK`, `WIFI`, `SHARE`, `SHAREACCESS`, `LISTEN`, `PIPES`, `WEAKPIPE` |
| downloads | `DOWNLOADS`, `DOWNLOAD`, `DELETED` |
| events | `EVENTS`, `EVENT` |
| streams | `STREAMS`, `STREAM` |
| programs | `SCAN`, `WALKED`, `SIGNER`, `EXE`, `UNREGISTERED` |
| any | `ESCALATION` (a way up), `OK` (a check that passed), `ERROR` (something that could not be read) |

The data part of the `.txt` file also has `VERDICT`, `SCORE`, `WAYSUP`, `ESC`, `FINDING`, `RUN`,
`ATTACK` (one technique and its findings), `TIMELINE` (one dated fact), with `--ioc` `IOC`
(what was compared) and `IOCMATCH`, with `--allow` `SUPPRESSED`, `ALLOWUNUSED` and
`ALLOWPARTIAL`, with `--baseline` `BASELINE`, and
`SECTION` lines.

An `EVENT` record has `log`, `id`, `time`, `what` (the event in words), `summary` (the one
line the timeline prints), `detail` (the fields kept, as name=value), and where the same
thing was logged more than once `times` and `first`. The `EVENTS` record has the counts, the
oldest event each log still holds, and the logs that could not be read or are not on this
machine.

## 9. How this tool is tested, and how to prove it yourself

`scripts\prove.ps1` runs every test twice: once as you (not elevated) and once as
administrator (one UAC prompt), then puts the two together and says, test by test, where each
one passed. A pass counts only if it ran after the test program was last built: results left
from an older build are named and not counted. It exits 0 only when every test that can be proved on the machine passed in a pass
where it could have failed.

```
powershell -NoProfile -File scripts\prove.ps1                # both passes
powershell -NoProfile -File scripts\prove.ps1 -SkipDrivers   # leaves the driver section's test out, and says so
```

The result is in `target\proof\proof.txt`. A test is one of three kinds, told by its name, and
the test `rules_for_tests` reads the source and fails the build if any test breaks the rules:

| Kind | Rule |
|---|---|
| plain name | Must prove the same thing as a normal user and as administrator. It may not branch on whether it is elevated. |
| ends in `_as_admin` | Needs administrator. It is left out of an ordinary `cargo test` with the reason printed, and fails (not passes) if it is run without administrator. |
| ends in `_as_user` | Proves what the tool says when it lacks administrator. Fails if run elevated. |
| starts with `planted_` | Needs a throw-away machine set up with `.github\fixtures.ps1`. Fails without it; the proof lists these as NOT PROVED HERE. |

No test may pass without checking something: a test with no assertion, or one that returns
early when it cannot read what it wanted, fails `rules_for_tests`.

The tests in `src\win\proof.rs` are the "agrees with Windows" tests. Each asks Windows the same
question another way (its firewall interface, `auditpol`, `secedit`, `certutil`, `netsh`, the
event log reader, its shortcut object, CIM, .NET) and requires the same answer as the tool's
own reading: firewall profiles and rules, local accounts and administrators, Defender's state
and exclusions, signatures, SHA-256, listening ports, running programs, named pipes, event
counts, folder permissions, browser extensions, saved credentials, what every Start Menu
shortcut starts, which startup entries are switched off, the saved Wi-Fi networks, the open
connections (`netstat`, asked before and after), the SSH client's known machines (and
OpenSSH's own `ssh-keygen` where it is installed), the sign-in protocol settings, the fixed
drives, that a listed account which is signed in is found, the Office add-in keys, the saved
Remote Desktop files, the editor's extension list, the Winsock catalogs (`netsh winsock`), the
shell-extension keys, and as
administrator the audit policy, user rights, the Security log, shadow copies (`vssadmin`),
what starts each scheduled task and which sign in with a stored password (Task Scheduler's
own interface),
Secure Boot and disk
protection. A test in `src\run.rs` writes a real run as SIEM lines and has Windows read every
line back. One test has Windows write a memory dump of the test program itself and reads the
hive Windows keeps as the template for new profiles, to prove the readers on real files, and
plants a hand-made hive copy under a name that says nothing to prove it is found. They change
nothing on the machine; four of them write temporary files and remove them. One test runs the
sections that keep stored command lines on the real machine and requires that no value it
would write still holds a secret option's value.
