# HuntFacts: what is untested, and what to build next

Kept current after every batch. "Run on a real PC" means the owner's test PC (Windows 11 Pro,
build 26300, workgroup, Microsoft account), through rcalink, elevated and not. README.md has
what each run was compared with; PLAN.md has the design.

Last updated: 2026-12-15 (section 0h: a secret in a service's command line was being written out, fixed; Winsock providers, shell extensions, the fleet comparison). Before that: 2026-12-13, third batch (section 0g: copies of the password hives and sign-in process dumps, saved Remote Desktop files, Office add-ins, task triggers and stored passwords, editor extensions). Before that: 2026-12-13, later (section 0f: `--privileged-list`, open connections, SSH targets, sign-in protocol settings, drive roots, deleted folders, shadow copies, `--ads full`). Before that: 2026-12-13 (section 0e: startup shortcuts read, the startup list's switch, Active Setup, print monitors, time providers, netsh helpers, saved Wi-Fi networks, two Remote Desktop switches, `--jsonl`; 181 tests, 174 proved). Before that: 2026-12-12, later the same day (section 0d: every test now has to prove its pass, as a normal user and as administrator, with `scripts\prove.ps1`; 20 agreement-with-Windows tests; fourteen event-log checks built and run elevated). Before that: 2026-12-12 (section 0c: the firewall default read backwards, the score, the pipe check and seven other corrections; timeline, `--ioc`, ATT&CK map and a new joined finding built and run on this machine). Before that: 2026-12-10 (WinRM listeners/TrustedHosts/CredSSP, chat-app download folders). The installed build is the newest one; its hash is in `dist/SHA256SUMS`.

**History replaced 2026-12-13.** The repository was put back as one commit so that no detail of
the test PC stays in older versions of these notes. A commit hash named below (and in
README.md) is from the earlier history and no longer leads anywhere; the dates beside them
still hold. The notes themselves were kept, with machine details described by kind.

The plan and its state table: `PLAN.md`. How to use the tool: `docs/HELP.md`.

## 0. What "tested" means here (set 2026-12-09)

The owner asked for twice the breadth and twice the testing per phase. A check counts as
proven only with all four, and the matrix in section 4 says which it has:

1. **Unit**: tests on the development machine with made-up data (`cargo test`), and where
   real data can be exported (firewall rules, event XML), a replay of it through the same code
   before a build is asked to be approved.
2. **Agrees**: on the test PC its output equals Windows' own answer (a named command).
3. **Fires**: a planted or real positive case on the test PC was reported correctly.
4. **Quiet**: on stock settings it does not fire falsely (checked on the test PC; other
   Windows versions still open).

Real-PC runs have overturned made-up tests seven times so far (the seventh: deleted programs
with no bytes to recognise them by, caught because the count was predicted first): six of the first ten ways up,
a task file as a way up, an installer's files as downloads, a signed misnamed file missed, a
card reader's event 104 read as "log wiped", and firewall rules for one service read as
opening others. Each is now a unit test.

## 0h. Latest run (2026-12-15): a secret in a command line, Winsock providers, shell extensions, the fleet comparison

Drivers left out of the runs (the standing instruction). Nothing on the PC was changed.

**A promise the tool was breaking, found on real data and fixed.** The tool says it never
writes the value of a secret. On this PC a remote-management agent installed on 2026-12-13
runs as a service whose stored command line carries its key (`--key VALUE`), and HuntFacts
copied that line whole into the `AUTORUN` record, the JSON, the text file and the SIEM lines.
It was noticed while reading the fleet comparison's output. Now `model::command_without_secrets`
takes the value of a secret-named option out of every stored command line (services, tasks,
Run keys, shortcuts, Active Setup, WMI consumers, the hooks) and out of every event value, after
what the line starts has been worked out and before anything is judged or written; the report
shows `<secret-of-N-characters-not-written>` in its place. Covered: `--key VALUE`,
`--key=VALUE`, `/key:VALUE`, `KEY=VALUE`, and the password in `scheme://user:password@host`.
NOT covered, and it cannot be: a secret passed with no telling name before it.
Checked on this PC without ever showing the value: the key (24 characters, read from the
service's registry entry by the check itself) occurs 0 times in the two report files, the
screen report, the tab-separated lines and the SIEM lines of the new build. Five scratch files
of earlier runs that held it were deleted. A test on the real machine
(`nothing_written_holds_a_secret_from_a_command_line`) requires that no value a run of the
persistence, events and software sections would write changes when the function is applied
again.
The reports of runs made on this PC between 2026-12-13 and this fix hold that key. So do
administrator-only report files of elevated runs from that time in the session's scratch
folder, which the owner has to remove.

**Built**

| What | Seen on this PC | Compared with Windows |
|---|---|---|
| Winsock providers (`HF-PERS-WINSOCK-PROVIDER`) | FIRED (real): one maker's name-lookup provider in both catalogs, signed by its maker, so Low. It is the same library the events section shows Windows refusing to load into protected processes several hundred times. 14 provider libraries in all; Windows' own counted | yes: protocol providers' libraries and their count equal `netsh winsock show catalog`; name-lookup providers agree in number, in how many are active, and in description where the provider carries its own (`winsock_providers_agree_with_windows`) |
| Shell extensions (`HF-PERS-SHELL-EXTENSION`) | FIRED (real): 11 libraries, one from another maker (a graphics driver's right-click menu), listed as Info | yes: the same libraries as a second reading of the icon-overlay and right-click-menu keys (`shell_extensions_agree_with_windows`) |
| Fleet comparison (`fleet PATH...`, `src/fleet.rs`) | RAN on real reports of this one PC: its newest report beside three copies of a three-day-older one under other machine names. It named what was really new in three days (a remote-management agent's service, program and listening port; a game) and what only the newer build reads, and said the reports came from two builds | unit tests on made-up fleets of four; NOT seen on reports of different real machines |
| Remote-management software told by its maker where its name is an everyday word | FIRED (real): the agent above is now in `HF-SW-REMOTE-ACCESS` | unit |

**The proof, on the final source** (`scripts\prove.ps1 -SkipDrivers`, 2026-12-15): 207 tests.
192 passed as a normal user AND as administrator, 1 as a normal user only, 7 as administrator
only, 0 failed. Not proved in this run, and said so by the script: the drivers test (left out
on request) and the 6 `planted_` tests. Nine tests are new. The first try at the
administrator pass did not run (the UAC prompt was cancelled) and the script refused the
administrator results of the build before; it was run again and both passes are of one build.
After that an example address in three unit tests was changed, so the whole proof was run once
more on that source (2026-12-16 02:19Z): the same numbers, 0 failed.

**What real data changed in the fleet comparison.** Comparing two runs of the same PC showed
21 "rare" listening ports that were only port numbers Windows hands out at random, and paths
that differed only by a version number in an app package's folder name; both are now taken out
of what is compared. A short machine name (one letter in a test) was being replaced inside
other words and in drive letters; it is replaced only as a word of its own.

## 0g. Latest run (2026-12-13, third batch): credential copies, Office add-ins, tasks, editor extensions

Chosen by what this PC has real data for: it has Office add-ins, editor extensions and saved
Remote Desktop files; it has no Firefox, so Firefox was left. Drivers left out of the runs
(the standing instruction). Nothing on the PC was changed.

| What | Seen on this PC | Compared with Windows |
|---|---|---|
| Copies of the SAM, SECURITY and SYSTEM hives, dumps of the sign-in process, `ntds.dit` copies (`HF-CRED-HIVE-COPY`, `HF-CRED-LSASS-DUMP`, `HF-CRED-NTDS-COPY`, `SECRETCOPY` records) | QUIET, rightly: none among the 871 files looked at (0.2 s) | the readers are proved on files Windows wrote: the hive that is the template for new profiles (its top-level keys are found), and a memory dump Windows wrote of the test program itself (it names that program). A planted hand-made hive with the SAM hive's key, named `data.bin`, is FOUND; a real user hive named `sam.save` and the test program's dump named `lsass.dmp` are NOT (`real_hive_and_dump_files_are_read_and_a_renamed_copy_is_found`) |
| Saved Remote Desktop connection files | FIRED (real): two files that name a machine, neither with a saved password, listed under saved connections | yes: the same files and the same answer on saved passwords as a second reading (`remote_desktop_files_agree_with_windows`) |
| Office add-ins (`HF-PERS-OFFICE-ADDIN`) | 13 add-in entries, 6 loading at start, all Microsoft's own and signed so: counted, QUIET. One entry whose class is not registered is marked a leftover | yes: the same keys in the same five places, with the same load settings (`office_addins_agree_with_windows`) |
| Files in Word's and Excel's startup folders (`HF-PERS-OFFICE-STARTUP-FILE`) | QUIET: both folders are empty | unit only |
| Scheduled tasks: what starts each, and a stored password (`HF-PERS-TASK-STORED-PASSWORD`) | Elevated: 137 task actions read, 34 not Windows' own and listed with what starts them (15 at sign-in, 10 on a schedule, 2 at startup, the rest on events, set times and session changes); none signs in with a stored password, so the finding is QUIET, rightly | yes, as administrator: every task this tool lists is in Task Scheduler's own interface with the same answers on stored password, start at startup and start at sign-in (`task_triggers_and_stored_passwords_agree_with_windows_as_admin`) |
| Editor extensions (`EDITOREXT` records, `HF-SW-EDITOR-EXTENSIONS`, `HF-SW-EDITOR-EXTENSION-FROM-FILE`) | FIRED (real): two extensions, both from the marketplace, so the from-a-file finding is QUIET | yes: the same ids, versions and sources as PowerShell's reading of the editor's list (`editor_extensions_agree_with_windows`) |

**What real data changed while this was built**

- Office installed by Click-to-Run registers its add-ins' classes in its own copy of the
  registry, not where Windows looks: the first version found no library for any add-in.
- An add-in made with Visual Studio's Office tools names a manifest, not a library; the
  library beside it is what gets its signature checked.
- A hive's own record of its path holds only the last 32 characters, and a hive saved by a
  tool may carry none: so a hive is told by its top-level keys, and a user hive that is merely
  called `sam.save` is not reported.

**Not built in this batch.** Firefox (not on this PC), package managers, shell extensions,
Winsock providers, the filters behind WMI subscriptions, RDCMan, mRemoteNG and VNC stores (none
on this PC), Kerberos tickets, IIS and SCCM files, fleet comparison.

**The proof, on the final source** (`scripts\prove.ps1 -SkipDrivers`): 198 tests. 183 passed as
a normal user AND as administrator, 1 as a normal user only, 7 as administrator only, 0
failed. Not proved in this run, and said so by the script: the drivers test (left out on
request) and the 6 `planted_` tests. Nine tests are new; five are comparisons with Windows.
The first try at the administrator pass did not run (the UAC prompt was cancelled); it was
run again and both passes are of the same build.

**Elevated run of the tool** (High Mandatory Level by `whoami`): `selftest` passed;
`--quick --skip drivers`: exit 1, 55 findings (0 Critical, 1 High, 13 Medium, 19 Low, 22
Info), 12 of 13 sections in full; 2,319 lines for a SIEM. The check for hive copies and dumps
looked at 1,080 files as administrator and found none.

**A hole in the proof script, found by that cancelled prompt and closed.** The report stage
took the administrator results still lying on disk from the previous build and counted them
beside the new normal-user pass (175 "passed both"), although the tests had been rebuilt
since. It did say NOT PROVED, but only because a new test was in neither pass; with no new
test it would have called an old administrator pass proof of the new source. A pass now
counts only if it ran after the test program it is combined with was built; an older one is
named as from an older build and not counted (`scripts\prove.ps1`).

## 0f. Latest run (2026-12-13, later): identity, files and network items

The owner asked for the open identity, files and network items. Drivers left out of the runs
below (the standing instruction). Nothing on the PC was changed and nothing was planted.

**Built, with what this PC showed and what it was compared with**

| What | Seen on this PC | Compared with Windows |
|---|---|---|
| `--privileged-list FILE` (`HF-ID-PRIVILEGED-SESSION`, `HF-ID-PRIVILEGED-PROFILE`, `PRIVILEGEDLIST` record) | FIRED (real, with the signed-in account put on a list): its session is High, its profile Medium; a made-up domain account on the same list is not found. A missing file stops the run (exit 3) | yes: the account Windows says is running the test (`whoami`) is found by name, by SID and by bare name; a made-up name is not (`a_listed_account_that_is_signed_in_is_found`) |
| Open connections (`CONNECTION` records, `HF-LAT-CONNECTIONS`) | FIRED (real): 26 connections, 19 to internet addresses, by seven programs | yes: every connection `netstat` shows as established both before and after is in what the tool read (`open_connections_agree_with_windows`) |
| `HF-LAT-CONNECTION-LAUNCHER`, `HF-JOIN-UNSIGNED-CONNECTED` | QUIET: no script host or launcher, and no unsigned user-folder program, was connected outward | unit only |
| SSH client (`SSHCLIENT` record, `HF-LAT-SSH-TARGETS`) | FIRED (real): the user's `known_hosts` names four machines | yes: the same names as a second reading of the file, and OpenSSH's own `ssh-keygen -F` finds each (`ssh_targets_agree_with_windows`) |
| `HF-LAT-SSH-CLIENT-WEAK` | QUIET: there is no `config` file | unit only |
| LDAP signing, Kerberos types, NTLM session security | QUIET, rightly: LDAP client signing 1, NTLM minimum 0x20000000 both ways, no Kerberos policy: Windows' defaults | yes, value by value (`sign_in_protocol_settings_and_drives_agree_with_windows`) |
| Drive roots in `downloads` | Two libraries lie in the root of C:, both signed and not downloaded, so counted and not listed (seen with a ten-year look-back); the page, hibernation and swap files are left out | the fixed drives and their file systems equal .NET's list (same test) |
| Deleted folders (`HF-DL-DELETED-PROGRAMS`) | FIRED (real): three deleted folders that hold programs or scripts are listed with their counts (one holds 4,126 files); 14 other deleted things are counted, not listed | unit, plus the real case |
| `--ads full` | RAN (real): 874,940 files and folders on C: and E: in the 90 seconds given, one unusual stream, and it says it ran out of time; the FAT32 drive is named as not searched | the drives it names equal .NET's NTFS ones (same test) |
| Shadow copies (`SHADOWCOPIES` record, `HF-HARD-NO-SHADOW-COPIES`) | Elevated: 5 kept, the oldest from 2026-12-08, the newest from 2026-12-12; so the finding is QUIET, rightly | yes, as administrator: the same count as `vssadmin list shadows` (`shadow_copies_agree_with_windows_as_admin`) |

**Not built, and why.** Work accounts and VPN profiles: this PC has neither (`dsregcmd` says
WorkplaceJoined NO; there is no phone book file), and both would have been written from
memory of formats never seen. `--ad`: no domain to prove it against, and it is the one option
that sends traffic. Timestamp tampering: the cheap signs (whole-second times, creation after
modification) are what every unpacked archive and copied file shows, so it would be noise.

**Not proved.** The findings marked "unit only" have no real case here. The connection list is
one moment: a program that connects for a second between two looks is not in it, and the
comparison with `netstat` only covers connections that stayed open.

**The proof, on the final source** (`scripts\prove.ps1 -SkipDrivers`): 189 tests. 175 passed as
a normal user AND as administrator, 1 as a normal user only, 6 as administrator only, 0
failed. Not proved in this run, and said so by the script: the drivers test (left out on
request) and the 6 `planted_` tests. Eight tests are new; five are comparisons with Windows.

**Elevated run of the tool** (High Mandatory Level by `whoami`): `selftest` passed;
`--quick --skip drivers --privileged-list`: exit 1, 56 findings (0 Critical, 2 High, 14
Medium, 19 Low, 21 Info), 12 of 13 sections in full; as lines for a SIEM, 2,171 lines. With
administrator the `PRIVILEGEDLIST` record says other users' sessions were seen too.

**One test failed once and not again.** `win::lateral::tests::this_machine` failed in one full
run and passed in every run before and after; which assertion it was is not known (the
output was not kept). The one check in it that a named pipe appearing mid-test could trip
(the count from the tool's reading against a second listing) now lists the pipes before and
after instead. Whether that was the cause is NOT established.

## 0e. Latest run (2026-12-13): the quieter places things start from, Wi-Fi, lines for a SIEM

GitHub had nothing newer than what was on this machine when this began. Drivers left out throughout (the
owner's instruction). Nothing on the PC was changed: no planted case this time.

**The proof, on the final source** (`scripts\prove.ps1 -SkipDrivers`): 181 tests. 168 passed as
a normal user AND as administrator, 1 as a normal user only, 5 as administrator only, 0
failed. Not proved in this run, and said so by the script: the drivers test (left out on
request) and the 6 `planted_` tests. Nine tests are new; four of them are comparisons with
Windows.

**Built**

| What | Seen on this PC | Compared with Windows |
|---|---|---|
| Startup shortcuts are read (`persist::parse_shortcut`): the entry is the program the shortcut points at and what it gives it | FIRED (real): the two startup shortcuts on the PC (one to a program in the user's profile, one to an Office helper given an argument) now show their programs and signers; before, a shortcut was "not checked" and a shortcut running an encoded command would have passed unseen | yes: all 162 Start Menu shortcuts that name a file agree with Windows' own shortcut object on target and arguments (`shortcuts_agree_with_windows`) |
| The startup list's switch (StartupApproved) | FIRED (real): 11 entries switched off in Task Manager (game launchers, chat and device tools, a printer tool, a browser's auto-launch, one startup shortcut) were being reported as starting. They are marked now and out of the findings | yes (`startup_switches_agree_with_windows`) |
| Active Setup | 10 entries (real), markers that start nothing ("U", "/UserInstall") left out; Windows' own counted, a browser's two listed | unit and live test |
| `HF-PERS-PRINT-MONITOR`, `-PRINT-PROCESSOR`, `-TIME-PROVIDER`, `-NETSH-HELPER` | QUIET, rightly: 6 monitors, 1 processor, 3 time providers and 40 netsh helpers are all Windows' own and signed so | live test finds Windows' own of each as a signed file; the findings themselves are unit only |
| `HF-PERS-LOGON-SCRIPT`, `HF-PERS-SCREENSAVER` | QUIET: none set | unit only |
| Saved Wi-Fi networks (`WIFI` records; `HF-LAT-WIFI-OPEN-AUTO`, `-WEAK`, `-SAVED`) | FIRED (real): one open network joined by itself, five open ones joined when asked, 23 saved in all; 51 more belong to four adapters no longer in the machine and are listed as leftovers only | yes: names, joined-by-itself, open and hidden agree with `netsh wlan` for all 23 (`wifi_networks_agree_with_windows`) |
| `HF-LAT-RDP-RESTRICTED-ADMIN`, `HF-LAT-RDP-SHADOW-NO-CONSENT` | QUIET, rightly: neither value is set | unit only |
| `--jsonl`: one JSON object per line for a SIEM | 1,917 lines on the elevated quick run (1 run, 53 findings, 13 sections, 1,542 records, 276 timeline, 32 attack) | yes: every line of a real four-section run reads back with `ConvertFrom-Json`, with the same counts (`a_run_as_lines_reads_back`) |

**What the comparisons caught while this was built**

- Shortcuts that name their program only as a list of shell items (no location block) gave no
  target. The first comparison with Windows failed on a motherboard maker's shortcut; the list
  is read now (drive, folders, file, long names from each item's own block).
- Windows' scripting object cannot open a shortcut whose name has characters outside its code
  page (one maker's folder uses U+A789). That one shortcut is counted as not asked, not
  compared; this tool reads it.
- The wireless service keeps profiles for adapters that are gone, and for one such adapter the
  registry still has a connection name. "Present" is now what Windows' adapter list says, which
  is what makes the 23 agree with `netsh`.
- One profile file is this machine as a Wi-Fi Direct access point, not a network it joins. It
  is counted apart and is in no finding.

**Runs of the tool on the final source.** Elevated (High Mandatory Level by `whoami`):
`selftest` passed; `--quick --skip drivers`: exit 1, 53 findings (0 Critical, 2 High, 13
Medium, 19 Low, 19 Info), 12 of 13 sections in full, 6.8 s; `--quick --jsonl`: 1,917 lines;
`--all --skip drivers --budget 400 --ioc --json`: exit 2, 58 findings, 15 sections. Not
elevated: `--quick`: exit 1, 50 findings, 5 of 13 sections in full.

**Not proved.** The six findings marked "unit only" above have no real case on this PC and no
planted one (planting would mean registry changes, which are asked about first each time).
ATT&CK ids and names are from memory, T1557.004 (Evil Twin) among them. Real-time protection
is still off on this PC (section 0d).

## 0d. Latest run (2026-12-12, later): every test has to prove, both as user and as administrator

The owner asked that each test has to prove its pass and that the runs be elevated. Drivers
left out throughout (the owner's instruction).

**The proof, on the final source** (`scripts\prove.ps1 -SkipDrivers`, result in
`target\proof\proof.txt`): 172 tests. 159 passed as a normal user AND as administrator, 1
passed as a normal user only (it proves what the tool says without administrator), 5 passed as
administrator only (they need it). 0 failed. Not proved in this run, and said so by the
script: 1 left out on request (`win::drivers::tests::this_machine`) and 6 `planted_` tests
that need a throw-away machine set up with `.github\fixtures.ps1`.

**What was wrong with the tests before.** In sixteen places a test could pass without checking anything:
it returned early when a read failed, branched on whether the run was elevated, or had no
assertion at all. One ignored "test" (`lateral::tests::real_rules`) was a replay tool, not a
test, and is gone. Now a test is plain (same proof either way), `_as_admin`, `_as_user` or
`planted_`, and `rules_for_tests` reads the source and fails when a test has no assertion,
returns early, branches on elevation, or breaks the naming rules. The fixture tests no longer
pass silently where no fixtures were planted: they fail without `HUNTFACTS_FIXTURES`.

**Agreement with Windows is now tested, not checked by hand** (`src/win/proof.rs`: 20
agreement tests, one test of what the tool says without administrator, and `rules_for_tests`).
Each asks Windows another way and requires the same answer: firewall profiles and rules
(`HNetCfg.FwPolicy2`), local accounts, Administrators (ADSI), Defender state and exclusions
(CIM), signatures (`Get-AuthenticodeSignature`), SHA-256 (`certutil`), listening ports
(.NET), processes, named pipes, event counts (`Get-WinEvent`, counted before and after),
folder permissions (`Get-Acl`), account names, browser extensions, saved credentials; as
administrator: audit policy (`auditpol /backup`), user rights (`secedit /export`), the
Security log, Secure Boot and disk protection.
The first administrator pass FAILED one of them, which is the point of having them: the
audit-policy comparison read `auditpol /get /r`, which gave nothing to compare. It now reads
auditpol's backup file, which is numeric in every language, and agrees.

**A fault of the test run itself, found and corrected.** The first version of the agreement
tests asked through the big PowerShell modules (`Get-NetFirewallRule`, `Get-MpPreference`,
`Get-NetTCPConnection`). Windows logs those modules' generated code as flagged script blocks,
megabytes per run, and this PC's PowerShell log is 15 MB: **the test runs pushed everything
older than 2026-12-12 22:31 out of the PowerShell log.** Nothing else was lost (the Security,
System and Defender logs were not touched). The tests now ask through COM, .NET, CIM and
`certutil`: about 125 short records per run. The tool then reported the shortened log
itself, once `HF-EVT-LOG-SHORT` was widened from the Security log to every log read.

**Built** (all in `events`; `src/events.rs`, `src/win/events.rs`, `src/sections/events.rs`):

| Finding | Seen on this PC |
|---|---|
| `HF-EVT-DEFENDER-TAMPER-BLOCKED` | FIRED (real): tamper protection put `DisableRealtimeMonitoring` back twice, 2026-12-09 and 2026-12-10. Agrees with event 5013 x2. |
| `HF-EVT-DEFENDER-SETTING-CHANGED` | FIRED (real): `SubmitSamplesConsent` 1 to 0 on 2026-12-09. Housekeeping values left out. |
| `HF-EVT-FIREWALL-RULE-BY-HAND` | FIRED (real): one rule (any program, one TCP port, every profile) added with the firewall console by an administrator's account. `Get-NetFirewallRule` confirms the rule is still there and on. |
| `HF-EVT-FIREWALL-RULES-ADDED` | FIRED (real): 81 rules by svchost and installers, by program. |
| `HF-EVT-BITS-ODD` | FIRED (planted, harmless): one local file copied with `Start-BitsTransfer` inside the session's scratch folder; reported with job name, PowerShell as the maker, and the source. QUIET on the 242 real jobs (all made by the updaters of installed programs). |
| `HF-EVT-BITS-TRANSFERS` | FIRED (real): by program and host. |
| `HF-EVT-LOAD-REFUSED` | FIRED (real): one old networking add-on's library refused into svchost and Defender's service, 732 times, as one line each. |
| `HF-EVT-PROGRAMS-INSTALLED` | FIRED (real): 14 installs, 8 removals, and one component failing with status 1603 21 times. |
| `HF-EVT-LOG-SHORT` (widened) | FIRED (real): Security log 9 days, PowerShell log less than a day (see above). |
| Remote Desktop without administrator | FIRED (real): 87 sessions from Remote Desktop's own log, from two other machines on the same network; elevated, the Security log gives 12 sign-ins and is used instead. |
| `HF-EVT-CLOCK-CHANGED` | Unit only. QUIET here and rightly: of 51 clock events none is a program moving the clock by five minutes (the two large jumps are wake from sleep, `Reason` 2). |
| `HF-EVT-WMI-SUBSCRIPTION`, `HF-EVT-APP-CONTROL-BLOCKED` | Unit only: no such event on this PC. The field names of 3077, 8004 and 8007 are from memory, never seen in a real event. |
| `HF-EVT-ACCOUNT-DELETED`, `HF-EVT-LOCKOUT`, `HF-EVT-GROUP-MEMBER-ADDED` | Unit only. QUIET elevated (0 such events in the Security log, which the agreement test counts too). |

Also: the same event many times is one line with a count and its first time; a PowerShell
script logged in parts counts once and is stock code if any part is (the "changes Defender's
settings" claim on this PC was the Defender module's own 28-part script, a false statement,
now gone); what a flagged script does is worded "by the words in it"; the timeline takes its
wording from the events code (one table, not two); device paths become drive letters; a
`ModifyingUser` SID is given with its name; a log this Windows does not have is listed, not an
error; the processes section names the protected processes it could not look into and says
that administrator does not change that.

**Elevated runs of the tool on the final source** (High Mandatory Level confirmed by
`whoami`): `selftest` passed; `--quick --skip drivers --budget 120`: exit 1, 50 findings (0
Critical, 2 High, 12 Medium, 18 Low, 18 Info), 12 of 13 sections in full (processes: 19
protected processes Windows gives no file name for), 6.6 s; `--all --skip drivers --budget 400
--ioc --json`: exit 2, 55 findings, 15 sections, JSON read back with `ConvertFrom-Json`.
Not elevated: `--quick` exit 1, 47 findings, 5 of 13 sections in full.

**Still true of this PC:** Defender's real-time protection is off (switched off 2026-12-12
19:03:05Z, three minutes after Defender flagged a test build of rcalink). HuntFacts did not do
it and reports it as the first finding.

## 0c. Latest run (2026-12-12): corrections, and the report turned toward defenders

Development machine, NOT elevated, `--skip drivers` throughout (the owner's instruction).
`cargo test`: 146 passed, 0 failed, 1 ignored (`lateral::tests::real_rules`). The three tests
that had been failing on this machine pass now; one of them was a real bug (below). Runs:
`--quick` (5 s, exit 1), `--quick --ioc` (exit 2), `--quick --allow --baseline` (exit 1),
`--all --budget 200 --ioc --json` (2 min 8 s, 15 sections, exit 2, JSON read back with
PowerShell's `ConvertFrom-Json`).

**Wrong answers corrected**

- **The firewall's default action was read backwards** (in `hardening` since it was built).
  `DefaultInboundAction` 1 was taken as Allow. Microsoft documents 0 = Allow, 1 = Block
  (Firewall CSP, the Windows security baseline), and `netsh advfirewall show allprofiles`
  agrees. A policy-hardened machine (value 1) got a false High, and a real default-Allow
  (value 0) was missed. Fixed in `harden.rs`, `win/harden.rs`, `sections/hardening.rs`; the
  field is now `default_inbound`; not set is shown as "block (not set: Windows blocks by
  default)". Agrees with netsh on this PC (all three BlockInbound). NOT fired on a real
  default-Allow profile: that needs a system change.
- **Duplicate firewall findings removed.** `HF-LAT-FIREWALL-OFF` and
  `HF-LAT-FIREWALL-ALLOW-INBOUND` (added 2026-12-10) repeated hardening's
  `HF-HARD-FIREWALL-OFF` and `HF-HARD-FIREWALL-ALLOWS-INBOUND` at another severity, from a
  reader that ignored the policy key. Both are gone, with the `FWPROFILE` records. `lateral`
  now takes the profiles from hardening's reader (policy first) and uses them only for what
  it says about each listener.
- **The score called this PC 0/100, "critical", with no Critical and no High finding.** Thirty
  small findings added up to the worst mark. Redone (`score.rs`): the risk word comes from
  the worst finding alone, the count only moves the number inside that word's band, and the
  report says in words what the score rests on and that coverage was partial. This PC, same
  findings: 55 "elevated" by the unit test that replays them; today 32 "high", because
  real-time protection really is off (below). `ways_up` now counts usable ways only (3) and
  agrees with the WAYSUP line; the unusable one is `ways_up_not_usable`.
- **The verdict's section counts did not add up** when the budget stopped a section ("5 of 15
  ran in full, 9 could not read everything", one missing). Stopped and skipped sections are
  counted on their own now. Unit-tested; today's `--all` run stopped nothing, so not seen
  on a real run since the fix.
- **A bare program name was resolved to the wrong file.** `explorer.exe` (the Winlogon shell)
  resolved to `C:\Windows\SysWOW64\explorer.exe`, because SysWOW64 was tried before the
  Windows folder. A 64-bit Windows never looks there for a bare name. Order is now System32,
  the Windows folder, then SysWOW64 last. This was `win::persist::tests::this_machine`.
- **"Unsigned program(s)" listed a signed file.** Git's `usr\bin\bash.exe` is signed by
  Johannes Schindelin with a certificate that expired 2026-05-05 and no timestamp
  (0x800b0101; `Get-AuthenticodeSignature` says the same). It showed as "signed by Johannes
  Schindelin" under an "Unsigned" title. Now: "signed by X, but Windows does not trust the
  signature", and the titles say "without a trusted signature". HuntFacts's own process is
  marked in both findings. The why-text no longer claims the folders need administrator
  rights to write to (`C:\dev` does not; it was not checked).
- **The named-pipe check connected to every pipe, twice.** To read a pipe's permissions it has
  to be opened, and to the pipe's server an open is a client connecting. Found on the real
  run: the second open (to ask which process serves the pipe) was refused with "all pipe
  instances are busy", because the first had taken the instance; that is why the owner column
  was always empty, and it means the tool was briefly occupying other programs' pipes. Now:
  the pipe directory is listed with `NtQueryDirectoryFile` (which opens nothing and gives each
  pipe's instance limit); a pipe made for a single client is NOT opened (158 of 210 here),
  the rest are opened once, for reading permissions only, and both questions are asked on that
  one handle. `PIPES` record: `listed=210 permissions_read=45 single_client_pipes_not_opened=158`.
  Re-run after the fix: the three Everyone-writable pipes are the same as before
  (three pipes of a hardware maker's updater and two other programs). docs/HELP.md part 7 says
  plainly that this one check touches something running.
- **An allowlist rule for one item hid the whole finding.** `HF-EVT-DEFENDER-DETECTION<TAB>old-tool`
  suppressed the finding even when it also listed a new detection. A rule with text now
  covers a finding only when every item in it is covered; otherwise the finding stays whole
  and the rule is reported as partial. Real run: `HF-PROC-UNSIGNED<TAB>Johannes Schindelin`
  reported as partial (the finding also lists huntfacts.exe), two rules reported as matching
  nothing, four findings suppressed by `HF-HARD-FIREWALL-*` and a text rule.
- **A file given to `--allow` or `--baseline` that could not be read printed a line and the
  run went on without it.** It stops now, before anything is read, exit 3, nothing written
  (run for a missing file, a too-wide rule `HF-*`, a baseline that is not JSON, a missing
  `--ioc` file).
- Smaller: account names with the SID where only a SID was shown (`DELETED`, `ENV`); the
  `\\?\` prefix off exclusion paths; the ways-up lines wrap like the findings; the listeners
  finding's stale sentence about the firewall replaced.
- Two test assumptions were wrong, not the code: `drivers\etc\hosts` IS catalog-signed on this
  build (`Get-AuthenticodeSignature`: Valid, Catalog), and the Security log's size cannot be
  read without administrator (the test now accepts the error that says so).

**Built for defenders**

- **Listeners behind a shared `svchost.exe`**: a rule made for one service no longer opens
  another service's port, and a rule for a service with no port covers that service when it is
  alone in its process. Real: 5040 (CDPSvc) "let in on Domain, Private", 7680 (DoSvc) "let in
  on every profile", lsass's dynamic port "no allow rule found, so blocked by the profiles'
  default". Not compared with `Get-NetFirewallRule` output one by one.
- **Timeline** (`src/timeline.rs`): every dated fact on one clock, newest first, as a part of
  the report, `TIMELINE` lines and JSON. 175 entries on the full run. Shows what happened on
  this PC today in order: Defender flagged a test build of rcalink 18:59:10-18:59:22, real-time
  protection off 19:03:05, the file's sibling deleted 19:05:09.
- **`HF-JOIN-DEFENCE-LOWERED-AFTER-DETECTION`** (High): protection switched off or an
  exclusion added within an hour after a detection. FIRED on real data, twice (2026-12-09
  05:38:35, three minutes after a detection; 2026-12-12 19:03:05, three minutes after
  another). Defender's own TemporaryPaths exclusions do not count (unit-tested).
- **`--ioc FILE`** (`src/ioc.rs`): the defender's own SHA-256s, certificate thumbprints, file
  names, paths, domains, addresses and text against every record; running and self-starting
  programs are hashed for it (87 files, well inside its 60 s). FIRED with real values from
  this PC: the SHA-256 of the running Git bash (found by the extra hashing), a download's
  SHA-256, a root certificate's thumbprint, a driver name and a service name from the event
  log, a folder. QUIET for a domain, an address and a hash that are not here. The MD5 line
  was reported as not compared. Not tested: a list with thousands of lines; the 60 s limit
  being reached.
- **ATT&CK map** (`src/attack.rs`): the findings by technique with names, worst first; 27
  techniques on the full run. A unit test fails when a check names a technique the table
  lacks. The names are from memory of the ATT&CK matrix, not checked against MITRE's site in
  this session: the ids are what to rely on.
- **Allowlist**: `HF-CHECK-NAME-*` families (a rule as wide as `HF-*` is refused), rules that
  matched nothing or only part are reported.
- **Baseline**: a warning when the baseline file is from another machine. Unit-untested and
  not run (no second machine's file).

**Seen on this PC, and true (checked against Windows itself)**

- **Real-time protection is OFF now** (`Get-MpComputerStatus`: RealTimeProtectionEnabled
  False, BehaviorMonitorEnabled False). The event log has it switched off at 2026-12-12
  19:03:05Z. HuntFacts did not do that and cannot.

**Not done / still open**

- Nothing here was run elevated, and the drivers section was left out of every run.
- The inverted firewall default and the stopped-section count are fixed and unit-tested, not
  seen firing on a real machine.
- The report is long (about 1,100 lines on `--quick`): the timeline shows up to 150 entries.
- `README.md` was not updated for the new options.

## 0b. Full elevated run (2026-12-09)

Build `85bd9d83...`, `--all --budget 600`, elevated: 15 sections in 74 s, 44 findings (3 High,
11 Medium, 16 Low, 14 Info), 6 ways up, 13 sections in full (`streams` and `programs` could
not read a few folders). A copy of the report is in `dist/` (not in the repository: it
describes a real machine). Wording to fix: the `programs` section says "without
administrator" for unreadable folders even when the run is elevated (fixed in source).

## 0a. Open problem: Microsoft Defender now removes HuntFacts.exe (2026-12-09)

Build `ae9b332d...` ran once elevated, and five seconds later Defender detected the copy in the
agent's Temp folder as `Trojan:Win32/Bearfoos.A!ml` and removed it; the unelevated agent's copy
was removed before it could run (`os error 225`). Every earlier build ran without a reaction.
What changed in this build: the built-in list of 2,235 driver hashes, and hashing of every
third-party driver. What else was different: both agents had just been restarted, and Defender
had flagged the rcalink agent itself (`Behavior:Win32/DefenseEvasion.A!ml`) three minutes
earlier. Which of these caused it is NOT established. `!ml` names are machine-learning
verdicts, common on new unsigned programs. Nothing was done to get around it, and nothing
should be from the tool's side: no exclusion, no switching protection off.
The owner's decision (2026-12-09): real-time protection and automatic sample submission are
off on the test PC so building can go on; in production the tool is allowlisted by name and
hash in ThreatDown, AVG Cloud Business and Defender. So: publish each release's SHA-256, keep
builds few, and expect HuntFacts to report real-time protection as off on the test PC.

**Update 2026-12-13: what Defender's own log says, and what was done.** The log holds nine
events for this. HuntFacts.exe was flagged twice, both on 2026-12-09 and both as the copy the
rcalink agent had put in its temporary folder and started (`Trojan:Win32/Bearfoos.A!ml`). The
agent's own download was flagged on 2026-11-28 (`Bearfoos.A!ml`) and 2026-12-12
(`Bearfoos.B!ml`). No build in `target\release` was ever flagged, on the days real-time
protection was on or since. An on-demand scan of the current build with removal switched off
(`MpCmdRun -Scan -ScanType 3 -File ... -DisableRemediation`) finds no threats, in place and as
a copy in a temporary folder. So the verdict came from how the file arrived and ran (new,
unsigned, no name or maker, dropped into a temporary folder by another new unsigned program
and started from there), not from a signature for its contents.
Done: the program now carries its file details (name, version, maker) and a manifest that
asks for no elevation (`build.rs`, no crate added); `selftest` prints them, and says so
when a build has none. Windows reads them back (`Get-Item ... .VersionInfo`).
NOT proved: that this changes Defender's verdict. The verdict was made in the cloud at the
moment of running, and real-time protection is off on the test PC, so it cannot be seen here.
Still open, and the owner's to do: report the flagged files to Microsoft as wrongly detected
(https://www.microsoft.com/wdsi/filesubmission, "Software developer"); sign releases when
there is a code-signing certificate (none is on this PC); and have the agent keep the tool in a
fixed folder only administrators can write to, not a temporary one, which is also what this
tool itself reports as a fault in other software. Nothing was done to disguise the program,
and nothing should be.

**Tests with real-time protection ON, 2026-12-13** (Defender fully on, no exclusions, cloud
protection on, engine 1.1.26110.6, signatures 1.465.62.0). Nothing was sent to anyone by
hand; Defender's own cloud lookups ran as they always do. Each run was `--quick --skip
drivers`, and Defender's log was read 40 to 45 seconds after each. "Control" is the build of
the commit before `build.rs` (no file details, no manifest); "new" has both.

| How it was started | Control | New |
|---|---|---|
| From its build folder, by the shell | not tried | no detection |
| Copied to a temporary folder, by the shell | not tried | no detection |
| Dropped into a new temporary folder as `tools\HuntFacts.exe` and started by a new unsigned program (the way the agent delivers it) | no detection | no detection |
| The same, elevated | no detection | no detection |
| From a copy marked as downloaded from the internet | no detection | no detection |

Eight runs, no detection, no file removed. So the alert of 2026-12-09 is NOT reproduced by a
new unsigned program dropping the tool into a temporary folder, by elevation, or by a
download mark, and the file details make no visible difference here because the control is
not flagged either. Two things in the 2026-12-09 run are not covered by these tests: the
`drivers` section (left out of every run on the owner's instruction; it reads and hashes
every third-party driver and reads the devices' permissions, and the flagged build was the
first to do that), and the agent itself as the parent, which Defender had flagged for its own
behaviour (`Behavior:Win32/DefenseEvasion.A!ml`) three minutes before it flagged the tool.

**The same tests with the `drivers` section included (2026-12-13, with the owner's go-ahead).**
Dropped by the unsigned program into a temporary folder: control and new, as a normal user and
elevated (four runs); and the new build from its build folder, elevated. The section ran in
full each time (488 drivers read, 68 hashed against the known-bad list, about 2 seconds).
No detection, during the runs or in the minute after; no file removed. Thirteen runs in all
with real-time protection on, none flagged. HuntFacts alone does not trigger Defender on this
PC today, whatever it reads and however it is delivered.

**What Defender's log says really happened** (every detection from 2026-11-28 to 2026-12-12):

- 2026-11-28: the agent's download was flagged in the Downloads folder (`Bearfoos.A!ml`).
- 2026-12-09 05:31:37 to 05:32:11: Defender flagged the agent for its BEHAVIOUR
  (`Behavior:Win32/DefenseEvasion.A!ml`) and quarantined it. Then, at 05:34 and 05:35, it
  flagged the two HuntFacts.exe copies in the agent's temporary folders (`Bearfoos.A!ml`).
  The tool was convicted two to three minutes AFTER the program that dropped it, in that
  program's folders.
- 2026-12-12 18:59:10: Defender flagged the agent's file in Downloads (`Bearfoos.B!ml`) and
  named HuntFacts.exe as the program involved. HuntFacts was reading that file (the
  `downloads` section hashes unsigned programs in Downloads); Defender scanned it on that
  read and flagged the file being read, not HuntFacts.

So the alert named Bearfoos is, each time, about the agent's program or about files the agent
had just dropped after being flagged itself. What would have to change is in the agent: what
it does that Defender reads as defence evasion, and that it is new, unsigned and run from
Downloads. That is outside this repository. NOT proved: the 2026-12-09 conviction is
explained by the order of events in the log, not reproduced (the agent was not run here).
One consequence for users of this tool, now in docs/HELP.md part 7: when HuntFacts reads a
file that Defender considers malicious, Defender alerts and names HuntFacts as the program
that touched it. The alert is about that file.

## 1. Built, but the check has never fired on real data

A check here has only seen made-up data in the tests on the development machine. A false
alarm or a miss on a real box is possible until it moves to section 2.

Can be tested on the test PC by planting files and removing them (the owner allowed this on
2026-12-09, as long as everything is put back):

| Check | What to plant |
|---|---|
| A credential file of one user readable by another (`HF-CRED-READABLE-BY-OTHERS`) | a dummy key with an added permission entry (a permission change: ask first) |
| Outlook attachment cache, a cloud-only file | needs Outlook / OneDrive content |

Listeners against firewall rules: first run (build `8e1dbbf1...`) was WRONG for four ports: it
said file sharing (445, 139) and port 5040 were let in on public networks. Two causes: a UPnP
rule for `System` with no port was read as covering everything System listens on, and
per-service `svchost.exe` rules as covering every svchost port. Fixed, and checked before any
new run by replaying the PC's 153 real rules through the matcher on the development machine
(`HF_FW_RULES=<file> cargo test real_rules -- --ignored --nocapture`): 135, 3389 and 7680 on
every profile, 445 from two addresses only, 139 and 5040 no rule, which is what
`Get-NetFirewallRule` says. The fixed build (`44f4e7fd...`) then ran on the PC with the same
result: `HF-LAT-PUBLIC-EXPOSURE` lists 135 and 3389 only.

Run 2026-12-09 (build `ae9b332d...`, `--quick` elevated, 13 of 13 sections, 15 s on a freshly
started agent) and every expected value met: `HF-DRV-KNOWN-BAD` High for `MsIo64.sys`; the
way-up line says the file is on the list; services behind ports (135 RpcEptMapper and RpcSs,
3389 TermService); the last network named as Public; `HF-EVT-LOG-SHORT` (6 days);
`HF-EVT-AUDIT-CHANGED` (one, 3 December). Not predicted: `HF-EVT-DEFENDER-EXCLUSION-ADDED`
fired for a `TemporaryPaths` entry on the rcalink agent file, eleven seconds before Defender
flagged that same file. What creates such entries is not established; in source (not built)
they now rate Low and the finding says so.

Run 2026-12-09 (build `dcefe91f...`, elevated) against the values taken beforehand:

- `selftest`: 26 lines, all `ok` (446 listeners, 299 firewall rules, 146 running services,
  the System log back to 2026-09-06, the driver list's 2,235 samples).
- `HF-EVT-NETWORK-SIGNINS`: 45, 37 from one machine on the same network and 8 from another: exactly as predicted.
- Download hashes: `ape-egui.exe` 4b3d30ed...: equal to `Get-FileHash`.
- Audit change names its subcategory.
- `HF-DL-DELETED-PROGRAMS`: **4 listed, 29 predicted.** Every `.exe` was missing: a program is
  told by its first bytes, and a Recycle Bin record has none. Fixed in source (the name
  decides when there is nothing to read) with a unit test; not re-run.

Run 2026-12-09 (build `e2c4252f...`): 29 `DELETED` lines as predicted (52 records = 1 summary
+ 22 downloads + 29 deleted), and none of the eight second-round network findings fired, as
predicted from the registry values.

Run 2026-12-09 (build `9e831144...`):

- Report part 3 "CHECKED AND IN ORDER": the ten lines predicted, and no "known vulnerable
  drivers: none" line (MsIo64.sys is listed). SSH said "none installed and nothing listens on
  port 22 (the SSH client is installed; the key agent is stopped, start disabled)".
- SSH positive case: a test listener on 127.0.0.1:22 (a PowerShell process that closed itself
  after 75 s) was reported as `HF-LAT-SSH-SERVER` "listening on port 22: powershell.exe". In
  source since (not built): that case is titled "A program is listening on the SSH port (22)"
  and says the address and that no known SSH service is installed.
- **OpenSSH server test finished 2026-12-09** (build `7e097a4c...`, after the owner's restart
  completed the feature install). Service stopped: Info, "installed (not running now)".
  Service started: Low, "running", port 22 by `sshd.exe (sshd)` on every address, settings
  read from `sshd_config` (port 22, passwords and keys accepted), 1 administrators key
  counted from a planted dummy line, firewall note "let in on Private" (the rule Windows added
  is Private only) and so not in the public-exposure finding; "SSH server" left the
  checked-and-in-order list. All as Windows showed. Port 22 was open for about a minute.
  Put back and verified: service stopped, feature removed (NotPresent, no restart needed),
  service and firewall rule gone, no `sshd` account, `C:\ProgramData\ssh` empty as before,
  both log files deleted, nothing on port 22.
  Two wording fixes from it, in source: a server that never started has no configuration
  file yet (it said "could not be read"); the settings sentence no longer breaks across lines.
- **Defender, real-time protection on** (it came back on with the restart): build `7e097a4c...`
  ran three times and was neither blocked nor removed; no detection event in the following
  minutes. That build carries the same driver list as the one Defender removed, so the list
  by itself is not the trigger. What was different the first time: the rcalink agent had just
  been flagged itself. Not established beyond that.

Run 2026-12-09 (build `0ca8bfb6...`, elevated, Defender on), the last run of that day:

- `processes`: as predicted. `HF-PROC-UNSIGNED-USER-PLACE` lists HuntFacts itself (marked
  "this is HuntFacts itself"), an unsigned Python under the user's `AppData\Local`, and the
  rcalink agent in Downloads (two processes). A browser maker's programs and an assistant's native host are
  signed and not listed. No `HF-PROC-WINDOWS-NAME`, no `HF-PROC-FILE-GONE`. 21 programs had no
  file named (protected processes), said under "what ran".
- **Open, to fix next:** `HF-PROC-UNSIGNED` (Info) lists three programs under
  `C:\Program Files\WindowsApps` as unsigned, two of them Microsoft's own (Widgets, Start
  feed). Packaged apps are signed as a package, not file by file, so "unsigned" is wrong for
  them. The same file-by-file check is used by `programs`, `persistence` and `downloads`:
  look at each for the same mistake.
- `lateral`: no port forwarding, hosts, proxy or mapped-drive finding, and the three new lines
  under "checked and in order" (port forwarding, hosts file, proxy), all as predicted.

Built 2026-12-10, not yet run, with the test PC's values read beforehand:

- Packaged apps: the three WindowsApps programs listed as unsigned on 2026-12-09 should now
  show as `package` (two with Microsoft named as publisher) and leave `HF-PROC-UNSIGNED`.
- `HF-EVT-PS-FLAGGED`: Windows holds 437 flagged blocks for 30 days; 429 are its own
  generated code or files under Windows and Program Files; 8 remain, all with no file path.
  Expect one finding with one line, "(typed or passed on the command line, no file) (8
  block(s) ...)"; which kinds it names is not predicted.
- `HF-EVT-EXPLICIT-CREDENTIALS`: 99 events 4648, none by a person's account toward another
  machine. `HF-EVT-ACCOUNT-TAKEN-OVER`: no 4724 or 4722. Expect neither finding.
- Joined findings: expect `HF-JOIN-ARRIVED-AND-RUNNING` for the rcalink agent in Downloads
  (recent, unsigned, running). `HF-JOIN-DETECTED-STILL-ACTIVE` only if a file Defender
  flagged is the one running now (the flagged agent was an earlier file name, so probably
  not). The other three need a positive case that the PC does not have.

Run 2026-12-10 (development machine, NOT elevated, `--quick --skip drivers`), testing the new
features and two bug fixes:

- **Score** (SUPERSEDED 2026-12-12, see 0c: this result was the bug): `SCORE score=0 risk=critical ways_up=4 ways_up_any_user=2`. Mathematically
  correct: 10 Medium (50) + 12 Low (12) + 2 any-user ways up (40) = 102 raw; score =
  max(0, 100-102) = 0. The JSON `score` object has all four fields. The human report says
  "Risk score: 0/100 (critical)".
- **Bug fixed: ways_up_any_user was 0.** The score's `way_up_counts` looked for field `reach`
  with string values `"0"`, `"1"` but the real ESCALATION records have field `rank` with
  `Json::Int`. Before the fix, `ways_up_any_user` was always 0 and the score was too high.
  Now unit-tested with the correct field name and type.
- **Bug fixed: `\\?\` prefix in process paths.** `conhost.exe` at
  `\\?\C:\WINDOWS\system32\conhost.exe` was falsely flagged as `HF-PROC-WINDOWS-NAME` (High)
  because `windows_place()` and `user_place()` did not strip the long-path prefix. After the
  fix, the High finding is gone and only real impostor names are flagged. Unit-tested.
- **Baseline** (`--baseline` against the first run's JSON): 0 new, 1 changed, 33 unchanged,
  0 resolved. The changed finding is evidence that moves between runs (process pids, event
  times). The JSON `baseline` object, `BASELINE` tab line, and human report section all present.
- **Allowlist** (`--allow` with two rules: `HF-EVT-DEFENDER-DETECTION` and
  `HF-HARD-FIREWALL-STALE-RULES rcalink-view`): both findings suppressed, finding count
  dropped from 34 to 32, score rose from 0 to 8. SUPPRESSED tab lines, the JSON `suppressed`
  array, and the human report section 5 all show the suppressed findings with their rules.
- **Combined** (`--baseline` + `--allow`): the 2 suppressed findings show as 2 resolved in
  the baseline comparison. The human report has both section 5 (RESOLVED) and section 6
  (SUPPRESSED).
- **Error handling**: missing `--baseline` file prints to stderr and continues without
  baseline; missing `--allow` file prints to stderr and continues without allowlist.
- **Output modes**: `--lines` includes the SCORE line, BASELINE line (when given), and
  SUPPRESSED lines (when allowlist active). `--paths` includes the SCORE line.

Run 2026-12-10 (development machine, NOT elevated, `--quick --skip drivers`), testing
WinRM details, firewall profile defaults, and chat-app download folders:

- **WinRM details**: NETSETTINGS record shows `winrm_trusted_hosts=`, `winrm_credssp=-`,
  `winrm_http_listener=no`, `winrm_https_listener=no`. All empty/off, correct for this PC.
  No WinRM-related findings fired (WinRM is not running, no TrustedHosts, no CredSSP).
- **Firewall profile defaults** (SUPERSEDED 2026-12-12, see 0c: the records and both findings were duplicates and are removed): Three `FWPROFILE` records: Domain enabled+block, Private
  enabled+block, Public enabled+block. "Checked and in order" reports "Firewall profiles:
  all on, default inbound action is Block". No `HF-LAT-FIREWALL-OFF` or
  `HF-LAT-FIREWALL-ALLOW-INBOUND` finding. All correct.
- **Chat-app download folders**: Teams (classic), Slack, Discord, Signal, Telegram and Skype
  folders are now scanned; none exist on this PC, so the code skips them silently. PerfLogs
  exists but had no recent executables. Needs a machine with chat apps installed to test.

Never exercised: share permissions (`SHAREACCESS`, `HF-LAT-SHARE-WRITABLE`): the test PC has
no share of its own, and making one is a system change to ask about first.

Needs a registry or system change, so not tested without asking first each time:

- `HF-HARD-AUTOLOGON-PASSWORD`, `HF-CRED-WDIGEST`, `HF-HARD-UAC-OFF`, `HF-HARD-UAC-NO-PROMPT`
- `HF-LAT-OLD-NTLM`, `HF-LAT-SMB1`, `HF-LAT-ANONYMOUS`, `HF-LAT-RDP-NO-NLA`, `HF-LAT-SHARES`
- `HF-LAT-WINRM-TRUSTED-HOSTS`, `HF-LAT-WINRM-CREDSSP`, `HF-HARD-FIREWALL-OFF`, `HF-HARD-FIREWALL-ALLOWS-INBOUND` (a profile off, or `DefaultInboundAction` 0)
- `HF-DRV-BLOCKLIST-OFF`, `HF-DRV-UNSIGNED`, `HF-DRV-FILE-WRITABLE`
- `HF-PERS-COM-OVERRIDE` with a different file than the machine's, WMI subscriptions, changed sign-in hooks
- Service settings changeable by a real user, unquoted service path with a creatable prefix
- AlwaysInstallElevated, Point and Print, readable SAM/SYSTEM files, writable search-path folder

Needs another kind of machine (none available yet):

- Domain-joined: `HF-LAT-NO-LAPS`, cached logons, Group Policy passwords, domain accounts and groups
- Entra-joined or hybrid: join state, cloud admin SIDs in Administrators, `HF-CRED-ENTRA-CONNECT`
- A machine where somebody uses Azure CLI / Az PowerShell / AWS: `HF-CRED-CLOUD-TOKENS`
- Third-party antivirus; Windows 10; Windows Server; ARM64; running as SYSTEM
- SMB signing "not set" on a build before 26100 (the finding should fire there)

Known unknowns on the test PC (true as read, meaning not established):

- Devices of `MSIO` and two copies of a peripheral maker's low-level access driver are open to Everyone. Whether a user can
  make them do anything was not tested. `MsIo64.sys` is on the LOLDrivers list by its hash;
  the peripheral maker's file is not (six other samples of that name are).
- A game launcher's updater service: the owner tried it by hand on 2026-12-09 and "could not get a easy priv
  esc". That fits what the tool says about who can use it (only the signed-in administrator's
  account can write the file, so it is no way up for a normal user) and corrects how it was
  rated: High was too much. In source since then, a program that only an administrator's
  account can replace is Medium and titled as a skipped elevation prompt. What exactly
  stopped the attempt (the service's start conditions, the launcher's own checks) is not known.
- A 16-byte stream named `$DATA` + zero-width space on a user's Temp folder holding a GUID.
- The `mimkrnl` driver entry with no file.
- Whether the PowerShell history check counts lines correctly (the comparison was held back).

## 2. Run on a real PC and agreed with Windows

Phases 0 to 4 (system, identity, defences, hardening, software, drivers, browsers,
persistence, environment, programs), ways up and the report layout, `lateral`, `credentials`
(the parts the PC has), driver hashes and device permissions, `downloads` (unmarked files),
`streams` (one real unknown stream). Details and dates: README.md.

Proven with planted files on the test PC, 2026-12-09 (build `77a3e3a7...`; folder
`C:\Users\Public\hf-fixture`, removed afterwards):

| Planted | Result |
|---|---|
| Signed program named `invoice.docx.exe` with a download mark | `HF-DL-DISGUISED` (High) and listed as signed, from `https://dl.example.test` |
| Download mark with `?token=SECRETVALUE` in the address | only the site was written; the token is nowhere in the report |
| 12-byte file starting `MZ` named `notes.pdf` | `HF-DL-DISGUISED` (a program under another kind of name) |
| Same bytes as `tool.exe` with a mark | `HF-DL-UNSIGNED-FROM-INTERNET` (Medium) |
| `image.iso` and `run.js` with a mark | `HF-DL-CARRIER-FROM-INTERNET` (Medium) |
| Text file with streams `hidden` (starts `MZ`), `cmd` (`powershell -enc`), `tag` (a label) | `HF-ADS-HIDDEN-CODE` (High) for the first two, `tag` under unknown streams |
| Signed program named `report.pdf.exe` with **no** mark | missed by `77a3e3a7`; caught by `113a4319` (High, disguised) |

Second planted round, same day (build `113a4319...`; every path checked absent before and
after):

| Planted | Result |
|---|---|
| `C:\unattend.xml` with a dummy `AdministratorPassword` | `HF-HARD-ANSWER-FILE-PASSWORD` (High) and a way up for any user |
| Group Policy `Groups.xml` with a dummy `cpassword` | `HF-CRED-GPP-PASSWORD` (High) and a way up for any user |
| `.azure\msal_token_cache.json`, `.aws\credentials` (dummies) | `HF-CRED-CLOUD-TOKENS` (Medium), both listed |
| `.ssh\id_ed25519` without a passphrase, `.ssh\id_rsa` with one | the first in `HF-CRED-PLAIN-STORED` (Medium), the second only under saved connections (Info) |
| An empty `AzureADPreview` module folder | `HF-CRED-ADMIN-TOOLS` (Info) |
| Every dummy secret value | searched for in the `.txt` and `.json` reports: 0 matches |

## 3. To build next, in order

1. **Planted-file tests still open** (section 1's table): answer file, Group Policy file,
   admin module folder, credential files (these need files outside `C:\Users\Public`).
   Re-test `report.pdf.exe` without a mark on the build after `77a3e3a7`.
2. **Driver list**: the refresh steps are in README.md and the script in `tools/`. The age
   warning (over 90 days) is built, not yet seen.
   Later, as the owner said (2026-12-09: "we will explore more in the future"): Microsoft's
   block policy and matching by signature hash.
3. **Rest of phase 5:** ~~which network profile is active,~~ ~~block rules and default actions,~~
   which services sit behind a shared `svchost.exe` port, signed-in sessions of privileged
   accounts, ~~WinRM listeners~~ (network profile was already built; block rules/defaults and
   WinRM listeners/TrustedHosts/CredSSP built 2026-12-10; services behind svchost built and run
   2026-12-12). ~~Signed-in sessions of privileged accounts~~ (`--privileged-list`, built and run
   2026-12-13). Still open:
   VPN profiles (saved Wi-Fi networks built and run 2026-12-13).
4. **Rest of phase 6:** ~~drive roots,~~ ~~chat-app download folders~~ (built 2026-12-10), ~~`--ioc`~~ (built and run 2026-12-12),
   ~~streams on system folders (`--ads full`), deleted folders in the Recycle Bin, shadow copies~~
   (built and run 2026-12-13, section 0f). Still open: timestamp tampering signs, other hiding tricks.
5. **Rest of phase 8:** ~~MSI installs, time changes, Defender setting changes, BITS, WMI subscriptions, application-control blocks, other group changes~~ (built 2026-12-12, section 0d), Sysmon if present, firewall profile changes, sign-ins of privileged accounts, names
   for audit subcategory ids, explicit-credential sign-ins (4648).
6. **Escalation gaps:** DLLs a service asks for that are missing from a writable search path,
   named pipes, token privileges of service accounts.
7. **Identity gaps:** `--ad` (domain users and privileged groups), Entra join details.
8. **Phase 9 and 10:** ~~score, baseline, allowlist~~ (built 2026-12-10; score redone and allowlist tightened 2026-12-12, run), ~~timeline, ATT&CK map~~ (2026-12-12), ~~a line-per-record export for a SIEM~~ (`--jsonl`, 2026-12-13), ~~fleet comparison~~ (`fleet`, 2026-12-15; not yet tried on a real fleet), release (signing, licence).
9. **Rest of phases 3 and 4:** Firefox, package managers, ~~Office add-ins, shell extensions,~~
   ~~Winsock providers, task triggers~~ (built 2026-12-13 and 2026-12-15). ~~Print monitors, shortcut targets, Active Setup, time
   providers, netsh helpers, logon script, screensaver, the startup list's switch~~ (built and
   run 2026-12-13, section 0e); PowerShell profiles were built 2026-12-10.

## 4. Matrix: how far each area is proven

U = unit, A = agrees with Windows, F = fired on a positive case, Q = quiet on stock settings.
"-" = not done. Positive cases marked (real) were found on the test PC, (planted) were put there.

| Area | U | A | F | Q | Open |
|---|---|---|---|---|---|
| Accounts, groups, rights | yes | yes | Info findings only (real) | yes | domain, Entra |
| Defender and its exclusions | yes | yes | real-time protection off (real, 2026-12-09: the owner switched it off and the next run said so) | yes | a lasting exclusion, a third-party AV |
| Hardening (UAC, boot, firewall, logging) | yes | yes | Secure Boot off, stale rule (real) | yes | most High findings |
| Installed software | yes | yes | writable install folders (real) | yes | - |
| Drivers: file, signer, hashes | yes | yes | raw access, odd place, leftover (real) | yes | unsigned, writable |
| Drivers: known-bad list | yes | hash equals `Get-FileHash` | one listed driver (real) | yes (eleven unlisted files stay quiet) | a malicious sample, list age warning |
| Drivers: device permissions | yes | - | open devices (real) | - | compare with accesschk |
| Browsers | yes | yes | Info (real) | yes | forced extension |
| Persistence | yes | yes; shortcut targets and the startup switch by test since 2026-12-13 | writable service program; 11 switched-off entries; two startup shortcuts read (all real) | yes (system libraries, logon script, screensaver quiet on this PC) | hooks, WMI, COM with another file; a non-Windows print monitor, time provider or netsh helper; a logon script |
| Saved Wi-Fi networks | yes | yes (`netsh wlan`, 23 networks) | an open network joined by itself, five open ones (real) | - | WEP or TKIP network, hidden network, a machine with no Wi-Fi |
| Lines for a SIEM (`--jsonl`) | yes | yes (every line read by `ConvertFrom-Json`) | 1,917 lines (real) | - | a real SIEM's ingest |
| Environment and search path | yes | yes | secret-named variable (real) | yes | writable path folder |
| Ways up, report layout | yes | yes | six ways (real) | yes after two fixes | named non-admin account |
| Credentials | yes | partly; Remote Desktop files, and the hive and dump readers on files Windows wrote, by test since 2026-12-13 | saved connections and two Remote Desktop files (real); tokens, keys, Group Policy, answer file, admin module, a renamed hive copy (planted) | yes (871 files looked at, no hive copy or dump reported; a user hive named `sam.save` and another program's dump named `lsass.dmp` are not reported) | readable by another user, a real domain, a real SAM copy or LSASS dump (never made here on purpose) |
| Lateral settings | yes | yes | name lookups, Remote Desktop (real) | yes | signing on older builds, domain |
| Running programs | yes | partly (the five user-place programs match `Win32_Process`) | unsigned programs in user places (real) | packaged apps were called unsigned; fixed 2026-12-10, not re-run | impostor name, vanished file, packaged-app signatures |
| SSH | yes | yes (service state, port, firewall rule) | stopped, running, a key, an unknown listener on 22 (real, with the owner's go-ahead) | yes (none installed says so) | other makers' servers, a `Match` block, keys-only setup |
| Listening ports | yes | yes (same ten as `Get-NetTCPConnection`) | - | yes | a risky listener |
| Open connections | yes | yes (`netstat`, before and after) | 19 to the internet, by seven programs (real) | launcher and unsigned-program findings quiet | a launcher or unsigned program really connected outward |
| SSH client targets and settings | yes | yes (second reading of the file; `ssh-keygen -F`) | four machines (real) | no `config`, so nothing said | a `config` with a check switched off; hashed entries |
| Sign-in protocol settings (LDAP, Kerberos, NTLM) | yes | yes (registry, value by value) | - | yes (Windows' defaults say nothing) | any of the three set weak; a domain machine |
| Privileged list (`--privileged-list`) | yes | yes (the signed-in account is found by name, SID and bare name) | session and profile of a listed account (real) | a made-up name is not found | a real domain administrator's session; other users' sessions (needs administrator) |
| Listeners against the firewall | yes, plus a replay of 153 real rules | on the replay | Remote Desktop and RPC on every profile; CDPSvc and DoSvc by service (real, 2026-12-12) | yes after one fix | rule by rule against `Get-NetFirewallRule`; block rules |
| Firewall profile defaults (hardening; sense corrected 2026-12-12) | yes | yes (netsh: all on, BlockInbound) | - | yes (no false finding) | a profile off, or `DefaultInboundAction` 0 or 1 set by policy |
| WinRM details | yes | yes (empty on this PC) | - | yes (no false finding) | TrustedHosts wildcard, CredSSP on |
| Share permissions | yes | - | - | - | needs a share |
| Downloads (drive roots and deleted folders added 2026-12-13) | yes | yes | seven planted cases, one real; three deleted folders with programs (real) | yes after two fixes (two signed libraries in a drive root are counted, not listed) | Outlook cache, cloud-only files, chat-app folders (need a machine with chat apps) |
| Streams | yes | yes (`dir /r`) | three planted, one real | yes | a whole-drive run (`--ads full`) given time to finish: 874,940 entries in 90 s, not all of C: |
| Joined findings | yes | - | protection lowered after a detection (real, twice) | yes on two runs | planted cases for the other five |
| Named pipes (single open, single-client pipes left alone) | yes (list and instance limit on this PC) | - | three pipes open to Everyone (real) | - | whether any server noticed; an elevated run |
| Timeline | yes | every dated record is in it (138 events, 21 downloads, 25 deletions, 1 session on the full run) | 175 entries (real) | - | Security-log events (needs elevation) |
| Indicators (`--ioc`) | yes | hashes equal `probe hash` | hash of a running program, download hash, certificate thumbprint, name, path, text (real values) | domain, address, absent hash (no match) | a large list; the 60 s hashing limit |
| ATT&CK map | yes (every id used has a name) | - | 27 techniques (real) | - | names against MITRE's own list |
| Score (redone 2026-12-12: word from the worst finding) | yes, incl. a replay of this PC's counts | - | high (32) and critical (11, with an indicator hash) on real runs | - | a clean box |
| Baseline (`--baseline`) | yes | - | 1 changed, 0 new (real) | yes (0 false) | a run with real changes |
| Allowlist (`--allow`) | yes | - | 4 suppressed, 1 partial, 2 unused rules (real) | bad files stop the run (exit 3) | - |
| Events | yes | counts agree, now by test (`event_counts_agree_with_windows`, and elevated `security_log_agrees_with_windows_as_admin`) | services, detections, Remote Desktop, audit change, short log, protection switched off, temporary exclusions (all real) | yes after one fix (re-run 2026-12-09: no "log wiped") | cleared log, new admin, failed sign-ins in bulk; and of the 2026-12-12 checks: clock change, WMI subscription, application-control block, account deleted, lockout, other group (unit only; section 0d has the table) |
| Tests that prove themselves (`scripts\prove.ps1`, `rules_for_tests`) | - | 20 agreement tests | the first administrator pass failed one real comparison (audit policy), since fixed | 200 of 207 pass where they could fail (2026-12-15); a pass from an older build is refused | 6 planted tests need a throw-away machine; the drivers test was left out on request |
| Programs (deep scan) | yes | yes | Info (real) | yes | - |

## 5. Honing list (polish, not new checks)

- Report: the same account written the same way everywhere (name and SID once, name after).
- `--days` and `--budget` shown in the report header.
- Findings that list many items: group by folder or maker before listing.
- Every finding's Fix: a command that can be pasted, where one exists.
- The other way-up findings (service settings, folders, drivers) rated one step lower when
  only an administrator can use them, as `HF-PERS-TARGET-WRITABLE` now is.
- Keep PLAN.md current with every batch (the owner noticed on 2026-12-09 that it was not):
  the state table at its top, and nothing removed, only struck through.
- More sections saying what is in order (part 3 of the report): hardening, identity, defences.
- Unelevated runs: say per section what administrator rights would add.
- Exit codes and `--json` checked again after the new sections.

Out of scope by the owner's decision (2026-12-09): personal and developer secrets (Git, npm,
Docker, AI tools). Credentials are looked at only where they move through the network, reach
an administrator, or reach a cloud tenant.
