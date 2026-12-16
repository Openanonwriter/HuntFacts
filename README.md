# HuntFacts

**Using it: see [docs/HELP.md](docs/HELP.md)** (every command, option, section and finding).
What is proven and what is next: [TRACKING.md](TRACKING.md). Design: [PLAN.md](PLAN.md).

A read-only check of one Windows box for the misconfigurations and leftovers an attacker would
use. It writes one JSON file and one text file and prints a short summary. Built to run through
rcalink's `run_tool`; it also runs on its own.

**Use it only on machines you are authorized to examine.** The report describes how a box can be
attacked. Keep it as carefully as you would keep a password list.

## State: phase 4 of 10 built (see [PLAN.md](PLAN.md))

This build has the foundation and four sections: `system`, `identity` (accounts, groups,
policy, join state, user rights, sessions, profiles), `defences` (antivirus products,
Microsoft Defender's settings, and everything Defender is told to ignore) and `hardening` (UAC,
Secure Boot, firewall, exposed services, logging, update source, printer drivers, SmartScreen,
application control, BitLocker, TPM, the newest update, audit policy, Office macro settings, and
a list of the machine's own root certificates), and two for software: `software` (everything
on the installed lists, packaged apps, remote access tools, install folders users can change) and
`programs` (program files in user-writable places with their signatures; not part of `--quick`,
because it walks the disk), `drivers` (every kernel driver: file, state, signer, maker) and
`browsers` (Chrome, Edge and Brave extensions, and extensions forced by policy), `persistence`
(everything that starts by itself), `environment` (environment variables and search paths) and
`credentials` (where passwords, keys and cloud tokens are stored; no value is written).
Not checked yet: Firefox, package managers, Office and editor add-ins, and everything in later phases (persistence, network, files, credentials, event logs). A clean
report covers only what is listed here.

**Since 2026-12-07 GitHub only builds the program; it tests nothing.** Every "tested on GitHub's
Windows machine" below describes runs up to commit 3063b55 (of the history before 2026-12-13, since replaced by one commit). Changes after that are tested only by
`cargo test` on the development machine (the parts that do not touch Windows) and by running the
program on a real Windows PC. To test the Windows parts by hand on a throw-away machine:
`.github\fixtures.ps1`, `cargo test`, then `.github\windows-check.ps1`.

**Since 2026-12-12 every test has to prove its pass.** `scripts\prove.ps1` runs the tests as a
normal user and again as administrator (one UAC prompt) and lists, test by test, where each
passed; no test may pass without checking something, and a test in the source enforces that.
Thirty-six of the tests compare the tool's reading with Windows' own answer. Last result on the
development PC (2026-12-15): 200 of 207 proved, 0 failed; 6 need the planted fixtures and 1 (drivers) was
left out on request. `docs/HELP.md` section 9 has the rules; `TRACKING.md` sections 0d to 0h the runs.

**Added 2026-12-13:** startup shortcuts are read (the entry is the program a shortcut points
at), entries switched off in the startup list are marked and no longer reported as starting,
Active Setup, print monitors and processors, time providers, netsh helpers, a user's logon
script and screensaver, saved Wi-Fi networks (an open one joined by itself is a finding), two
Remote Desktop switches, and `--jsonl` (one JSON object per line for a SIEM). Later the same
day: `--privileged-list` (your own list of accounts that must not be signed in on ordinary
machines), the connections open at the moment of the run, each user's SSH targets, LDAP,
Kerberos and NTLM settings, files in drive roots, deleted folders that hold programs, shadow
copy state, and `--ads full` (hidden streams on whole drives). Third batch: copies of the
password hives and dumps of the sign-in process left on disk (told by what is inside the file,
not by its name), saved Remote Desktop files, Office add-ins, what starts each scheduled task
and whether it holds a stored password, and code editor extensions. 2026-12-15: Winsock
providers, shell extensions, and `HuntFacts.exe fleet PATH...`, which compares the reports of
many machines and shows what only one of them has. The same day a real fault was fixed: a
key on a service's command line was being written into the report; values of secret-named
options are now taken out of every stored command line before anything is written.

| Part | State |
| --- | --- |
| Report model, JSON and text output, command line, time budget, file walker, permissions judgement | Unit tests pass on Linux and on GitHub's Windows machine. |
| Windows plumbing: registry (64-bit, 32-bit, users), SIDs, rights, SHA-256, signature check (embedded and catalog), permissions reader, report files only administrators can open | Tested on GitHub's Windows machine (Windows Server 2025, elevated), with both the MSVC and the GNU build, against misconfigurations planted by `.github/fixtures.ps1`. First run on a real PC on 2026-12-07 (Windows 11 Pro 26H2 build 26300, a workgroup desktop, **not elevated**, started from a redirected Remote Desktop drive): `selftest` passed every line, `--quick` and `--all` wrote both files with the right host, user and build (Windows 11 told from the registry's "Windows 10 Pro" by build number) and the one Info finding for the missing rights, and `probe sig` and `probe acl` gave the expected answers. The same again elevated, the same day: all passed, no findings. That run showed a fault: report files written to the redirected drive said "administrators and SYSTEM only", which a share cannot give. Fixed since (the protection is read back); the fix is tested on the CI machine for the protected case only, the unprotected case has not been seen yet. **Not yet run:** as SYSTEM, through rcalink's `run_tool`, on Windows 10, on a domain-joined or Entra-joined machine, on Server Core or on ARM64 Windows. |
| `selftest`, `probe` | Same as above. |
| `identity` section (phase 1) | Tested on GitHub's Windows machine only (Server 2025, workgroup, elevated). There its accounts, groups, members of three groups, holders of all 11 rights, password policy, machine SID and profiles were compared with `Get-LocalUser`, `Get-LocalGroup`, `Get-LocalGroupMember`, `secedit /export` and `Win32_UserProfile` and agreed, and four planted faults were each found. **Not yet run:** on a real PC, unelevated, on a domain-joined or Entra-joined machine (so the Entra and domain parts of the output have never been seen with real data). Not built: reading a domain (`--ad`), the signed-in work account and its token state, `--privileged-list`. |
| `defences` section (phase 2, first part) | Tested on GitHub's Windows machine (Server 2025, elevated, Defender running with real-time protection switched off by GitHub) and, on 2026-12-07, on a real PC (see the next row). There Defender's state (real-time, tamper protection, definition version and time, engine), its switches, all six exclusion lists, attack surface reduction rules and threat default actions were compared with `Get-MpComputerStatus`, `Get-MpPreference` and `Get-Service` and agreed, with exclusions planted for the test (a folder Users can write to, a script file type, a script host, one set the way Group Policy sets it). **Not yet seen with real data:** the `AV` lines (Windows Security's list of registered products does not exist on Windows Server), tamper protection reported as on, a third-party antivirus, exclusions set by Intune, exclusions hidden from administrators by policy, an unelevated run. **Known limit:** passive mode cannot be told from the registry and is reported as raw values, so a Defender standing aside for another product on a server can show real-time protection as on. Security products are recognised by a fixed list of service names; one not on the list is not seen. |
| `hardening` section (phase 2, second part) | Written after GitHub was cut back to building, so it is tested only by its unit tests on the development machine and by one real-PC run on 2026-12-07 (Windows 11 Pro 26H2, elevated and not), compared by hand with `Get-NetFirewallProfile`, `Confirm-SecureBootUEFI`, `Win32_DeviceGuard`, `wevtutil gl Security`, `Get-Service` and the UAC registry values: firewall profiles, Secure Boot (off on that PC, and reported so), memory integrity (configured on, running on), Security log size (512 MB), four services and the three UAC values all agree. Its four findings there were true. The run showed four faults, fixed in build `343a0ec5...` and confirmed on the same PC the same day (elevated and not): firewall rules for "System" (Windows itself) were listed as rules for a missing program; unelevated, a program in a folder the user may not look into was called missing (now "could not be checked"); unelevated, the Security log size was left blank without saying why (now an ERROR line); "software restriction policy: yes" was reported on a PC that has none (now a count of rules). **Never seen:** any of the other findings firing on a real box (UAC off, firewall off, WSUS over HTTP, Point and Print, and so on), policy-set values, a domain member. Known difference in method: memory integrity is judged from the configured value, not from whether it is running. |
| `hardening`, third part: BitLocker, TPM, what virtualization-based security is running, newest update (all asked of WMI), audit policy, root certificates, Office macro settings | Run once on a real PC on 2026-12-07 (Windows 11 Pro 26H2, elevated, through rcalink's `run_tool`, build `3412aebc...`) and compared with `Get-BitLockerVolume`, `Win32_EncryptableVolume`, `Get-Tpm`, `Win32_DeviceGuard`, `Get-HotFix`, `auditpol /get /category:* /r` and the certificate stores: three volumes (system on, fixed data on, removable off; the Low finding for the removable one), the TPM, memory integrity running, the newest update and its day, all 60 audit subcategories, and the 24 certificates of the machine's root store all agree. An unelevated run on the same PC gave ERROR lines for BitLocker, the TPM, the audit policy and the Security log size, as meant, with the update and virtualization-based security lines still there; it took 10 seconds because Windows takes five to refuse each of the BitLocker and TPM questions, so those are no longer asked without administrator rights (confirmed there with build `dd1f2fe5...`: 0.65 seconds). **Not seen:** a machine without BitLocker or TPM, any Office macro setting (none set on that PC), the Group Policy and enterprise certificate stores (empty there). The check for a root certificate whose private key is on the machine ran there too: none of the 24, as Windows itself says (`HasPrivateKey`); a root that does have its key on the machine has not been seen. |
| `software` and `programs` sections (phase 3, first part) | Built 2026-12-08 and run the same day on one real PC through rcalink (Windows 11 Pro 26H2; build `4093af09...`). `software`, elevated and not: 323 programs in three lists (136 64-bit, 175 32-bit, 12 for the user), each list identical in names and versions to `Get-ItemProperty ...\Uninstall\*`; its findings there were true (game libraries users can write to, one remote access tool, a network scanner, two entries whose folder is gone). `programs`, elevated, 101 seconds for 19 folders: a sample of nine listed files agreed with `Get-AuthenticodeSignature` and `Get-FileHash`, and three signed files were rightly not listed. It showed one fault, fixed and confirmed there with build `4e1e4e70...`: files that only carry a program's extension (2,400 text files named like e-mail addresses ending in `.com`) were counted as unsigned programs; a file now counts only if it starts like a Windows program (1,870 program files, 1,158 without a trusted signature, 27 seconds). Not seen: any of the High findings firing, a cloud-only file, a run that hits its time budget. |
| `drivers` and `browsers` sections (phase 3, second part) | Built 2026-12-08 and run the same day on one real PC through rcalink (Windows 11 Pro 26H2, elevated, build `e48401d5...`). `drivers`: 2.3 seconds for 488 entries; 201 running, the number `Win32_SystemDriver` gives; signer, maker and version of each third-party driver read. Its findings there were true: three lighting-suite drivers that give programs raw hardware access, a hardware monitor's drivers loaded from ProgramData under random names, and seven entries whose file is gone. `browsers`: ten extensions in two browsers, names resolved from their message files, none forced by policy. Changed after that run and **not yet run on Windows**: more of Windows' own signers are counted as Windows', tools that unpack their driver under a random name are recognised by service name, and a leftover entry whose missing file sits in a folder users can write to is a finding of its own. The list of raw-access driver names was written from memory; it says what kind of driver a file is, never that a copy is vulnerable. Not seen: an unsigned driver, a driver file users can change, an extension outside the store, a forced extension, an unelevated run. |
| `persistence` and `environment` sections (phase 4) | Built 2026-12-08 and run the same day on one real PC through rcalink (Windows 11 Pro 26H2, elevated, build `c7231ceb...`): 3.9 seconds. All seventeen hooks read "as shipped" on that stock PC, so the list of normal values holds for Windows 11. Run-key entries matched `Win32_StartupCommand` for the machine and the signed-in user (22), startup folder files matched (2), task actions 137 against Windows' 138, no WMI command or script consumer (Windows lists only its own event-log consumer). A secret-looking variable was listed by name with its value withheld. Its findings: a service whose program the signed-in user can change (true), one unquoted service path, two unsigned scripts started by tasks, five leftover entries. The run showed three faults, fixed and confirmed there with build `9ecfd7d0...` (elevated and not; unelevated the whole `--quick` run of nine sections takes 4 seconds, with ERROR lines for the task files it may not read and the WMI question it does not ask): a task that runs as a user and starts a program that same user can change was rated as a way up (it is not); a Windows file writable by the print spooler's own service identity was listed as writable by a user; Run keys of the system accounts' and the default profile's hives were not read. Not seen: any hook changed, a WMI subscription, a suspicious command. |
| Ways up (`WAYSUP` and `ESC` lines, `--paths`) and the escalation checks behind them | Built 2026-12-08, first run on a real PC through rcalink on 2026-12-09 (build `d4e39975...`, elevated and not): it ran, and its ten lines were checked one by one against `Get-Acl` and `sc sdshow`. **Four were true** (two game-library folders every user can change, a service whose program the signed-in administrator can replace, a leftover driver entry), **six were false**: the test for "can write" counted the right to create a subfolder (every user has it on `C:\`), to create a subkey, or to delete, none of which lets anybody plant a program or change a setting; a service account changing a service that runs as that same account; and a group with no members. Fixed since in a build that **has not run on Windows yet**: only the rights that put content into an object count, Windows' service accounts are not users, and a way that needs an empty group or a deleted account is counted but not printed. First written 2026-12-08. Every section that finds a place where an account can become a more powerful one says so as one short line: who can, what they become, by what, on which object, when it takes effect; sorted with what any user can do first. New checks: who can change a service's settings or its registry key, who can write to the folder of a program that starts by itself, service paths without quotes where an earlier program name can really be created, who can add to the machine's Run keys and Startup folder, "always install elevated", and whether the password database files can be read by users. Tested on the development machine: the sorting and wording, which accounts count as "any user", and each section's list of ways up. Unproven on Windows: reading a service's and a registry key's permissions, and whether a stock Windows 11 shows none of the new findings (a stock value I have wrong would show as a false High). |
| Real-PC run of the first three sections, 2026-12-07 | Windows 11 Pro 26H2, workgroup, the user's account signed in with a Microsoft account; build `e6d54391...`. Elevated, compared by hand with `Get-LocalUser`, `Get-LocalGroupMember`, `net accounts`, `Get-MpComputerStatus`, `Get-MpPreference`, SecurityCenter2 and `Get-Service`: accounts (enabled, password required, source including **Microsoft account**, password dates to the day), administrators, password and lockout policy, Defender state (real-time on, **tamper protection on**, raw value 1), definition version and time, engine, cloud, sample submission, network protection, PUA, the `AV` line (same state number 0x61100; Windows Security calls the product "Windows Defender", the registry "Microsoft Defender Antivirus"), services, and no exclusions on either side: all agree. The report written to a redirected Remote Desktop drive said **NOT protected** with its Low finding, and a normal user was refused the reports an elevated run wrote to a local folder. Unelevated: user rights and the exclusion lists are refused, said as ERROR lines (seven for the exclusions in that build; one since, a change that has not run on Windows yet). Defender did not react to the program. Still not seen: a box with exclusions outside the test machine, a third-party antivirus, Intune, a domain- or Entra-joined machine, SYSTEM, `run_tool`, Windows 10. |
| Everything else in the plan | Not built. |

## Trying it on a Windows PC

Get `HuntFacts.exe` from the latest green run on the repository's Actions tab (artifact
`HuntFacts-x86_64-pc-windows-gnu`), or build it (see Building). In a terminal, first as
administrator and then once more as a normal user:

```
HuntFacts.exe selftest
HuntFacts.exe --quick --out C:\hf-out
HuntFacts.exe probe sig C:\Windows\explorer.exe HuntFacts.exe
HuntFacts.exe probe acl C:\Windows\System32 C:\ProgramData
```

What to look at, and what to send back when something is off (the exact lines):

- `selftest`: every line should start with `ok` and the last should be `SELFTEST passed`. The
  `os` line should name the Windows the box really runs (Windows 11 is told from Windows 10 by
  the build number). Any `FAIL` line is what the author needs.
- `--quick`: the `RUN` lines in the `.txt` file should be right for the box (host, user,
  elevated). Elevated, `output_protection` should say `administrators and SYSTEM only`, and a
  normal user should then be refused when opening the two files. Unelevated, there should be one
  Info finding, `HF-RUN-NOT-ELEVATED`.
- `identity` (part of `--quick`): the `ACCOUNT` lines should match `Get-LocalUser`, and the
  `MEMBER` lines for Administrators should match `Get-LocalGroupMember Administrators`. `JOIN`
  should say what the box is really joined to. Elevated there are eleven `RIGHT` lines;
  unelevated there is one `ERROR identity user rights: ...` line instead. Findings now depend on
  the box, so the exit code can be 1 or 2. A finding that is wrong for the box is what the author
  needs most.
- `identity`, new in this build: each `ACCOUNT` has `source` (should be `Microsoft account` for
  an account that signs in with one; compare `Get-LocalUser | ft Name,PrincipalSource`), and
  `password_age_days` is empty where `Get-LocalUser | ft Name,PasswordLastSet` shows no date.
  There is a `RIGHT` line for every user right (45), not 11.
- `defences` (part of `--quick`): the `DEFENDER` line should match
  `Get-MpComputerStatus | fl RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureVersion,AntivirusSignatureAge,AMRunningMode`,
  the `EXCLUSION` lines should match `Get-MpPreference | fl Exclusion*` (elevated), and the `AV`
  lines should match
  `Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | fl displayName,productState`
  (the `AV` lines have never been seen on a real PC: this is the check that matters most).
  Unelevated, expect `ERROR defences Defender exclusions ...` lines and no `EXCLUSION` lines.
- `hardening` (part of `--quick`, never run on Windows before your run): compare its lines with
  `Get-NetFirewallProfile | ft Name,Enabled,DefaultInboundAction` (`FIREWALL`),
  `Confirm-SecureBootUEFI` (`BOOT secure_boot`), Windows Security > Device security > Core
  isolation (`BOOT memory_integrity_configured`), `wevtutil gl Security` (`LOGGING
  security_log_max_mb`, from its `maxSize` in bytes), and
  `Get-Service Spooler,WebClient,RemoteRegistry,WinRM` (`SERVICE`). A finding or a value that
  is wrong for the box is what the author needs.
- `hardening`, new lines (never run on Windows before your run), elevated: `BITLOCKER` against
  `manage-bde -status`, `TPM` against `Get-Tpm`, `VBS` against Windows Security > Device
  security, `UPDATE` against `Get-HotFix | sort InstalledOn | select -Last 1`, `AUDIT` against
  `auditpol /get /category:*`, `ROOTCERT` against `dir Cert:\LocalMachine\Root`. Unelevated,
  expect ERROR lines for BitLocker, the TPM and the audit policy.
- `software` (part of `--quick`): the `PROGRAM` lines against Settings > Apps > Installed apps,
  or `Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*`.
- `programs`: run it by itself with time to spare,
  `HuntFacts.exe --only programs --budget 600 --out C:\hf-out`. The `SCAN` line says how many
  program files it saw and whether it ran out of time; check a few `EXE` lines against
  `Get-AuthenticodeSignature`.
- `probe sig`: `explorer.exe` should be `embedded` or `catalog` with a Microsoft signer;
  `HuntFacts.exe` itself `unsigned`.
- `probe acl`: `System32` should have `writers=0`. `ProgramData` normally lists `BUILTIN\Users`.
- Without `--out` the two report files go next to `HuntFacts.exe`, wherever that is (a network
  share included).
- Whether Defender or another security product reacts to the file: **yes, since build
  `ae9b332d...` (2026-12-09)**. Defender removed it as `Trojan:Win32/Bearfoos.A!ml` (a
  machine-learning verdict) right after one run; see TRACKING.md section 0a. Earlier builds
  ran dozens of times without a reaction.

## The report a person reads (the default)

Run without `--lines`, `--paths` or `--json`, HuntFacts prints a report meant to be read and
acted on without anybody explaining it, and puts the same report at the top of the `.txt` file:

```
1. WAYS UP: how an account on this machine can become a more powerful one

  ADMINISTRATORS ONLY: skips the elevation prompt (1)

   1. PC\ann (an administrator, without the elevation prompt) can become SYSTEM
        How:   the program file can be replaced
        Where: service Updater: C:\...\updater.exe
        When:  when the service next starts
        Check: icacls "<the program file>" : look for (F), (M) or (W) beside an account that is not ...
        Fix:   Take the write permission away from that account ...

2. FINDINGS: everything that is wrong or worth a look, worst first

  HIGH (1)

   1. A program that starts by itself for the whole machine can be changed by users ...
        Seen:  service Updater ...
        Why:   ...
        Fix:   ...
        Id:    HF-PERS-TARGET-WRITABLE, MITRE ATT&CK T1574.010

3. WHAT RAN
```

Ways up are grouped by who can take them: any user, a named account, administrators only (it
skips the elevation prompt), and "not usable at present" (a group without members, a deleted
account). Every kind of way up has its own hand check and fix (`escalate::advice`; a test fails
if one is missing). In the `.txt` file the report ends at the line that starts `==== DATA`;
after it every line is one tab-separated fact, as before. `--lines` prints the old
tab-separated summary instead. Built 2026-12-09 and run the same day on one real PC through rcalink (build `00d93795...`, elevated and not): both printed the same six ways up (two open to any user, three for administrators only, one not usable at present), each checked against Windows earlier, and one High finding. A first build that day also listed a scheduled task's own file as a way up; that was false and is removed (see PLAN.md).

Ways up added on 2026-12-09. Only the driver entry has fired on a real PC; the others have seen made-up data only: User Account Control off or set never to ask; a plain-text
password stored for automatic sign-in (only that it is there, and for which account); setup
answer files (`unattend.xml`, `sysprep.inf`) that still hold a password; and loaded drivers
that hand hardware and memory access to programs, as one "administrators only" entry (which
accounts may open such a driver's device is not read).

Added later on 2026-12-09 and run the same day on one real PC through rcalink (build
`de7154c6...`, elevated 4.6 s and not elevated 4.3 s, 11 sections). What agreed with Windows'
own answers (`Get-SmbServerConfiguration`, the registry, a folder listing): signing required
with the registry value absent on build 26300 and so no finding, SMB 1 off, Remote Desktop on
with Network Level Authentication, name lookups on, LSA protection on, no SSH keys or cloud
token folders, 51 + 2 Credential Manager files. The driver-device check found three loaded
hardware-access drivers whose device grants Everyone access (MSIO and two copies of a peripheral maker's driver);
that is the permission list as Windows returns it, **not a test that a user can make the driver
do anything**, and without administrator rights only MSIO's could be read. Two per-user COM
entries were found and both name the same file as the machine's, so nothing was reported.
Never seen with real data: any cloud token, SSH key, saved password, Group Policy password,
a credential another user can read, a domain machine. Whether the PowerShell history check
counts lines correctly was not confirmed (the comparison command was held back by rcalink as
one that may read secrets).

- **`credentials` section** (part of `--quick`). Where passwords, keys and sign-in tokens are
  stored, whose they are, and who else can read them. It looks at a fixed list of files in each
  user's profile (Azure CLI and Azure PowerShell token caches, AWS keys and single sign-on
  cache, Google Cloud, Kubernetes, SSH private keys and whether they have a passphrase,
  FileZilla, PowerShell command history, Credential Manager files), at saved
  sessions in each signed-in user's registry (WinSCP, PuTTY, Remote Desktop), at Group Policy
  preference files with a password, and at WDigest and LSA protection. **No value is written**:
  a file is read only to tell what it holds. Cloud tokens get their own finding because the
  account's role cannot be seen from the box: if it is a Global Administrator, the token is the
  tenant. Other users' profiles need administrator; the run says how many it could not open.
  Scope, set by the owner on 2026-12-09: only what lets somebody move through the network, up
  to an administrator, or out to a cloud tenant. Personal and developer secrets (Git, npm,
  Docker, netrc, AI tools) are deliberately not looked at.
  Not read: browser password stores, the contents of Credential Manager, LSASS, KeePass and
  other password managers, Entra primary refresh token state.
- **Who may open a hardware-access driver's device.** For each loaded driver of that kind the
  device is looked for under the service's and the file's name and its permissions are read.
  Open to users: a way up for those users (the driver may still check its caller itself; not
  tested). Not found by name: said so, and left as "administrators only".
- **COM classes a user's registry replaces** (`HF-PERS-COM-OVERRIDE`): a class id set under a
  signed-in user's `Software\Classes\CLSID` where the machine defines the same id with another
  file. A way to stay on a machine, not a way up (elevated programs ignore the user's entries).

- **`lateral` section** (part of `--quick`; registry settings only). What lets a sign-in be
  captured, passed on or reused across machines: SMB signing not required, SMB 1 on, LLMNR and
  NetBIOS name lookups, LM / NTLMv1 answers, anonymous access, Remote Desktop with or without
  Network Level Authentication, no local-administrator password rotation on a domain machine,
  and the folders the machine shares. Expect two findings on stock Windows 10 and Windows 11 before 24H2 (signing not required, name
  lookups on; from 24H2 signing is required unless set otherwise, so "not set" is not reported there): they are Windows' defaults and
  still what intruders use first. Not read: who may use each share, listening ports, the
  effective SMB settings where policy and registry disagree.

The four items below ran on one real PC on 2026-12-09 (build `d67e917f...`; `--quick`
elevated 7.9 s for 12 sections, unelevated 4.8 s; `--only streams` 38 s for 578,009 files and
folders). Checked against Windows: three driver hashes equal `Get-FileHash`; the blocklist
value; no admin modules and no Entra Connect; the programs in Downloads carry no download mark
(`Get-Item -Stream *` shows none), so no "from the internet" finding was right. The stream scan
counted 41,725 ordinary streams and listed one other: a 16-byte stream on a user's Temp
folder whose name is `$DATA` followed by a zero-width space, which `dir /r` confirms; its
content is a random GUID and its origin is not known. Changed after that run and **not yet
run**: signed programs without a download mark are counted instead of listed (an installer's
unpacked files made 44 lines of noise), unsigned ones without a mark get a Low finding, and
invisible characters in stream names are written out (`<U+200B>`). Never seen with real
data: a file that does carry a download mark being reported, a disguised name, a program or
script inside a stream.

- **`downloads` section** (part of `--quick`; `--days` sets how far back, default 30). Recent
  programs, installers, scripts, disk images, shortcuts and archives in each user's Downloads,
  Desktop, Temp and mail attachment cache and in `C:\Users\Public`: where each came from
  (Mark of the Web; only the site is kept, never the full address), who signed it, and names
  made to mislead (a program under a document's name, a hidden second extension, a character
  that reverses the name). Documents, pictures and other personal files are counted, not listed.
- **`streams` section** (not part of `--quick`: it walks every user profile and ProgramData;
  run it with `--only streams --budget 600`). Named data streams behind files and folders.
  Ordinary ones (the download mark and a list of known ones) are counted; any other is listed
  with what its first bytes are, and a program or script in one is a High finding.
- **Drivers:** each hardware-access driver's SHA-256 and version are now in the finding, to
  look up at loldrivers.io, and the Windows vulnerable-driver blocklist being switched off is
  a finding. The tool carries no list of vulnerable drivers itself.
- **Credentials, narrowed and extended for the same aim:** signs that this is an admin
  workstation or a sync server (Entra Connect installed; PowerShell modules for administering
  a tenant or a domain), because there every way up on the box is a way to the tenant.

Built 2026-12-09 after those and run once the same day (build `113a4319...`). Listening ports
equalled `Get-NetTCPConnection` (the same ten below port 49152 off loopback); event counts
equalled `Get-WinEvent` (113 service installs, 3 failed sign-ins, 8 Remote Desktop sign-ins).
**One finding was false:** "an event log was wiped" came from a card reader driver's event
104, not the event log service's. Events are now asked for by provider; that fix and the
grouping of repeats ran the same day (build `4178cda6...`, `--quick`, 13 sections in 5.5 s
elevated and 4.9 s not): no "log wiped", the CPU-Z driver's 42 installs are one line, and
the report opens with an at-a-glance block. Share permissions have never been exercised.

- **Listening ports** (in `lateral`): every program waiting for connections, with its process
  name, from Windows' own tables (no process is opened). A remote-control tool, database or
  management interface listening on every network address is a Medium finding; the rest are
  listed as Info. The firewall is not matched against the list.
- **Who may use each shared folder** (in `lateral`): a share that accounts without
  administrator rights may change is a Medium finding.
- **`events` section** (part of `--quick`; `--days` sets how far back). From the Security,
  System and Defender logs: a log wiped (High), an account made administrator, accounts
  created, services and drivers installed (Medium when from a temporary, user or data folder
  or as a command), Defender detections and protection switched off, failed sign-ins in bulk
  with the accounts and addresses, Remote Desktop sign-ins (Medium when from an internet
  address). The Security log needs administrator; without it the section says so. Since
  2026-12-12 also, from the Defender, PowerShell, firewall, BITS, code-integrity, AppLocker,
  WMI and Remote Desktop logs: protection settings changed or put back by tamper protection,
  inbound firewall rules added by hand, background downloads made by scripts, files refused
  into protected processes, application-control blocks, WMI subscriptions, clock changes,
  Windows Installer installs, accounts deleted or locked out. `docs/HELP.md` has the full
  list. Command lines are not read, and of a flagged script only its kind is kept.

Built 2026-12-09. Its first run on the real PC over-reported (file sharing shown as let in on
public networks; false). The fix was checked against that PC's 153 real rules replayed on the
development machine and agrees with `Get-NetFirewallRule`; the fixed build (`44f4e7fd...`) then
ran on the PC with the same result. Each TCP listener is matched against the
firewall's enabled inbound allow rules (local and policy), and its line says "let in on
<profiles>", "let in from some addresses only" or "no allow rule found". Remote Desktop, file
sharing, RPC, remote management or a risky service let in on the Public profile from any
address is a Medium finding (`HF-LAT-PUBLIC-EXPOSURE`). It reads the rules as stored: block
rules, the profile's default action, which profile is active and rules that name a service
are not weighed, and nothing is tested from outside.

Built 2026-12-09 and run the same day (build `ae9b332d...`; every value predicted from Windows'
own answers was met; unit tests use events exported from the real PC):
the Windows service behind each listening process; how the network last connected to is
classed; in `events`, how far back the Security log really reaches (`HF-EVT-LOG-SHORT`: without
it "nothing in 30 days" can mean "the log holds six"), changes to what is audited, additions
to Defender's exclusion list, and scheduled tasks created.

**Known vulnerable and malicious drivers** (built 2026-12-09 and run the same day on the real
PC, build `ae9b332d...`: one High finding, for the loaded `MsIo64.sys`, as the offline check
predicted). The
SHA-256 of every driver file that is not Windows' own is looked up in a list built into the
program: 2,235 samples from the [LOLDrivers](https://www.loldrivers.io) project (Apache
License 2.0; see `NOTICE`), taken on the date the `DRIVERS` line shows. A match is a finding
(`HF-DRV-KNOWN-BAD`): Critical for a driver made to attack, High for a vulnerable one that is
loaded, Medium when it is only on the disk. **A match is proof; no match is not**: the list is
as old as the build, and the same driver signed again has another hash. Checked on the
development machine against the twelve hashes the real PC reported earlier: one match
(`MsIo64.sys`, the driver whose device is open to Everyone), eleven not listed. No network is
used: the list is refreshed by rebuilding the tool (`data/loldrivers.tsv`).

Built 2026-12-09 and run the same day (build `dcefe91f...`): hashes equal `Get-FileHash`, and the
network sign-in count and sources equal `Get-WinEvent` (45; two source addresses). Deleted
programs listed 4 of the 29 Windows shows (every `.exe` was missed); fixed in source, **not
re-run**. A second round of network settings (blank passwords over the network, LM hashes,
guest logons, null sessions, WinRM, Remote Desktop encryption, Remote Assistance) is built and
**not run**.

- `downloads`: the SHA-256 of each listed program without a trusted signature, and a High
  finding when a recent file's hash is on the built-in driver list.
- `downloads`: programs, installers and scripts deleted within the look-back window that are
  still in a Recycle Bin, with where each was, when it was deleted and whose bin it is. Only
  the small record files are read, never the deleted files.
- `events`: sign-ins over the network by people's accounts from other machines, summed up by
  account and source address (Medium when an address is on the internet).

**Refreshing the driver list.** Download `https://www.loldrivers.io/api/drivers.json` into an
empty folder, run `python3 -I tools/loldrivers-extract.py <drivers.json> data/loldrivers.tsv`,
set `LIST_DATE` in `src/vulndrivers.rs` and the date and file hash in `NOTICE`, run the tests
(they check the list is well-formed and sorted) and rebuild. The report warns when the list is
more than 90 days old.

**SSH** (in `lateral`; built 2026-12-09 and proven the same day on a real PC with a real
OpenSSH server, installed for the test and removed again: stopped, running, a counted key
and the firewall note all matched Windows). Whether an SSH server is on
the machine and running: Windows' own OpenSSH server (`sshd`), other makers' servers by their
service names, and anything listening on port 22 whatever it is called. For OpenSSH it reads
`sshd_config` (ports, whether passwords are accepted, empty passwords, who is allowed) and
counts the keys accepted for administrators and for each user; nothing of a key is kept.
Running with passwords accepted is Low, with empty passwords High; installed but stopped, or
keys only, is Info. `Match` blocks in the configuration are not followed.

**Part 3 of the report, "CHECKED AND IN ORDER"** (same build). Some checks now say so when they
pass (no SSH server, signed file sharing, LSA protection on, the driver blocklist on, ...), so
a reader can tell "looked at and fine" from "not looked at". Only the checks listed there do
this so far.

## The shortest answer: `--paths`

`HuntFacts.exe --paths` runs the quick sections and prints only the verdict and the ways up:

```
VERDICT 21 findings: ...
WAYSUP  2 found: 0 open to any user, 1 to a named account, 1 that only skip an administrator's elevation prompt
ESC     PC\bob -> SYSTEM        the service's settings can be changed   service VendorSvc       when the service next starts
ESC     PC\ann (an administrator, without the elevation prompt) -> SYSTEM       the program file can be replaced        service Updater: C:\...\updater.exe    when the service next starts
```

One line per way from an account to a more powerful one. "Any user" means a group every user is
in can do it. A line that "only skips an administrator's elevation prompt" is no way up for a
normal account: it matters where something already runs as an administrator who has not been
asked. The full report is still written to the two files. `--lines` prints the same lines
followed by one line per finding, with the evidence cut to one line on the screen.

## What it promises

- It changes nothing on the box except its two report files.
- It never writes a secret value: where a credential is, what kind and whose, never the secret.
- No network traffic.
- It runs elevated or not, and says what it could not read.
- An elevated run makes its report files readable by administrators and SYSTEM only, reads the
  permissions back, and says in the report what the files really got. On a network share or a
  drive without NTFS permissions that is "NOT protected", with a Low finding
  (`HF-RUN-REPORT-NOT-PROTECTED`).

## Running it

```
HuntFacts.exe                 help; reads nothing
HuntFacts.exe selftest        check this build's Windows plumbing on this box
HuntFacts.exe probe sig FILE...   how each file is signed, by whom, and whether this box trusts it
HuntFacts.exe probe acl PATH...   who below administrator level can change each file or folder
HuntFacts.exe probe hash FILE...  SHA-256 of each file
HuntFacts.exe fleet PATH...       compare the JSON reports of many machines; reads the reports only
HuntFacts.exe --quick         the fast sections
HuntFacts.exe --all           every section
HuntFacts.exe --only system   named sections (--list shows them)
  --out DIR  --budget SECS  --days N  --json  --jsonl  --lines  --paths  --skip a,b
  --ioc FILE       your own indicators (hashes, names, paths, addresses), compared with what the run reads
  --allow FILE     known-good findings to leave out; --baseline FILE  a previous .json to compare with
  --privileged-list FILE   accounts that should never be signed in here; --ads full   streams on whole drives
```

Output is tab separated, one fact per line, with a record type first: `VERDICT`, `FINDING`,
`SECTION`, `FILE`, and in the text file also `RUN`, `ERROR` and each section's records. The JSON
file has the same content under `run`, `findings` and `sections`, with a `schema` number.

Exit code: 0 nothing at Medium or above, 1 Medium or High findings, 2 Critical, 3 bad option,
4 the report files could not be written.

## Building

```
cargo test                                             # the portable parts on any OS; on Windows also the live tests
# build.rs gives HuntFacts.exe its file details and manifest: it needs rc.exe (Windows SDK) for
# MSVC builds or windres (mingw-w64 binutils) for GNU builds, and warns if it finds neither.
powershell -NoProfile -File scripts\prove.ps1          # Windows: every test, as user and as administrator
cargo build --release --target x86_64-pc-windows-gnu   # HuntFacts.exe, cross-compiled (needs mingw-w64 gcc)
```

One dependency, on Windows only: `windows-sys`, the Win32 declarations. SHA-256 and signature
checks are Windows' own; JSON is written by hand (output only).

## With rcalink

Copy `HuntFacts.exe` to the tools folder with `rcalink-notes.txt` beside it as
`HuntFacts.exe.txt`, and approve it in the app (Settings > Tools). `selftest` and the `probe`
commands read only and write nothing, so they are the ones to run first through `run_tool`.
How HuntFacts and rcalink's own `security_posture` share the settings both read is in
[docs/SECURITY_POSTURE.md](docs/SECURITY_POSTURE.md).
