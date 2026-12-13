# HuntFacts and rcalink's `security_posture`: who reports what

rcalink has a built-in `security_posture` tool (PowerShell, in the agent). HuntFacts will read
some of the same settings. Two tools that rate the same setting differently would leave the
technician with two answers, so this page fixes the split. Read from rcalink's `windows-tpm`
branch on 2026-12-06 (`ps/security_posture.ps1`); check it again when either side changes.

## The rule

- `security_posture` is the first look: seconds, on every box, inside rcalink. It stays the owner
  of the ratings below.
- HuntFacts is the deep look. It must stand on its own (it also runs without rcalink), so it reads
  these settings too, but for each one below it uses **the same source value, the same severity
  and the same wording of the title**, and puts the `security_posture` id in the finding so the
  two can be matched. Where HuntFacts knows more, the extra goes into the evidence or into a
  separate, joined finding with its own id. It does not change the rating of the shared one.
- A setting that only HuntFacts reads is HuntFacts' to rate.

## Shared checks (rating owned by `security_posture`)

| `security_posture` id | Rated | Source | HuntFacts phase | What HuntFacts adds |
| --- | --- | --- | --- | --- |
| `defender_realtime` | High | `Get-MpComputerStatus`, SecurityCenter2 | 2 | passive mode, EDR services and drivers |
| `defender_tamper_protection` | Medium | `Get-MpComputerStatus` | 2 | |
| `defender_signatures` | Medium, over 7 days | `Get-MpComputerStatus` | 2 | |
| `defender_exclusions` | Medium, any exclusion | `Get-MpPreference` | 2 | each exclusion judged on its own (whole drive, user-writable, Temp, script hosts); policy exclusions; what sits inside an excluded folder (phase 9) |
| `defender_network_protection` | Low | `Get-MpPreference` | 2 | |
| `firewall_profiles` | High | `Get-NetFirewallProfile` | 2 | |
| `firewall_stale_rules` | Medium | firewall rules in the registry | 2 | |
| `firewall_user_folder_rules` | Low | firewall rules in the registry | 2 | signer of the program each rule allows |
| `secure_boot` | Medium | `Confirm-SecureBootUEFI` | 2 | |
| `bitlocker_system_drive` | High | `Get-BitLockerVolume` | 2 | state only, never a recovery key |
| `bitlocker_data_drives` | Low | `Get-BitLockerVolume` | 2 | |
| `lsa_protection` | Low | `Lsa\RunAsPPL` | 7 | |
| `wdigest` | High | `WDigest\UseLogonCredential` | 7 | |
| `memory_integrity` | Low | `Win32_DeviceGuard` | 2 | Credential Guard separately |
| `uac` | High | `Policies\System\EnableLUA` | 2 | consent level, remote UAC filtering |
| `auto_logon` | High | Winlogon `AutoAdminLogon` and whether `DefaultPassword` exists | 7 | presence only, as there |
| `guest_account` | Medium | `Get-LocalUser` | 1 | |
| `accounts_no_password_required` | Medium | `Get-LocalUser` | 1 | |
| `accounts_unused` | Low, 180 days | `Get-LocalUser` | 1 | |
| `remote_desktop_nla` | High | `RDP-Tcp\UserAuthentication` | 5 | |
| `remote_desktop_exposure` | Medium | firewall rules for Remote Desktop | 5 | |
| `remote_desktop_on` | Info | `fDenyTSConnections` | 5 | |
| `smb1` | High | `Get-SmbServerConfiguration` | 5 | signing, shares and their permissions |
| `remote_registry` | Medium | service state | 2 | |
| `security_log_span` | High, full and under 72 h | Security log | 2 | |
| `security_log_size` | Low, under 64 MB | Security log | 2 | |
| `security_log_cleared` | Medium | Security log | 8 | who, and what else happened around it |
| `audit_connection_noise` | Medium | audit policy | 2 | |
| `powershell_script_logging` | Low | policy key | 2 | module and transcript logging |
| `updates` | Medium, over 45 days | `Get-HotFix` | 2 | end-of-life build, WSUS over HTTP |
| `unquoted_service_paths` | Low | `Win32_Service` | 4 and 7 | whether a non-admin can actually write where the gap is |

`security_posture` also lists, without rating them: the network category per interface, running
remote services (WinRM, sshd, TermService), remote access tools by service name, non-hidden
shares, and the local administrators. HuntFacts rates remote access tools (phase 3) and shares
(phase 5) itself.

## Built so far

| `security_posture` id | HuntFacts finding | Source HuntFacts reads | Compared on the CI machine with |
| --- | --- | --- | --- |
| `guest_account` | `HF-ID-GUEST-ENABLED` | `NetUserEnum` | `Get-LocalUser`: agree |
| `accounts_no_password_required` | `HF-ID-NO-PASSWORD-REQUIRED` | `NetUserEnum` | `Get-LocalUser`: agree |
| `accounts_unused` | `HF-ID-UNUSED-ACCOUNT` | `NetUserEnum` | not compared (no old account on the machine) |
| `defender_realtime` | `HF-DEF-REALTIME-OFF` | service state, `DisableRealtimeMonitoring`, `DisableAntiSpyware` (policy key first) | `RealTimeProtectionEnabled`: agree (off) |
| `defender_tamper_protection` | `HF-DEF-TAMPER-OFF` | `Features\TamperProtection`, odd = on | `IsTamperProtected`: agree (off, raw 0); on a real PC agree (on, raw 1) |
| `defender_signatures` | `HF-DEF-SIGNATURES-OLD` | `Signature Updates\AVSignatureApplied` | `AntivirusSignatureLastUpdated`: same second |
| `defender_exclusions` | `HF-DEF-EXCLUSIONS` | `Exclusions\Paths`, `Extensions`, `Processes` in Defender's key, the policy key and the device-management values | `Get-MpPreference`: agree both ways |
| `defender_network_protection` | `HF-DEF-NETWORK-PROTECTION-OFF` | `EnableNetworkProtection` (policy key first) | `Get-MpPreference`: agree |
| `uac` | `HF-HARD-UAC-OFF` | `Policies\System\EnableLUA` | not compared yet |
| `firewall_profiles` | `HF-HARD-FIREWALL-OFF` | `EnableFirewall` per profile, policy key first | not compared yet |
| `firewall_stale_rules`, `firewall_user_folder_rules` | `HF-HARD-FIREWALL-STALE-RULES`, `-USER-FOLDER-RULES` | the same `FirewallRules` values, parsed the same way | not compared yet |
| `secure_boot` | `HF-HARD-SECURE-BOOT-OFF` | `SecureBoot\State\UEFISecureBootEnabled` | not compared yet |
| `memory_integrity` | `HF-HARD-MEMORY-INTEGRITY-OFF` | WMI `Win32_DeviceGuard.SecurityServicesRunning`, as there (on one real PC: agree, running); the configured `HypervisorEnforcedCodeIntegrity\Enabled` only when WMI cannot be asked | the configured value agreed on one PC |
| `bitlocker_system_drive`, `bitlocker_data_drives` | `HF-HARD-BITLOCKER-SYSTEM-DRIVE`, `-DATA-DRIVES` | WMI `Win32_EncryptableVolume` (`ProtectionStatus`, `ConversionStatus`, `VolumeType`), which is what `Get-BitLockerVolume` reads | on one real PC: agree (three volumes) |
| `updates` | `HF-HARD-UPDATES-OLD` | WMI `Win32_QuickFixEngineering`, which is what `Get-HotFix` reads | on one real PC: same update, same day |
| `audit_connection_noise` | `HF-HARD-AUDIT-CONNECTION-NOISE` | `AuditQuerySystemPolicy`, the same subcategory id | on one real PC: all 60 subcategories agree with `auditpol` |
| `remote_registry` | `HF-HARD-REMOTE-REGISTRY` | service state | not compared yet |
| `security_log_size` | `HF-HARD-SECURITY-LOG-SMALL` | `EventLog\Security\MaxSize` (policy first) | not compared yet |
| `powershell_script_logging` | `HF-HARD-PS-SCRIPT-LOGGING-OFF` | the same policy value | not compared yet |

The `hardening` rows were written after GitHub stopped testing. On one real PC (2026-12-07) the
values behind them agreed with Windows' own tools (firewall on for all profiles, Secure Boot off,
memory integrity configured and running, Remote Registry stopped, Security log 512 MB, UAC on),
and the two firewall-rule findings named rules that are really there. `security_posture` itself
was not run beside it. One difference from `security_posture`: a rule whose program sits in a
folder the run may not look into is left out of both rule findings, where `Test-Path` would call
it missing.

Differences in method that remain: `security_posture` counts an antivirus as "other" by its name
in SecurityCenter2; HuntFacts reads the same list from the registry
(`Security Center\Provider\Av`); on a real PC (2026-12-07) both showed one product with the
same state number, under different names ("Microsoft Defender Antivirus" in the registry, "Windows
Defender" in SecurityCenter2; both contain "Defender", which is what either tool looks for). Where Defender is
passive, `RealTimeProtectionEnabled` is false and HuntFacts cannot see that (see README).

## Only in HuntFacts

Everything else in PLAN.md: the software inventory and its cross-check, persistence, live state,
downloads and data streams, credential exposure, event log summaries, and the joined findings.

## Known difference in method

`security_posture` asks PowerShell cmdlets; HuntFacts reads the registry and Win32 directly. For
a shared check the two can disagree when a cmdlet reports an effective value (after policy)
and the registry holds the configured one. When phase 2 builds each shared check, its test
compares HuntFacts' answer with the cmdlet's on the CI machine, and a difference is settled
here before the check ships.
