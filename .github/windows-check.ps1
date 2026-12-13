# Runs HuntFacts end to end and compares what it reports with what Windows itself says
# (Get-LocalUser, Get-LocalGroupMember, secedit, Get-MpPreference, Get-MpComputerStatus ...).
# For a throw-away test machine, elevated, AFTER .github\fixtures.ps1 has planted its faults there
# (it expects them). It writes reports into .\out and .\out2 and changes nothing else.
#   .github\windows-check.ps1 -Exe target\x86_64-pc-windows-gnu\release\HuntFacts.exe -Fixtures C:\hf-fixtures
# This was GitHub's test step until 2026-12-07, when GitHub was cut back to building only. It has
# not been run in this form (as a script with parameters) since it was moved here.
param([Parameter(Mandatory)][string]$Exe, [Parameter(Mandatory)][string]$Fixtures)
$ErrorActionPreference = 'Stop'
& $exe
if ($LASTEXITCODE -ne 0) { throw "no arguments should print help and exit 0, got $LASTEXITCODE" }
& $exe --frobnicate
if ($LASTEXITCODE -ne 3) { throw "a bad option should exit 3, got $LASTEXITCODE" }
& $exe --quick --out out
# The planted identity faults are rated High, and the exit code says so (1; 2 if the image has a Critical of its own).
if ($LASTEXITCODE -notin 1, 2) { throw "--quick exit code $LASTEXITCODE, expected 1 or 2 (findings from the fixtures)" }
$json = Get-ChildItem out -Filter 'HuntFacts-*.json'
$txt = Get-ChildItem out -Filter 'HuntFacts-*.txt'
if ($json.Count -ne 1 -or $txt.Count -ne 1) { throw "expected one .json and one .txt in out" }
$r = Get-Content $json.FullName -Raw | ConvertFrom-Json
Get-Content $txt.FullName
if ($r.schema -ne 1) { throw "schema $($r.schema)" }
if ($r.run.host -ne $env:COMPUTERNAME) { throw "host $($r.run.host) is not $env:COMPUTERNAME" }
if ($r.run.elevated -ne $true) { throw "the runner is elevated; the report says $($r.run.elevated)" }
$sha = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
if ($r.run.tool_sha256 -ne $sha) { throw "tool_sha256 $($r.run.tool_sha256) is not $sha" }
if ($r.run.user_sid -notlike 'S-1-5-*') { throw "user_sid $($r.run.user_sid)" }
$build = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
$system = $r.sections | Where-Object name -eq 'system'
$os = $system.records | Where-Object type -eq 'OS'
if ($os.build -ne $build) { throw "build $($os.build) is not $build" }
if ($system.status -ne 'ran' -or $system.errors.Count -ne 0) { throw "system section: $($system | ConvertTo-Json -Depth 5)" }

# identity, against what PowerShell and secedit say about the same machine.
$id = $r.sections | Where-Object name -eq 'identity'
if ($id.status -ne 'ran' -or $id.errors.Count -ne 0) { throw "identity section: $($id.status) $($id.errors -join ' | ')" }
function Same($what, $ours, $theirs) {
  $a = @($ours | Sort-Object) -join "`n"; $b = @($theirs | Sort-Object) -join "`n"
  if ($a -cne $b) { throw "$what differ.`nHuntFacts:`n$a`nWindows:`n$b" }
  "$what agree ($(@($ours).Count))"
}
$acc = $id.records | Where-Object type -eq 'ACCOUNT'
Same 'accounts (name, SID, enabled, password required)' ($acc | ForEach-Object { "$($_.name) $($_.sid) $($_.enabled) $($_.password_required)" }) (Get-LocalUser | ForEach-Object { "$($_.Name) $($_.SID.Value) $($_.Enabled) $($_.PasswordRequired)" })
Same 'groups (name, SID)' ($id.records | Where-Object type -eq 'GROUP' | ForEach-Object { "$($_.name) $($_.sid)" }) (Get-LocalGroup | ForEach-Object { "$($_.Name) $($_.SID.Value)" })
$mem = $id.records | Where-Object type -eq 'MEMBER'
foreach ($g in 'S-1-5-32-544', 'S-1-5-32-545', 'S-1-5-32-555') {
  Same "members of $g" ($mem | Where-Object group_sid -eq $g | ForEach-Object sid) (Get-LocalGroupMember -SID $g | ForEach-Object { $_.SID.Value })
}
secedit /export /cfg "$env:TEMP\hf-policy.inf" /quiet
$inf = Get-Content "$env:TEMP\hf-policy.inf"
function Setting($name) { ($inf | Where-Object { $_ -match "^$name\s*=" }) -replace '^[^=]*=\s*', '' }
$rights = $id.records | Where-Object type -eq 'RIGHT'
if (@($rights).Count -lt 40) { throw "expected a RIGHT line for every user right, got $(@($rights).Count)" }
# The other way round: no right that secedit knows is missing from the report.
$known = $rights | ForEach-Object name
$inf | Where-Object { $_ -match '^(Se\w+)\s*=' } | ForEach-Object { if ($known -notcontains $Matches[1]) { throw "secedit lists $($Matches[1]), the report does not" } }
# Where the account comes from and whether its password has a time, as Get-LocalUser has them.
Same 'accounts (source, password ever set)' ($acc | ForEach-Object { "$($_.name) $($_.source) $($null -ne $_.password_age_days)" }) (Get-LocalUser | ForEach-Object { "$($_.Name) $(if ($_.PrincipalSource -eq 'Local') { 'local' } else { $_.PrincipalSource }) $($null -ne $_.PasswordLastSet)" })
foreach ($right in $rights) {
  $theirs = @(Setting $right.name) -split ',' | Where-Object { $_ } | ForEach-Object {
    $x = $_.Trim()
    if ($x.StartsWith('*')) { $x.Substring(1) } else { ([Security.Principal.NTAccount]$x).Translate([Security.Principal.SecurityIdentifier]).Value }
  }
  Same "holders of $($right.name)" $right.holder_sids $theirs
}
$pol = $id.records | Where-Object type -eq 'POLICY'
$maxAge = [int](Setting 'MaximumPasswordAge'); if ($maxAge -lt 0) { $maxAge = $null }
Same 'policy (min length, history, lockout threshold, max age)' @("$($pol.min_password_length) $($pol.password_history) $($pol.lockout_threshold) $($pol.max_password_age_days)") @("$([int](Setting 'MinimumPasswordLength')) $([int](Setting 'PasswordHistorySize')) $([int](Setting 'LockoutBadCount')) $maxAge")
$cs = Get-CimInstance Win32_ComputerSystem
$join = $id.records | Where-Object type -eq 'JOIN'
if ($cs.PartOfDomain -or $join.state -ne 'workgroup' -or $join.workgroup -ne $cs.Workgroup) { throw "join: $($join | ConvertTo-Json) against PartOfDomain=$($cs.PartOfDomain) Workgroup=$($cs.Workgroup)" }
if ($join.machine_sid -ne ((Get-LocalUser | Select-Object -First 1).SID.AccountDomainSid.Value)) { throw "machine SID $($join.machine_sid)" }
Same 'profiles' ($id.records | Where-Object type -eq 'PROFILE' | ForEach-Object sid) (Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special } | ForEach-Object SID)
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if (-not ($id.records | Where-Object { $_.type -eq 'LOGON' -and $_.sid -eq $me })) { throw "no LOGON line for the user running this ($me)" }
if (-not ($id.records | Where-Object type -eq 'DESKTOP')) { throw "no DESKTOP lines" }
# defences, against what Defender's own cmdlets say.
$def = $r.sections | Where-Object name -eq 'defences'
if ($def.status -ne 'ran' -or $def.errors.Count -ne 0) { throw "defences section: $($def.status) $($def.errors -join ' | ')" }
$d = $def.records | Where-Object type -eq 'DEFENDER'
$s = Get-MpComputerStatus
$p = Get-MpPreference
"Defender per Windows: realtime=$($s.RealTimeProtectionEnabled) tamper=$($s.IsTamperProtected) mode=$($s.AMRunningMode) service=$($s.AMServiceEnabled) signature=$($s.AntivirusSignatureVersion) age=$($s.AntivirusSignatureAge) updated=$($s.AntivirusSignatureLastUpdated) engine=$($s.AMEngineVersion)"
"Defender per HuntFacts: $($d | ConvertTo-Json -Compress)"
Same 'Defender state (real-time, tamper, signature version, engine)' @("$($d.realtime) $($d.tamper) $($d.signature_version) $($d.engine_version)") @("$($s.RealTimeProtectionEnabled) $($s.IsTamperProtected) $($s.AntivirusSignatureVersion) $($s.AMEngineVersion)")
# Passive mode is reported as found, not judged: these lines are here to learn what the values mean.
"passive mode: Defender says '$($s.AMRunningMode)'; registry PassiveMode=$($d.passive_mode_value), ForceDefenderPassiveMode policy=$($d.force_passive_policy)"
if ([math]::Abs([int]$d.signature_age_days - [int]$s.AntivirusSignatureAge) -gt 1) { throw "signature age $($d.signature_age_days) against $($s.AntivirusSignatureAge)" }
Same 'Defender switches (real-time, behaviour, download scan, script scan)' @("$($d.realtime_monitoring_off) $($d.behavior_monitoring_off) $($d.download_scan_off) $($d.script_scan_off)") @("$($p.DisableRealtimeMonitoring) $($p.DisableBehaviorMonitoring) $($p.DisableIOAVProtection) $($p.DisableScriptScanning)")
Same 'Defender settings (network protection, PUA, controlled folders)' @("$([int]$d.network_protection) $([int]$d.pua) $([int]$d.controlled_folders)") @("$([int]$p.EnableNetworkProtection) $([int]$p.PUAProtection) $([int]$p.EnableControlledFolderAccess)")
if ($null -ne $d.cloud -and $d.cloud -ne [int]$p.MAPSReporting) { throw "cloud $($d.cloud) against MAPSReporting $($p.MAPSReporting)" }
"cloud: HuntFacts $($d.cloud), MAPSReporting $($p.MAPSReporting); sample submission: HuntFacts $($d.sample_submission), SubmitSamplesConsent $($p.SubmitSamplesConsent)"
$exc = $def.records | Where-Object type -eq 'EXCLUSION'
# Every list both ways: what Defender reports is in the report, and what the report has
# from Defender's own key Defender reports. (A policy entry reaches Defender only when policy is next applied.)
foreach ($list in @(@('path', $p.ExclusionPath), @('extension', $p.ExclusionExtension), @('process', $p.ExclusionProcess), @('ip', $p.ExclusionIpAddress), @('asr', $p.AttackSurfaceReductionOnlyExclusions), @('cfa-app', $p.ControlledFolderAccessAllowedApplications))) {
  $kind = $list[0]
  $theirs = @($list[1] | Where-Object { $_ } | ForEach-Object { "$_".TrimStart('.') })
  $ours = @($exc | Where-Object kind -eq $kind)
  foreach ($t in $theirs) { if (@($ours | ForEach-Object { $_.value.TrimStart('.') }) -notcontains $t) { throw "Defender has $kind exclusion '$t', the report does not" } }
  foreach ($o in ($ours | Where-Object source -eq 'local')) { if ($theirs -notcontains $o.value.TrimStart('.')) { throw "the report has $kind exclusion '$($o.value)', Defender does not report it" } }
  "$kind exclusions agree (Defender $($theirs.Count), report $($ours.Count))"
}
if (@($exc | Where-Object kind -eq 'path').Count -lt 3) { throw 'expected the planted path exclusions' }
$rules = @(); for ($i = 0; $i -lt @($p.AttackSurfaceReductionRules_Ids).Count; $i++) { $rules += "$(@($p.AttackSurfaceReductionRules_Ids)[$i].ToLower()) $(@($p.AttackSurfaceReductionRules_Actions)[$i])" }
Same 'attack surface reduction rules' ($def.records | Where-Object type -eq 'ASR' | ForEach-Object { "$($_.rule) $($_.action_raw)" }) $rules
$acts = @(); for ($i = 0; $i -lt @($p.ThreatIDDefaultAction_Ids).Count; $i++) { $acts += "$(@($p.ThreatIDDefaultAction_Ids)[$i]) $(@($p.ThreatIDDefaultAction_Actions)[$i])" }
Same 'threat default actions' ($def.records | Where-Object type -eq 'THREAT_ACTION' | ForEach-Object { "$($_.threat) $($_.action_raw)" }) $acts
$agent = $def.records | Where-Object { $_.type -eq 'AGENT' -and $_.service -eq 'WinDefend' }
$svc = Get-Service WinDefend
if ($agent.state -ne "$($svc.Status)".ToLower()) { throw "WinDefend is $($svc.Status), the report says $($agent.state)" }

$ids = $r.findings | ForEach-Object id
foreach ($want in 'HF-ID-NO-PASSWORD-REQUIRED', 'HF-ID-ADMIN-PASSWORD-NEVER-EXPIRES', 'HF-ID-REMOTE-GROUP-BROAD', 'HF-ID-RIGHT-UNEXPECTED', 'HF-ID-RIGHT-GIVEN-BY-HAND', 'HF-DEF-EXCLUSIONS', 'HF-DEF-EXCLUSION-RISKY', 'HF-DEF-THREAT-ALLOWED') {
  if ($ids -notcontains $want) { throw "finding $want is missing; found: $($ids -join ', ')" }
}
# Only the planted account holds a right it should not: a stock Windows must not raise this finding.
$odd = @($r.findings | Where-Object id -eq 'HF-ID-RIGHT-UNEXPECTED')
if ($odd.Count -ne 1 -or $odd[0].evidence -notmatch '^SeDebugPrivilege: .*\\hf_nopw ') { throw "unexpected-right findings: $($odd | ForEach-Object evidence)" }
$shared = $r.findings | Where-Object id -eq 'HF-ID-NO-PASSWORD-REQUIRED'
if ($shared.security_posture_id -ne 'accounts_no_password_required' -or $shared.severity -ne 'Medium') { throw "shared finding: $($shared | ConvertTo-Json)" }
# An elevated run leaves reports only administrators and SYSTEM can open.
if ($r.run.output_protection -ne 'administrators and SYSTEM only') { throw "output_protection: $($r.run.output_protection)" }
foreach ($f in $json, $txt) {
  $acl = Get-Acl $f.FullName
  $who = ($acl.Access | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique) -join ', '
  if (-not $acl.AreAccessRulesProtected -or $who -ne 'BUILTIN\Administrators, NT AUTHORITY\SYSTEM') { throw "$($f.Name) is open to: $who (protected: $($acl.AreAccessRulesProtected))" }
}
# The probes, against the planted fixtures.
$fx = "$Fixtures"
$p = & $exe probe sig "$fx\renamed.exe" "$fx\tampered.dll" $exe
$p
if ($p[0] -notmatch "^SIG\t.*renamed\.exe\t(catalog|embedded)\tMicrosoft") { throw "renamed.exe: $($p[0])" }
if ($p[1] -notmatch "^SIG\t.*tampered\.dll\t(untrusted|unsigned)\t") { throw "tampered.dll: $($p[1])" }
if ($p[2] -notmatch "^SIG\t.*HuntFacts\.exe\tunsigned\t-\t0x800b0100$") { throw "own exe: $($p[2])" }
$p = & $exe probe acl "$fx\open" "$env:SystemRoot\System32"
$p
if (-not ($p -match "^WRITER\t.*\\open\t.*\(S-1-5-32-545\)\t.*write")) { throw "open: Users not reported as a writer" }
if (-not ($p -match "^ACL\t.*System32\t.*\twriters=0$")) { throw "System32 should have no writers below administrator level" }
$p = & $exe probe hash $exe
if ($p -ne "HASH`t$exe`t$sha") { throw "probe hash: $p" }
& $exe probe sig "$fx\no-such-file.exe"
if ($LASTEXITCODE -ne 1) { throw "a probe of a missing file should exit 1, got $LASTEXITCODE" }
# --json prints the same document on stdout.
$j = (& $exe --quick --json --out out2) -join "`n" | ConvertFrom-Json
if ($j.run.host -ne $r.run.host) { throw "--json output does not parse to the same host" }
# The runner ends the step with the last program's exit code, and that run had findings.
exit 0
