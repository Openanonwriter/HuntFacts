# Plants misconfigurations for HuntFacts' tests to find. IT CHANGES THE MACHINE: it writes a key
# under HKLM\SOFTWARE (both registry views), loosens permissions on files it creates, and WEAKENS
# ITS VIRUS PROTECTION (Defender exclusions, an allowed threat) AND THE MACHINE'S ACCOUNTS: it adds an account that needs no password, adds an administrator, lets
# every signed-in user into Remote Desktop Users and gives a plain account the debug and remote shutdown rights. Run it
# only on a throw-away test machine, elevated, before `cargo test` there. GitHub no longer runs it.
#   .github\fixtures.ps1 -Dir C:\hf-fixtures
param([Parameter(Mandatory)][string]$Dir)
$ErrorActionPreference = 'Stop'
function Run { & $args[0] @($args | Select-Object -Skip 1) | Out-Null; if ($LASTEXITCODE -ne 0) { throw "$($args -join ' ') failed with $LASTEXITCODE" } }

New-Item -ItemType Directory -Force "$Dir\open", "$Dir\closed", "$Dir\tree\real" | Out-Null

# Permissions: a folder Users may modify, a file Everyone fully controls, a folder for admins only.
Run icacls "$Dir\open" /grant '*S-1-5-32-545:(OI)(CI)M'
Set-Content "$Dir\everyone.txt" 'x'
Run icacls "$Dir\everyone.txt" /grant '*S-1-1-0:F'
Run icacls "$Dir\closed" /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'

# Signatures: a Windows program under another name, and a signed Windows file with one byte changed.
Copy-Item "$env:SystemRoot\System32\cmd.exe" "$Dir\renamed.exe"
$bytes = [IO.File]::ReadAllBytes("$env:SystemRoot\System32\kernel32.dll")
$at = [int]($bytes.Length / 2)
$bytes[$at] = $bytes[$at] -bxor 0xFF
[IO.File]::WriteAllBytes("$Dir\tampered.dll", $bytes)

# A junction back into the same tree: a walker that followed it would see inside.txt twice.
Set-Content "$Dir\tree\real\inside.txt" 'x'
Run cmd /c mklink /J "$Dir\tree\junction" "$Dir\tree\real"

# Registry: one value of each type in the 64-bit view, and a different key of the same name in the 32-bit view.
$k = 'HKLM\SOFTWARE\HuntFactsFixture'
Run reg add $k /f /reg:64 /v Text /t REG_SZ /d 'plain text'
Run reg add $k /f /reg:64 /v Expand /t REG_EXPAND_SZ /d '%SystemRoot%\x'
Run reg add $k /f /reg:64 /v Multi /t REG_MULTI_SZ /d 'one\0two'
Run reg add $k /f /reg:64 /v Dword /t REG_DWORD /d 0xDEADBEEF
Run reg add $k /f /reg:64 /v Qword /t REG_QWORD /d 0x0123456789ABCDEF
Run reg add $k /f /reg:64 /v Binary /t REG_BINARY /d 010203FF
Run reg add $k /f /reg:64 /v View /t REG_SZ /d 64
Run reg add $k /f /reg:64 /v Long /t REG_SZ /d ('L' * 5000)
foreach ($sub in 'Gamma', 'Alpha', 'beta') { Run reg add "$k\$sub" /f /reg:64 }
Run reg add $k /f /reg:32 /v View /t REG_SZ /d 32
# Defences: Defender exclusions (one folder Users can write to, one closed; a script file type; a
# script host by name), an attack surface reduction rule in audit mode with an exclusion, a threat
# set to "allow", and one exclusion set the way Group Policy sets it.
New-Item -ItemType Directory -Force "$Dir\excluded-open", "$Dir\excluded-closed" | Out-Null
Run icacls "$Dir\excluded-open" /grant '*S-1-5-32-545:(OI)(CI)M'
Run icacls "$Dir\excluded-closed" /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
Run reg add 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths' /f /v 'C:\hf-policy-excluded' /t REG_SZ /d 0
try {
  Add-MpPreference -ExclusionPath "$Dir\excluded-open", "$Dir\excluded-closed" -ExclusionExtension 'hfx', 'ps1' -ExclusionProcess 'hf-fixture.exe', 'powershell.exe' -ErrorAction Stop
  Add-MpPreference -AttackSurfaceReductionRules_Ids 'd4f940ab-401b-4efc-aadc-ad5f3c50688a' -AttackSurfaceReductionRules_Actions AuditMode -ErrorAction Stop
  Add-MpPreference -AttackSurfaceReductionOnlyExclusions "$Dir\excluded-open\asr.exe" -ErrorAction Stop
  Add-MpPreference -ThreatIDDefaultAction_Ids 2147519003 -ThreatIDDefaultAction_Actions Allow -ErrorAction Stop
  Set-Content "$Dir\defender.ok" 'x'
  'Defender fixtures planted'
} catch { "DEFENDER FIXTURES NOT PLANTED: $_" }

# Identity: an account that needs no password, an administrator whose password never expires,
# every authenticated user allowed in over Remote Desktop, and the debug right given to a plain account.
if (-not (Get-LocalUser hf_nopw -ErrorAction SilentlyContinue)) { New-LocalUser -Name hf_nopw -NoPassword -Description 'HuntFacts fixture' | Out-Null }
Run net user hf_nopw /passwordreq:no
if (-not (Get-LocalUser hf_admin -ErrorAction SilentlyContinue)) {
  # A random password nobody is told: the account is only there to be listed.
  $pw = ConvertTo-SecureString ("$([guid]::NewGuid())$([guid]::NewGuid())aA1!") -AsPlainText -Force
  New-LocalUser -Name hf_admin -Password $pw -PasswordNeverExpires -Description 'HuntFacts fixture' | Out-Null
  Add-LocalGroupMember -SID 'S-1-5-32-544' -Member hf_admin
}
# New-LocalUser leaves "password not required" set even on an account it gives a password (seen on
# Server 2025), so the flag is set here both ways for the tests to tell apart.
Run net user hf_admin /passwordreq:yes
if (-not (Get-LocalGroupMember -SID 'S-1-5-32-555' | Where-Object { $_.SID.Value -eq 'S-1-5-11' })) { Add-LocalGroupMember -SID 'S-1-5-32-555' -Member 'S-1-5-11' }
$sid = (Get-LocalUser hf_nopw).SID.Value
Set-Content "$Dir\rights.inf" -Encoding Unicode -Value @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[Privilege Rights]
SeDebugPrivilege = *S-1-5-32-544,*$sid
SeRemoteShutdownPrivilege = *S-1-5-32-544,*$sid
"@
secedit /configure /db "$Dir\rights.sdb" /cfg "$Dir\rights.inf" /areas USER_RIGHTS /quiet
"secedit /configure exit code $LASTEXITCODE (the tests check the right itself)"
$global:LASTEXITCODE = 0
"fixtures planted in $Dir"
