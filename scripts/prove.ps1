<#
.SYNOPSIS
Proves HuntFacts' tests on this machine: every test has to pass in a pass where it can fail.

.DESCRIPTION
A test that needs administrator proves nothing when run without it, and a test of what happens
without administrator proves nothing when run with it. So the tests run twice:

  1. as the user who started this script (not elevated): everything except the tests that
     need administrator;
  2. as administrator (one UAC prompt): the tests that need administrator, and every other
     test again, except the ones that prove what happens WITHOUT administrator.

Then the two results are put together. The script fails (exit 1) when a test failed in either
pass, or when a test passed in neither. Tests against planted misconfigurations (planted_...)
need a throw-away test machine (.github\fixtures.ps1 changes the machine); they are listed as
NOT PROVED HERE and do not fail the script, but they are never counted as passed.

It reads the machine and builds the project. It changes nothing else: no setting, no account.

.PARAMETER SkipDrivers
Leave the driver tests out of both passes (they load nothing, but read every driver file).

.PARAMETER Stage
all (default), or one part: user, admin (must already be elevated), report.

.PARAMETER Out
Where the results go. Default: target\proof.

.EXAMPLE
powershell -File scripts\prove.ps1 -SkipDrivers
#>
param(
    [switch]$SkipDrivers,
    [ValidateSet('all', 'user', 'admin', 'report')][string]$Stage = 'all',
    [string]$Out
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $Out) { $Out = Join-Path $root 'target\proof' }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path -LiteralPath $Out).Path

function Test-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# The test program cargo built, so the elevated pass runs the very same file.
function Get-TestProgram {
    Push-Location $root
    try {
        $ErrorActionPreference = 'Continue'
        $lines = & cargo test --lib --no-run 2>&1 | ForEach-Object { "$_" }
        $ErrorActionPreference = 'Stop'
        if ($LASTEXITCODE -ne 0) { throw "the tests did not build:`n$($lines -join "`n")" }
    } finally { Pop-Location }
    $m = $lines | Select-String -Pattern 'Executable unittests src\\lib\.rs \((.+\.exe)\)' | Select-Object -First 1
    if (-not $m) { throw "could not find the test program in cargo's output" }
    Join-Path $root $m.Matches[0].Groups[1].Value
}

function Invoke-Pass([string]$name, [string]$program, [string[]]$arguments) {
    $log = Join-Path $Out "tests-$name.txt"
    $ErrorActionPreference = 'Continue'
    & $program @arguments 2>&1 | ForEach-Object { "$_" } | Set-Content -LiteralPath $log -Encoding utf8
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    Set-Content -LiteralPath (Join-Path $Out "tests-$name.exit") -Value $code -Encoding ascii
    $code
}

function Read-Pass([string]$name) {
    $log = Join-Path $Out "tests-$name.txt"
    $result = @{}
    if (Test-Path -LiteralPath $log) {
        foreach ($line in Get-Content -LiteralPath $log) {
            if ($line -match '^test (\S+) \.\.\. (ok|FAILED|ignored)') { $result[$Matches[1]] = $Matches[2] }
        }
    }
    $result
}

$skip = @()
if ($SkipDrivers) { $skip += @('--skip', 'win::drivers') }

if ($Stage -in 'all', 'user') {
    if (Test-Elevated) { throw 'Start this from a normal (not elevated) prompt: the first pass proves what the tool does without administrator.' }
    $program = Get-TestProgram
    Set-Content -LiteralPath (Join-Path $Out 'program.txt') -Value $program -Encoding utf8
    & $program --list --format terse 2>$null | Where-Object { $_ -match ': test$' } | ForEach-Object { $_ -replace ': test$', '' } | Set-Content -LiteralPath (Join-Path $Out 'all-tests.txt') -Encoding utf8
    Write-Host "Pass 1 of 2: as $env:USERNAME, not elevated ..."
    $code = Invoke-Pass 'user' $program (@('--test-threads=1') + $skip)
    Write-Host "  finished, exit code $code"
}

if ($Stage -eq 'admin') {
    if (-not (Test-Elevated)) { throw 'The admin stage must be started elevated.' }
    $program = (Get-Content -LiteralPath (Join-Path $Out 'program.txt') -TotalCount 1).Trim()
    # Everything, the ignored ones included, except what proves the not-elevated case and what needs planted fixtures.
    $code = Invoke-Pass 'admin' $program (@('--include-ignored', '--test-threads=1', '--skip', '_as_user', '--skip', 'planted_') + $skip)
    Set-Content -LiteralPath (Join-Path $Out 'admin-done.txt') -Value (Get-Date).ToUniversalTime().ToString('u') -Encoding ascii
    exit $code
}

if ($Stage -eq 'all') {
    Write-Host 'Pass 2 of 2: as administrator (answer the UAC prompt) ...'
    Remove-Item -LiteralPath (Join-Path $Out 'admin-done.txt') -ErrorAction SilentlyContinue
    # The test program itself is started elevated, through cmd only to keep its output. No script
    # runs elevated and no policy is touched.
    $log = Join-Path $Out 'tests-admin.txt'
    $done = Join-Path $Out 'admin-done.txt'
    $testArgs = (@('--include-ignored', '--test-threads=1', '--skip', '_as_user', '--skip', 'planted_') + $skip) -join ' '
    $command = "/c `"`"$program`" $testArgs > `"$log`" 2>&1 & echo done > `"$done`"`""
    try {
        Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList $command -WorkingDirectory $root -Verb RunAs -WindowStyle Hidden -Wait
    } catch {
        Write-Host "  the administrator pass did not start: $($_.Exception.Message)"
    }
    Write-Host '  finished'
}

if ($Stage -in 'all', 'report') {
    $all = @(Get-Content -LiteralPath (Join-Path $Out 'all-tests.txt') | Where-Object { $_ })
    $user = Read-Pass 'user'
    $admin = Read-Pass 'admin'
    $adminRan = Test-Path -LiteralPath (Join-Path $Out 'admin-done.txt')
    # A pass counts only for the test program as it is now. If the tests were rebuilt after a
    # pass ran, what that pass showed is about an older build and proves nothing about this one.
    $programPath = (Get-Content -LiteralPath (Join-Path $Out 'program.txt') -TotalCount 1).Trim()
    $built = (Get-Item -LiteralPath $programPath).LastWriteTimeUtc
    $stale = @()
    foreach ($pass in 'user', 'admin') {
        $log = Join-Path $Out "tests-$pass.txt"
        if ((Test-Path -LiteralPath $log) -and (Get-Item -LiteralPath $log).LastWriteTimeUtc -lt $built) { $stale += $pass }
    }
    if ($stale -contains 'user') { $user = @{} }
    if ($stale -contains 'admin') { $admin = @{}; $adminRan = $false }
    $failed = @(); $unproved = @(); $fixtures = @(); $left = @()
    $counts = @{ both = 0; user = 0; admin = 0 }
    foreach ($t in $all) {
        $u = $user[$t]; $a = $admin[$t]
        if ($u -eq 'FAILED' -or $a -eq 'FAILED') { $failed += "$t (as user: $u; as administrator: $a)"; continue }
        if ($u -eq 'ok' -and $a -eq 'ok') { $counts.both++ }
        elseif ($u -eq 'ok') { $counts.user++ }
        elseif ($a -eq 'ok') { $counts.admin++ }
        elseif ($t -match '(^|::)planted_') { $fixtures += $t }
        elseif ($SkipDrivers -and $t -match 'win::drivers') { $left += $t }
        else { $unproved += $t }
    }
    $lines = @()
    $lines += "HuntFacts test proof, $((Get-Date).ToUniversalTime().ToString('u')), on $env:COMPUTERNAME"
    $lines += "Test program: $((Get-Content -LiteralPath (Join-Path $Out 'program.txt') -TotalCount 1).Trim())"
    $lines += "$($all.Count) tests in all."
    $lines += "  passed as a normal user AND as administrator: $($counts.both)"
    $lines += "  passed as a normal user only (they prove what happens without administrator): $($counts.user)"
    $lines += "  passed as administrator only (they need it): $($counts.admin)"
    foreach ($pass in $stale) { $lines += "  THE PASS AS $(if ($pass -eq 'admin') { 'ADMINISTRATOR' } else { 'A NORMAL USER' }) IS FROM AN OLDER BUILD OF THE TESTS: it is not counted. Run that pass again." }
    if (-not $adminRan -and $stale -notcontains 'admin') { $lines += '  THE ADMINISTRATOR PASS DID NOT RUN (the UAC prompt was declined, or it was stopped).' }
    if ($left.Count) { $lines += "LEFT OUT on request (-SkipDrivers), not proved in this run: $($left.Count)"; $lines += $left | ForEach-Object { "  $_" } }
    if ($fixtures.Count) { $lines += "NOT PROVED HERE, they need a throw-away machine with planted misconfigurations (.github\fixtures.ps1): $($fixtures.Count)"; $lines += $fixtures | ForEach-Object { "  $_" } }
    if ($unproved.Count) { $lines += "PASSED IN NEITHER PASS: $($unproved.Count)"; $lines += $unproved | ForEach-Object { "  $_" } }
    if ($failed.Count) { $lines += "FAILED: $($failed.Count)"; $lines += $failed | ForEach-Object { "  $_" } }
    $ok = ($failed.Count -eq 0 -and $unproved.Count -eq 0 -and $adminRan)
    $lines += $(if ($ok) { 'RESULT: every test that can be proved on this machine passed in a pass where it could fail.' } else { 'RESULT: NOT PROVED. See above.' })
    $lines | Set-Content -LiteralPath (Join-Path $Out 'proof.txt') -Encoding utf8
    $lines | ForEach-Object { Write-Host $_ }
    if (-not $ok) { exit 1 }
}

exit 0
