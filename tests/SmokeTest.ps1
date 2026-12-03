<#
.SYNOPSIS
    Self-test for Yawpec.ps1: runs each CLI mode and prints PASS/FAIL lines.

.DESCRIPTION
    Read-only. Every test only enumerates and writes scratch files to $env:TEMP.
    Run it on any Windows host where you want to confirm that the script still
    behaves after an edit:

        powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\SmokeTest.ps1

    Exit code is 0 when every check passed, 1 otherwise.
#>
[CmdletBinding()]
param(
    [string]$ScriptPath
)

$ErrorActionPreference = 'Continue'
if (-not $ScriptPath) {
    # $PSScriptRoot is not always populated while a param default is evaluated.
    $selfDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    $ScriptPath = Join-Path (Split-Path -Parent $selfDir) 'Yawpec.ps1'
}
$script = (Resolve-Path -LiteralPath $ScriptPath).Path
$scratch = Join-Path $env:TEMP ('yawpec-smoke-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $scratch -Force | Out-Null

$failures = 0
function Mark($name, $ok, $info) {
    $tag = if ($ok) { 'PASS' } else { 'FAIL' }
    if (-not $ok) { $script:failures++ }
    Write-Host ('MARK {0} {1} :: {2}' -f $tag, $name, $info)
}
function RunYawpec {
    param([string[]]$ArgList)
    $all = @('powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script) + $ArgList
    return @(& $all[0] $all[1..($all.Count - 1)] 2>&1)
}

try {
    Write-Host ("Testing {0}" -f $script)

    # 1. catalog
    $lc = RunYawpec @('-ListChecks')
    $last = ($lc | Select-Object -Last 1)
    Mark 'listchecks' ($lc.Count -gt 20 -and $last -match 'checks in \d+ categories') ("{0} lines, last: {1}" -f $lc.Count, $last)

    # 2. -Categories applies to an explicit -Check list
    $cat = (RunYawpec @('-Check', 'Get-YWContext,Get-YWSystemInfo', '-Categories', 'Context')) -join "`n"
    Mark 'categories' ($cat -match '>>> Get-YWContext' -and $cat -notmatch '>>> Get-YWSystemInfo') ("{0} chars" -f $cat.Length)

    # 3. -Exclude applies to an explicit -Check list
    $ex = (RunYawpec @('-Check', 'Get-YWContext,Get-YWSystemInfo', '-Exclude', 'Get-YWSystemInfo')) -join "`n"
    Mark 'exclude' ($ex -match '>>> Get-YWContext' -and $ex -match 'Selected checks: 1' -and $ex -notmatch '>>> Get-YWSystemInfo') ("{0} chars" -f $ex.Length)

    # 4. single check to stdout
    $t = RunYawpec @('-Check', 'Get-YWContext')
    Mark 'single-console' ($t.Count -ge 2) (($t | Select-Object -First 1))

    # 5. report writers
    foreach ($f in @('HTML', 'JSON', 'TXT', 'CSV')) {
        $p = Join-Path $scratch ('report.' + $f.ToLower())
        $null = RunYawpec @('-Check', 'Get-YWContext,Get-YWTokenPrivileges', '-f', $f, '-o', $p)
        $len = 0
        if (Test-Path $p) { $len = (Get-Item $p).Length }
        Mark ('format-' + $f) ($len -gt 400) ("{0} bytes" -f $len)
    }

    # 6. dot-source compatibility
    $dsScript = Join-Path $scratch 'dot-source.ps1'
    $body = @"
. '$script' *> `$null
`$n = @(Get-Command -CommandType Function | Where-Object { `$_.Name -like 'Get-YW*' }).Count
`$a = Test-YWIsAdmin
`$s = Test-YWIsCurrentUserPrincipal -Name `$env:USERNAME
`$y = Test-YWIsCurrentUserPrincipal -Name 'NT AUTHORITY\SYSTEM'
"DOTSRC functions=`$n admin=`$a self=`$s system=`$y"
"@
    Set-Content -LiteralPath $dsScript -Value $body -Encoding ASCII
    $dsl = ((& powershell -NoProfile -ExecutionPolicy Bypass -File $dsScript 2>&1) -join ' ')
    Mark 'dot-source' ($dsl -match 'functions=(\d+)' -and [int]$Matches[1] -gt 50 -and $dsl -match 'self=True' -and $dsl -match 'system=False') $dsl

    # 7. no stderr noise
    $errFile = Join-Path $scratch 'stderr.txt'
    $null = & powershell -NoProfile -ExecutionPolicy Bypass -File $script -Check Get-YWContext 2>$errFile
    $e = ''
    if (Test-Path $errFile) { $e = ((Get-Content -LiteralPath $errFile) -join ' ') }
    Mark 'stderr-clean' ([string]::IsNullOrWhiteSpace($e)) ("len={0} :: {1}" -f $e.Length, $e.Substring(0, [Math]::Min(120, $e.Length)))

    # 8. a handful of registry / ACL checks that must never throw
    $group = 'Get-YWIntegrityLevels,Get-YWAppInitDlls,Get-YWImageFileExecutionOptions,Get-YWSspProviders,Get-YWTapiProviders,Get-YWSysmonAndEdr,Get-YWAlternateDataStreams,Get-YWTaskScriptTargets,Get-YWDriverSignatureEnforcement'
    $np = Join-Path $scratch 'group.json'
    $null = RunYawpec @('-Check', $group, '-f', 'JSON', '-o', $np)
    $cnt = 0; $unknown = 0; $len = 0
    if (Test-Path $np) {
        $len = (Get-Item -LiteralPath $np).Length
        # Assign first: piping ConvertFrom-Json straight into @() keeps the whole
        # array as a single object on PowerShell 5.1.
        $j = (Get-Content -LiteralPath $np -Raw) | ConvertFrom-Json
        $items = @($j)
        $cnt = $items.Count
        $unknown = @($items | Where-Object { $_.Status -eq 'Unknown' }).Count
    }
    Mark 'nine-checks' ($cnt -gt 5) ("{0} findings, {1} unknown, {2} bytes" -f $cnt, $unknown, $len)
}
finally {
    Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures -eq 0) {
    Write-Host 'SMOKE-TEST: all checks passed.' -ForegroundColor Green
    exit 0
}
Write-Host ('SMOKE-TEST: {0} check(s) failed.' -f $failures) -ForegroundColor Red
exit 1
