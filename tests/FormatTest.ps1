#requires -Version 5.1
<#
    Verifies that asking for a structured format without -o renders the report
    on stdout, and that -o still writes a file.
#>
[CmdletBinding()]
param([string]$ScriptPath = 'C:\Users\jeff\Yawpec.ps1')

$fail = 0
function Mark($name, $ok, $info) {
    if ($ok) { Write-Host ("MARK PASS {0} :: {1}" -f $name, $info) }
    else { Write-Host ("MARK FAIL {0} :: {1}" -f $name, $info); $script:fail++ }
}

$ps = (Get-Command powershell.exe).Source
$tmp = Join-Path $env:TEMP ('yawpec-fmt-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null

try {
    $sel = 'Get-YWContext,Get-YWSystemInfo'

    # 1. JSON on stdout
    $raw = & $ps -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -Check $sel -f JSON 2>$null
    $text = ($raw | Out-String).Trim()
    $ok = $text.StartsWith('[') -and $text.EndsWith(']')
    $n = 0
    if ($ok) { try { $j = $text | ConvertFrom-Json; $n = @($j).Count } catch { $ok = $false } }
    Mark 'stdout-JSON' ($ok -and $n -ge 2) ("len={0} objects={1} first={2}" -f $text.Length, $n, $text.Substring(0, [Math]::Min(12, $text.Length)))

    # 2. CSV on stdout
    $raw = & $ps -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -Check $sel -f CSV 2>$null
    $lines = @($raw | Where-Object { $_ -ne '' })
    $ok = $lines.Count -ge 2 -and $lines[0].StartsWith('"Timestamp"')
    Mark 'stdout-CSV' $ok ("lines={0} header={1}" -f $lines.Count, $(if ($lines.Count) { $lines[0] } else { '' }))

    # 3. HTML on stdout
    $raw = & $ps -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -Check $sel -f HTML 2>$null
    $text = ($raw | Out-String)
    $ok = $text -match '<!DOCTYPE html>' -and $text -match '</html>'
    Mark 'stdout-HTML' $ok ("len={0}" -f $text.Length)

    # 4. TXT on stdout
    $raw = & $ps -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -Check $sel -f TXT 2>$null
    $text = ($raw | Out-String)
    Mark 'stdout-TXT' ($text -match 'Yawpec v' -and $text -match 'Enumeration only') ("len={0}" -f $text.Length)

    # 5. -o still writes a file (and nothing but the notice on stdout)
    $np = Join-Path $tmp 'out.json'
    $raw = & $ps -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -Check $sel -f JSON -o $np 2>$null
    $ok = (Test-Path -LiteralPath $np)
    $n = 0
    if ($ok) { $j = (Get-Content -LiteralPath $np -Raw) | ConvertFrom-Json; $n = @($j).Count }
    Mark 'file-JSON' ($ok -and $n -ge 2) ("bytes={0} objects={1}" -f $(if ($ok) { (Get-Item $np).Length } else { 0 }), $n)

    # 6. individual check dot-sourced
    . $ScriptPath
    $raw = Get-YWContext -f JSON
    $text = ($raw | Out-String).Trim()
    $ok = $text.StartsWith('[')
    $n = 0
    if ($ok) { try { $j = $text | ConvertFrom-Json; $n = @($j).Count } catch { $ok = $false } }
    Mark 'check-JSON' ($ok -and $n -ge 1) ("objects={0}" -f $n)
}
finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

if ($fail -eq 0) { Write-Host 'FORMAT-TEST: all checks passed.'; exit 0 }
else { Write-Host ("FORMAT-TEST: {0} check(s) failed." -f $fail); exit 1 }
