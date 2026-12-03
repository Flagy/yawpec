
# ---------------------------------------------------------------------------
# Region: additional HackTricks local privilege escalation checks
#
# These cover the remaining categories of the HackTricks checklist that are
# not handled by the collectors in the earlier parts: token integrity levels,
# AppInit_DLLs, Image File Execution Options, SSP and TAPI providers, Sysmon /
# AMSI artefacts, alternate data streams, scheduled tasks that launch script
# files and driver signature enforcement state.
#
# Every collector is strictly read-only: registry reads, ACL arithmetic and
# Get-ChildItem. No value is written, no process is started and no payload is
# dropped, which keeps the tool inside the OSCP rules of engagement.
# ---------------------------------------------------------------------------

function Get-YWIntegrityLevels {
    <#
    .SYNOPSIS
        Integrity level of the current token (Low / Medium / High / System).
    .DESCRIPTION
        A Medium integrity token cannot write to High integrity objects; the
        label also shows whether UAC has already elevated the session.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Context' -Name 'Get-YWIntegrityLevels' -Format $Format -Output $Output -Body {
        $r = @()
        $label = ''
        $elevated = $false
        try {
            $groups = @(& whoami.exe /groups 2>$null)
            foreach ($line in $groups) {
                if ($line -match '(?i)(Low|Medium|High|System)\s+Mandatory\s+Level') {
                    $label = $matches[1] + ' integrity'
                    break
                }
            }
        }
        catch { }

        if (-not $label) {
            try {
                $groups = @(& whoami.exe /all 2>$null)
                foreach ($line in $groups) {
                    if ($line -match '(?i)Mandatory Level') {
                        $idx = $line.IndexOf('Mandatory Level')
                        $label = $line.Substring(0, $idx + 15).Trim()
                        $label = ($label -replace '(?i)^.*\\(?=[A-Za-z])', '')
                        break
                    }
                }
            }
            catch { }
        }

        if (-not $label) {
            return (New-YWResult -Category 'Context' -Check 'Get-YWIntegrityLevels' -Status 'Unknown' `
                    -Detail 'The mandatory integrity label could not be read from whoami.exe output.')
        }

        $isAdmin = Test-YWIsAdmin
        $r += New-YWResult -Category 'Context' -Check 'Get-YWIntegrityLevels' -Target 'Current token' -Status 'Info' `
            -Detail ("Token mandatory integrity level: {0}. Elevated administrator token: {1}." -f $label, $isAdmin)

        if ($label -match '(?i)System') {
            $r += New-YWResult -Category 'Context' -Check 'Get-YWIntegrityLevels' -Target 'Impact' -Status 'Info' `
                -Detail 'Already running as SYSTEM: further local privilege escalation is not required (flag collection only).'
        }
        elseif ($label -match '(?i)High') {
            $r += New-YWResult -Category 'Context' -Check 'Get-YWIntegrityLevels' -Target 'Impact' -Status 'Info' `
                -Detail 'High integrity: most privilege escalation paths are about protecting integrity rather than gaining it; look for SYSTEM services and impersonation.'
        }
        elseif ($label -match '(?i)Medium') {
            $r += New-YWResult -Category 'Context' -Check 'Get-YWIntegrityLevels' -Target 'Impact' -Status 'Info' `
                -Detail 'Medium integrity: writable privileged files, service ACLs, autoruns and impersonation privileges are the usual escalation routes. High integrity processes are out of reach.'
        }
        elseif ($label -match '(?i)Low') {
            $r += New-YWResult -Category 'Context' -Check 'Get-YWIntegrityLevels' -Target 'Impact' -Status 'Potentially Vulnerable' -Severity 'Low' `
                -Detail 'Low integrity (sandboxed / AppContainer): write access is restricted to low integrity locations, so most file based vectors do not apply.'
        }
        return $r
    }
}

function Get-YWAppInitDlls {
    <#
    .SYNOPSIS
        AppInit_DLLs registration (loaded into every user32.dll process).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'PATH / DLL' -Name 'Get-YWAppInitDlls' -Format $Format -Output $Output -Body {
        $r = @()
        $keys = @(
            'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows'
        )
        $inspected = 0
        foreach ($key in $keys) {
            if (-not (Test-Path -ErrorAction SilentlyContinue $key)) { continue }
            $inspected++
            $load = Get-YWRegValue $key 'LoadAppInit_DLLs'
            $dlls = Get-YWRegValue $key 'AppInit_DLLs'
            if ($null -eq $load -and -not $dlls) {
                $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWAppInitDlls' -Target $key -Status 'Secure' `
                    -Detail 'No AppInit_DLLs value and no LoadAppInit_DLLs switch: AppInit injection is not configured.'
                continue
            }
            if (-not $dlls) {
                $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWAppInitDlls' -Target $key -Status 'Secure' `
                    -Detail ("LoadAppInit_DLLs={0} but the AppInit_DLLs list is empty." -f $load)
                continue
            }
            foreach ($dll in ($dlls -split '[\s,]+' | Where-Object { $_ })) {
                $path = Resolve-YWPath $dll
                if (-not $path) { $path = $dll }
                $state = 'unknown'
                $status = 'Info'
                $sev = 'Low'
                if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $path) {
                    if (Test-YWPathWritable -Path $path) { $state = 'writable'; $status = 'Vulnerable'; $sev = 'High' }
                    else { $state = 'not writable' }
                }
                else {
                    $parent = Split-Path -Path $path -Parent
                    if ($parent -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $parent) -and (Test-YWPathWritable -Path $parent)) {
                        $state = 'missing, parent directory writable (creatable)'
                        $status = 'Potentially Vulnerable'
                        $sev = 'Medium'
                    }
                    else { $state = 'missing' }
                }
                $detail = ("AppInit_DLLs entry '{0}' (LoadAppInit_DLLs={1}) is {2}. AppInit DLLs are loaded into every process that loads user32.dll, so a writable entry runs in any interactive session." -f $path, $load, $state)
                if ($load -ne 1) { $detail += ' Note: LoadAppInit_DLLs is not 1, so the entry is currently inert.' }
                $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWAppInitDlls' -Target $key -Status $status -Severity $sev -Detail $detail
            }
        }
        if ($inspected -eq 0) {
            $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWAppInitDlls' -Status 'Unknown' `
                -Detail 'Neither the 64-bit nor the 32-bit Windows key could be opened for reading.'
        }
        return $r
    }
}

function Get-YWImageFileExecutionOptions {
    <#
    .SYNOPSIS
        Image File Execution Options debugger / verifier DLL hijack leads.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'PATH / DLL' -Name 'Get-YWImageFileExecutionOptions' -Format $Format -Output $Output -Body {
        $r = @()
        $base = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
        if (-not (Test-Path -ErrorAction SilentlyContinue $base)) {
            return (New-YWResult -Category 'PATH / DLL' -Check 'Get-YWImageFileExecutionOptions' -Status 'Unknown' `
                    -Detail 'The Image File Execution Options key could not be read with the current rights.')
        }
        $entries = 0
        foreach ($sub in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
            $entries++
            $dbg = Get-YWRegValue $sub.PSPath 'Debugger'
            if ($dbg) {
                $path = Resolve-YWPath $dbg
                $status = 'Info'
                $sev = 'Low'
                $note = 'debugger registered'
                if ($path -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $path) -and (Test-YWPathWritable -Path $path)) {
                    $status = 'Vulnerable'; $sev = 'High'; $note = 'debugger binary is writable by this user'
                }
                elseif ($path) {
                    $parent = Split-Path -Path $path -Parent
                    if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $path)) {
                        if ($parent -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $parent) -and (Test-YWPathWritable -Path $parent)) {
                            $status = 'Potentially Vulnerable'; $sev = 'Medium'; $note = 'debugger binary does not exist and its directory is writable'
                        }
                        else { $note = 'debugger binary does not exist (inherited from another host?)' }
                    }
                }
                $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWImageFileExecutionOptions' -Target ($sub.PSChildName) -Status $status -Severity $sev `
                    -Detail ("IFEO debugger for '{0}' is '{1}': {2}. Every launch of that executable starts the debugger instead." -f $sub.PSChildName, $dbg, $note)
            }

            $verifier = Get-YWRegValue $sub.PSPath 'VerifierDlls'
            $globalFlag = Get-YWRegValue $sub.PSPath 'GlobalFlag'
            if ($verifier) {
                $flagVal = 0
                try { $flagVal = [int64]$globalFlag } catch { }
                $active = (($flagVal -band 0x100) -ne 0)
                $status = 'Info'
                $sev = 'Low'
                if ($active) { $status = 'Potentially Vulnerable'; $sev = 'Medium' }
                $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWImageFileExecutionOptions' -Target ($sub.PSChildName) -Status $status -Severity $sev `
                    -Detail ("VerifierDlls='{0}' GlobalFlag=0x{1:X} for '{2}'. With FLG_LOADASDEBUGGER (0x100) the listed DLLs are loaded into the target process: a writable path here is a code injection primitive." -f $verifier, $flagVal, $sub.PSChildName)
            }
        }
        $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWImageFileExecutionOptions' -Target 'Summary' -Status 'Info' `
            -Detail ("{0} Image File Execution Options subkey(s) inspected for Debugger / VerifierDlls entries." -f $entries)
        return $r
    }
}

function Get-YWSspProviders {
    <#
    .SYNOPSIS
        Security Support Provider packages loaded by lsass.exe.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWSspProviders' -Format $Format -Output $Output -Body {
        $r = @()
        $lsaKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $packages = @()
        $osConfig = Get-YWRegValue (Join-Path $lsaKey 'OSConfig') 'SecurityProviders'
        if ($osConfig) { $packages += ($osConfig -split ',' | Where-Object { $_ }) }
        try {
            $pkgVal = (Get-ItemProperty -Path $lsaKey -Name 'Security Packages' -ErrorAction Stop).'Security Packages'
            if ($pkgVal) { $packages += @($pkgVal) }
        }
        catch { }
        # The multi-string values frequently carry empty or quoted placeholder
        # entries; only real DLL names are of interest.
        $packages = @($packages | ForEach-Object { $_.Trim().Trim('"').Trim() } |
            Where-Object { $_ -match '(?i)^[^\\/:]+\.dll$' } | Sort-Object -Unique)
        if ($packages.Count -eq 0) {
            return (New-YWResult -Category 'Windows Credentials' -Check 'Get-YWSspProviders' -Target 'Result' -Status 'Info' `
                    -Detail 'No explicitly registered Security Support Provider DLL is listed in Control\Lsa, so lsass loads only its built-in providers (no third-party SSP to hijack).')
        }

        foreach ($pkg in $packages) {
            $path = $pkg
            if ($path -notmatch '[\\/]') { $path = Join-Path (Join-Path $env:SystemRoot 'System32') $pkg }
            $status = 'Info'
            $sev = 'Low'
            $note = 'shipped in a protected system directory'
            if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $path) {
                if (Test-YWPathWritable -Path $path) { $status = 'Vulnerable'; $sev = 'High'; $note = 'DLL is writable by this user' }
            }
            else {
                $note = 'DLL not found at the expected path'
                $parent = Split-Path -Path $path -Parent
                if ($parent -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $parent) -and (Test-YWPathWritable -Path $parent)) {
                    $status = 'Potentially Vulnerable'; $sev = 'Medium'; $note = 'DLL missing and its directory is writable (creatable)'
                }
            }
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWSspProviders' -Target $pkg -Status $status -Severity $sev `
                -Detail ("SSP package '{0}' resolves to {1}: {2}. A hijacked SSP runs inside lsass.exe and can capture every logon credential." -f $pkg, $path, $note)
        }
        return $r
    }
}

function Get-YWTapiProviders {
    <#
    .SYNOPSIS
        Telephony service (tapsrv) provider DLLs and their ACLs.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'PATH / DLL' -Name 'Get-YWTapiProviders' -Format $Format -Output $Output -Body {
        $r = @()
        $base = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Providers'
        if (-not (Test-Path -ErrorAction SilentlyContinue $base)) {
            return (New-YWResult -Category 'PATH / DLL' -Check 'Get-YWTapiProviders' -Status 'Unknown' `
                    -Detail 'The Telephony providers key could not be read with the current rights.')
        }
        $count = 0
        foreach ($sub in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
            $file = Get-YWRegValue $sub.PSPath 'ProviderFilename'
            if (-not $file) { $file = Get-YWRegValue $sub.PSPath 'ProviderFileName' }
            if (-not $file) { continue }
            $count++
            $path = Resolve-YWPath $file
            if (-not $path) { $path = $file }
            $status = 'Info'
            $sev = 'Low'
            $note = 'not writable by this user'
            if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $path) {
                if (Test-YWPathWritable -Path $path) { $status = 'Potentially Vulnerable'; $sev = 'Medium'; $note = 'writable by this user' }
            }
            else {
                $parent = Split-Path -Path $path -Parent
                $note = 'DLL not found'
                if ($parent -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $parent) -and (Test-YWPathWritable -Path $parent)) {
                    $status = 'Potentially Vulnerable'; $sev = 'Medium'; $note = 'DLL missing and its directory is writable (creatable)'
                }
            }
            $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWTapiProviders' -Target ($sub.PSChildName) -Status $status -Severity $sev `
                -Detail ("Telephony provider {0} loads {1}: {2}. tapsrv runs as NetworkService and loads these DLLs on demand." -f $sub.PSChildName, $path, $note)
        }
        if ($count -eq 0) {
            $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWTapiProviders' -Target 'Result' -Status 'Secure' `
                -Detail 'No third-party telephony provider is registered under HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Providers, so tapsrv has no replaceable provider DLL.'
        }
        else {
            $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWTapiProviders' -Target 'Summary' -Status 'Info' `
                -Detail ("{0} telephony provider entries inspected." -f $count)
        }
        return $r
    }
}

function Get-YWSysmonAndEdr {
    <#
    .SYNOPSIS
        Sysmon driver, Sysmon configuration and AMSI providers.
    .DESCRIPTION
        Knowing which telemetry is installed tells you how noisy a technique
        will be; a writable Sysmon configuration is also an escalation lead.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Security Controls' -Name 'Get-YWSysmonAndEdr' -Format $Format -Output $Output -Body {
        $r = @()
        $sysmonFound = $false
        foreach ($svc in @('SysmonDrv', 'Sysmon64', 'Sysmon')) {
            $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $svc
            if (-not (Test-Path -ErrorAction SilentlyContinue $key)) { continue }
            $sysmonFound = $true
            $img = Get-YWRegValue $key 'ImagePath'
            $params = Get-YWRegValue $key 'Parameters'
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWSysmonAndEdr' -Target $svc -Status 'Info' `
                -Detail ("Sysmon component installed: {0} (ImagePath: {1}). Process creation, network and image load events are being logged." -f $svc, $img)

            $cfg = Get-YWRegValue (Join-Path $key 'Parameters') 'ConfigFile'
            if ($cfg) {
                $cfgPath = Resolve-YWPath $cfg
                $status = 'Info'
                $sev = 'Low'
                $note = 'configuration file is not writable'
                if ($cfgPath -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $cfgPath)) {
                    if (Test-YWPathWritable -Path $cfgPath) { $status = 'Potentially Vulnerable'; $sev = 'Medium'; $note = 'configuration file is writable: filtering can be disabled or redirected' }
                }
                else { $note = 'configuration file path not found on disk (rules may be embedded)' }
                $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWSysmonAndEdr' -Target $svc -Status $status -Severity $sev `
                    -Detail ("Sysmon configuration: {0} - {1}." -f $cfg, $note)
            }
        }
        if (-not $sysmonFound) {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWSysmonAndEdr' -Target 'Sysmon' -Status 'Info' `
                -Detail 'No Sysmon driver or service key found: process creation is only logged if the native audit policy enables it.'
        }

        $amsiBase = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AMSI\Providers'
        $amsi = @()
        if (Test-Path -ErrorAction SilentlyContinue $amsiBase) {
            foreach ($p in @(Get-ChildItem -LiteralPath $amsiBase -ErrorAction SilentlyContinue)) {
                $amsi += $p.PSChildName
            }
        }
        if ($amsi.Count -eq 0) {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWSysmonAndEdr' -Target 'AMSI' -Status 'Info' `
                -Detail 'No AMSI provider is registered in HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AMSI\Providers (only the built-in Windows Defender signature provider applies).'
        }
        else {
            foreach ($clsid in $amsi) {
                $serverKey = 'HKLM:\SOFTWARE\Classes\CLSID\' + $clsid + '\InprocServer32'
                $dll = ''
                try { $dll = (Get-ItemProperty -Path $serverKey -ErrorAction Stop).'(default)' } catch { }
                $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWSysmonAndEdr' -Target $clsid -Status 'Info' `
                    -Detail ("AMSI provider registered: {0} ({1}). Script block scanning is active for PowerShell and other AMSI-aware hosts." -f $clsid, $(if ($dll) { $dll } else { 'server path not readable' }))
            }
        }
        return $r
    }
}

function Get-YWAlternateDataStreams {
    <#
    .SYNOPSIS
        Alternate data streams in user writeable directories.
    .DESCRIPTION
        ADS are a classic hiding place for payloads and a way to smuggle data
        past naive file listings. Only the default :$DATA stream and the
        Zone.Identifier mark-of-the-web stream are considered normal.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWAlternateDataStreams' -Format $Format -Output $Output -Body {
        $r = @()
        $dirs = @(
            (Join-Path $env:USERPROFILE 'Desktop'),
            (Join-Path $env:USERPROFILE 'Documents'),
            (Join-Path $env:USERPROFILE 'Downloads'),
            (Join-Path $env:USERPROFILE 'AppData\Local\Temp'),
            (Join-Path $env:SystemRoot 'Temp')
        )
        $scanned = 0
        $hits = 0
        foreach ($dir in $dirs) {
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $dir)) { continue }
            $files = @(Get-ChildItem -LiteralPath $dir -File -Force -Recurse -ErrorAction SilentlyContinue | Select-Object -First 120)
            foreach ($f in $files) {
                $scanned++
                $streams = @()
                try {
                    $streams = @(Get-Item -LiteralPath $f.FullName -Stream * -ErrorAction Stop |
                        Where-Object { $_.Stream -ne ':$DATA' -and $_.Stream -ne 'Zone.Identifier' })
                }
                catch { continue }
                if ($streams.Count -eq 0) { continue }
                $hits++
                $names = ($streams | ForEach-Object { '{0} ({1} bytes)' -f $_.Stream, $_.Length }) -join ', '
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWAlternateDataStreams' -Target $f.FullName -Status 'Info' -Severity 'Low' `
                    -Detail ("Alternate data streams present: {0}. Hidden streams survive plain file listings and are a common payload / exfiltration hiding place." -f $names)
            }
        }
        if ($hits -eq 0) {
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWAlternateDataStreams' -Target 'Result' -Status 'Secure' `
                -Detail ("{0} file(s) in the user writeable drop folders carry no non-standard alternate data stream." -f $scanned)
        }
        else {
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWAlternateDataStreams' -Target 'Summary' -Status 'Info' `
                -Detail ("{0} file(s) scanned, {1} with non-standard alternate data streams." -f $scanned, $hits)
        }
        return $r
    }
}

function Get-YWTaskScriptTargets {
    <#
    .SYNOPSIS
        Scheduled tasks that launch scripts from writable locations.
    .DESCRIPTION
        schtasks.exe reports the whole action string. When the command is a
        script interpreter (cmd, powershell, wscript, cscript, mshta) the real
        payload is the script path in the arguments, which is frequently left
        writable by installers.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Scheduled Tasks' -Name 'Get-YWTaskScriptTargets' -Format $Format -Output $Output -Body {
        $r = @()
        if (-not (Test-YWCapability 'TaskCsv')) {
            return (New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWTaskScriptTargets' -Status 'Unknown' `
                    -Detail 'schtasks.exe /query is not permitted with the current rights, so task actions could not be inspected.')
        }
        $csv = @()
        try { $csv = @(& schtasks.exe /query /fo csv /v 2>$null) } catch { }
        if ($csv.Count -le 1) {
            return (New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWTaskScriptTargets' -Status 'Unknown' `
                    -Detail 'schtasks.exe returned no task rows.')
        }

        $interpreters = @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'cmstp.exe')
        $checked = 0
        $writable = 0
        foreach ($row in ($csv | ConvertFrom-Csv)) {
            $run = [string]$row.'Task To Run'
            if (-not $run -or $run -in @('N/A', 'COM handler')) { continue }
            $cmd = $run
            $argsText = ''
            if ($run.StartsWith('"')) {
                $closing = $run.IndexOf('"', 1)
                if ($closing -gt 0) {
                    $cmd = $run.Substring(1, $closing - 1).Trim()
                    $argsText = $run.Substring($closing + 1).Trim()
                }
            }
            else {
                $bits = $run -split ' ', 2
                $cmd = $bits[0]
                if ($bits.Count -gt 1) { $argsText = $bits[1] }
            }
            $leaf = ''
            try { $leaf = (Split-Path -Path $cmd -Leaf).ToLowerInvariant() } catch { continue }
            if ($interpreters -notcontains $leaf) { continue }
            $checked++

            $target = ''
            foreach ($m in [regex]::Matches($argsText, '(?i)("[^"]+\.(ps1|vbs|vbe|js|jse|bat|cmd|wsf|hta)"|[^\s"]+\.(ps1|vbs|vbe|js|jse|bat|cmd|wsf|hta))')) {
                $candidate = $m.Groups[1].Value.Trim('"')
                $resolved = Resolve-YWPath $candidate
                if ($resolved) { $target = $resolved; break }
            }
            if (-not $target) { continue }

            $user = [string]$row.'Run As User'
            $systemRun = ($user -match '(?i)(SYSTEM|LocalService|NetworkService|S-1-5-18)')
            $selfRun = (Test-YWIsCurrentUserPrincipal -Name $user)
            $pathW = $false
            $dirW = $false
            if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $target) { $pathW = Test-YWPathWritable -Path $target }
            $dir = Split-Path -Path $target -Parent
            if ($dir -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $dir)) { $dirW = Test-YWPathWritable -Path $dir }
            if (-not ($pathW -or $dirW)) { continue }

            $writable++
            $what = @()
            if ($pathW) { $what += 'script file writable' }
            if ($dirW) { $what += 'script directory writable' }
            $status = 'Potentially Vulnerable'
            $sev = 'Medium'
            if ($systemRun) { $status = 'Vulnerable'; $sev = 'High' }
            if ($selfRun) { $status = 'Info'; $sev = 'Low' }
            $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWTaskScriptTargets' -Target ([string]$row.TaskName) -Status $status -Severity $sev `
                -Detail ("Task action '{0}' runs as {1}; the script it executes is {2} ({3}). Overwriting the script runs arbitrary code as that account.{4}" -f $run, $(if ($user) { $user } else { 'unknown' }), $target, ($what -join ' + '), $(if ($selfRun) { ' The principal is this same user: persistence, not escalation.' } else { '' })) `
                -Extra @{ Task = [string]$row.TaskName; Command = $cmd; Script = $target; User = $user }
        }

        if ($writable -eq 0) {
            $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWTaskScriptTargets' -Target 'Result' -Status 'Secure' `
                -Detail ("{0} task action(s) launch a script interpreter; none of the referenced scripts is writable by this user." -f $checked)
        }
        else {
            $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWTaskScriptTargets' -Target 'Summary' -Status 'Info' `
                -Detail ("{0} interpreter based task action(s) inspected, {1} reference a writable script." -f $checked, $writable)
        }
        return $r
    }
}

function Get-YWDriverSignatureEnforcement {
    <#
    .SYNOPSIS
        Driver signature enforcement, test signing and HVCI state.
    .DESCRIPTION
        With test signing or integrity checks disabled an unsigned kernel
        driver can be loaded, which is a direct path to ring 0. Read only: the
        boot configuration is inspected, never changed.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Misc Escalation' -Name 'Get-YWDriverSignatureEnforcement' -Format $Format -Output $Output -Body {
        $r = @()
        $opts = Get-YWRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control' 'SystemStartOptions'
        if ($opts) {
            $flags = @()
            if ($opts -match '(?i)TESTSIGNING') { $flags += 'TESTSIGNING' }
            if ($opts -match '(?i)DISABLE_INTEGRITY_CHECKS') { $flags += 'DISABLE_INTEGRITY_CHECKS' }
            if ($opts -match '(?i)NOINTEGRITYCHECKS') { $flags += 'NOINTEGRITYCHECKS' }
            if ($flags.Count -gt 0) {
                $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWDriverSignatureEnforcement' -Target 'SystemStartOptions' -Status 'Potentially Vulnerable' -Severity 'High' `
                    -Detail ("Boot options disable kernel code integrity: {0}. An unsigned or self-signed driver can be loaded, which executes in ring 0. Full options: {1}" -f ($flags -join ', '), $opts)
            }
            else {
                $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWDriverSignatureEnforcement' -Target 'SystemStartOptions' -Status 'Secure' `
                    -Detail ("No test signing or integrity check bypass in the boot options ({0})." -f $opts)
            }
        }
        else {
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWDriverSignatureEnforcement' -Target 'SystemStartOptions' -Status 'Unknown' `
                -Detail 'The SystemStartOptions value could not be read; the effective boot configuration is unknown (bcdedit requires elevation).'
        }

        $hvci = Get-YWRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' 'Enabled'
        if ($null -ne $hvci) {
            $on = ($hvci -eq 1)
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWDriverSignatureEnforcement' -Target 'HVCI' -Status 'Info' `
                -Detail ("Hypervisor enforced code integrity (memory integrity) is {0}. With HVCI enabled, unsigned kernel code cannot be mapped even with test signing." -f $(if ($on) { 'enabled' } else { 'disabled' }))
        }
        else {
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWDriverSignatureEnforcement' -Target 'HVCI' -Status 'Info' `
                -Detail 'No HVCI configuration key present: memory integrity is not explicitly enabled on this host.'
        }

        $vbs = Get-YWRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' 'EnableVirtualizationBasedSecurity'
        if ($null -ne $vbs) {
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWDriverSignatureEnforcement' -Target 'VBS' -Status 'Info' `
                -Detail ("Virtualization based security is configured as {0}." -f $(if ($vbs -eq 1) { 'enabled' } else { 'disabled' }))
        }
        return $r
    }
}
