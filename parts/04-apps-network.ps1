
# ---------------------------------------------------------------------------
# Region: shared file search helpers
# ---------------------------------------------------------------------------

function Get-YWFileCandidates {
    <#
    .SYNOPSIS
        Bounded recursive file search (read-only) used by the credential checks.
    #>
    param(
        [string[]]$Roots,
        [string[]]$Patterns,
        [int]$MaxDepth = 3,
        [int]$MaxFiles = 400
    )
    $out = New-Object System.Collections.ArrayList
    foreach ($root in $Roots) {
        if (-not $root) { continue }
        if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $root)) { continue }
        foreach ($pat in $Patterns) {
            try {
                $found = Get-ChildItem -LiteralPath $root -Filter $pat -Recurse -Depth $MaxDepth -File -Force -ErrorAction SilentlyContinue
                foreach ($f in $found) {
                    if ($out.Count -ge $MaxFiles) { break }
                    [void]$out.Add($f)
                }
            }
            catch { }
        }
    }
    return $out
}

function Test-YWFileReadable {
    param([string]$Path)
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $fs.Close()
        $fs.Dispose()
        return $true
    }
    catch { return $false }
}

function Select-YWFileSecrets {
    <#
    .SYNOPSIS
        Returns up to $Max lines of a file matching a credential regex.
    #>
    param([string]$Path, [string]$Regex = '(?i)(passw|pwd|secret|credential|apikey|api_key|token)', [int]$Max = 8)
    $hits = New-Object System.Collections.ArrayList
    try {
        $lines = Get-Content -LiteralPath $Path -TotalCount 4000 -ErrorAction Stop
        foreach ($l in $lines) {
            if ($l -match $Regex) {
                $t = $l.Trim()
                if ($t.Length -gt 220) { $t = $t.Substring(0, 220) + '...' }
                [void]$hits.Add($t)
                if ($hits.Count -ge $Max) { break }
            }
        }
    }
    catch { }
    return $hits
}

# ---------------------------------------------------------------------------
# Region: Applications
# ---------------------------------------------------------------------------

function Get-YWInstalledApplications {
    <#
    .SYNOPSIS
        Installed software from the Uninstall keys, with writability of the install directory.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Applications' -Name 'Get-YWInstalledApplications' -Format $Format -Output $Output -Body {
        $r = @()
        $keys = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
        )
        $apps = @()
        foreach ($k in $keys) {
            if (-not (Test-Path -ErrorAction SilentlyContinue $k)) { continue }
            foreach ($sub in (Get-ChildItem $k -ErrorAction SilentlyContinue)) {
                $p = Get-YWRegValues $sub.PSPath
                if (-not $p) { continue }
                $name = $null
                if ($p.PSObject.Properties.Name -contains 'DisplayName') { $name = [string]$p.DisplayName }
                if (-not $name) { continue }
                $loc = $null
                if ($p.PSObject.Properties.Name -contains 'InstallLocation') { $loc = [string]$p.InstallLocation }
                $ver = ''
                if ($p.PSObject.Properties.Name -contains 'DisplayVersion') { $ver = [string]$p.DisplayVersion }
                $apps += [pscustomobject]@{ Name = $name; Version = $ver; Location = $loc; Key = $sub.PSPath; Uninstall = $p.UninstallString }
            }
        }
        $r += New-YWResult -Category 'Applications' -Check 'Get-YWInstalledApplications' -Target 'Inventory' -Status 'Info' `
            -Detail ("{0} installed applications enumerated" -f $apps.Count)

        foreach ($a in $apps) {
            # $a.Key is a provider path (Microsoft.PowerShell.Core\Registry::HKLM\...);
            # normalise it before the ACL arithmetic and remember the hive.
            $regPath = $a.Key -replace '^Microsoft\.PowerShell\.Core\\Registry::HKEY_LOCAL_MACHINE', 'HKLM:' `
                -replace '^Microsoft\.PowerShell\.Core\\Registry::HKEY_CURRENT_USER', 'HKCU:'
            if ($regPath -ne $a.Key) { $regPath = $regPath -replace '\\', '\' }

            $loc = $a.Location
            if ($loc) { $loc = $loc.Trim().TrimEnd('\') }
            $w = $false
            if ($loc -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $loc)) {
                $w = Test-YWPathWritable -Path $loc
            }
            $keyW = $false
            if ($regPath -ne $a.Key) { $keyW = Test-YWRegistryWritable -Key $regPath }

            $locText = $loc
            if (-not $locText) { $locText = '<not recorded in the uninstall key>' }

            if ($w -or $keyW) {
                $notes = @()
                if ($w) { $notes += 'install directory writable' }
                if ($keyW) {
                    if ($regPath -like 'HKLM*') { $notes += 'machine uninstall key writable' }
                    else { $notes += 'per-user uninstall key (user controlled by design)' }
                }
                $sev = 'Medium'
                $stat = 'Potentially Vulnerable'
                if ($keyW -and -not $w -and $regPath -like 'HKCU*') { $sev = 'Low'; $stat = 'Info' }
                $r += New-YWResult -Category 'Applications' -Check 'Get-YWInstalledApplications' -Target $a.Name -Status $stat -Severity $sev `
                    -Detail ("{0} v{1} at {2}: {3}. A writable application directory is a binary/DLL replacement candidate (check which privileged account launches it)." -f `
                        $a.Name, $a.Version, $locText, ($notes -join ' + '))
            }
            else {
                $r += New-YWResult -Category 'Applications' -Check 'Get-YWInstalledApplications' -Target $a.Name -Status 'Info' `
                    -Detail ("v{0} | {1}" -f $a.Version, $locText)
            }
        }
        return $r
    }
}

function Get-YWWritableApplicationDirectories {
    <#
    .SYNOPSIS
        Writable directories inside privileged application roots (Program Files, ProgramData, C:\).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Applications' -Name 'Get-YWWritableApplicationDirectories' -Format $Format -Output $Output -Body {
        $r = @()
        $roots = @(
            $env:ProgramFiles,
            ${env:ProgramFiles(x86)},
            "$env:ProgramData",
            'C:\'
        ) | Where-Object { $_ -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $_) }

        $depth = 2
        if ($script:YWExtended) { $depth = 3 }

        $profileRoot = ''
        if ($env:USERPROFILE) { $profileRoot = $env:USERPROFILE.TrimEnd('\').ToLowerInvariant() }
        $seen = New-Object 'System.Collections.Generic.HashSet[string]'

        foreach ($root in $roots) {
            foreach ($d in (Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue)) {
                if ($d.Name -eq 'Windows' -and $root -eq 'C:\') { continue }
                $low = $d.FullName.ToLowerInvariant()
                # Already covered by Get-YWWritableSystemDirectories, or not a
                # privileged root at all.
                if ($low -eq $env:ProgramData.ToLowerInvariant()) { continue }
                if ($low -eq 'c:\$recycle.bin') { continue }
                if ($profileRoot -and ($low -eq $profileRoot -or $low.StartsWith($profileRoot + '\'))) { continue }
                if ($low -eq 'c:\users') { continue }
                if (-not $seen.Add($low)) { continue }
                $sev = 'Medium'
                $note = 'Writable directory'
                $st = 'Potentially Vulnerable'
                if ($root -ieq $env:ProgramData) {
                    $sev = 'Low'
                    $st = 'Info'
                    $note = 'Writable directory (ProgramData inherits a Users write ACE by default; only interesting when a privileged service reads from it)'
                }
                if (Test-YWPathWritable -Path $d.FullName) {
                    $r += New-YWResult -Category 'Applications' -Check 'Get-YWWritableApplicationDirectories' -Target $d.FullName -Status $st -Severity $sev `
                        -Detail ("{0}: {1}. Rights: {2}" -f $note, $d.FullName, (Get-YWAccessSummary $d.FullName))
                }
                if ($depth -gt 1) {
                    foreach ($s in (Get-ChildItem -LiteralPath $d.FullName -Directory -Force -ErrorAction SilentlyContinue)) {
                        if (-not $seen.Add($s.FullName.ToLowerInvariant())) { continue }
                        if (-not (Test-YWPathWritable -Path $s.FullName)) { continue }
                        $sst = 'Potentially Vulnerable'
                        $snote = 'Writable subdirectory under a privileged root'
                        if ($root -ieq $env:ProgramData) {
                            $sst = 'Info'
                            $snote = 'Writable subdirectory of ProgramData (default Users inheritance, informational)'
                        }
                        $r += New-YWResult -Category 'Applications' -Check 'Get-YWWritableApplicationDirectories' -Target $s.FullName -Status $sst -Severity $sev `
                            -Detail ("{0}: {1}. Rights: {2}" -f $snote, $s.FullName, (Get-YWAccessSummary $s.FullName))
                    }
                }
            }
        }
        return $r
    }
}

function Get-YWVulnerableApplicationVersions {
    <#
    .SYNOPSIS
        Known-vulnerable third-party products/versions (advisory leads, OSINT style).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Applications' -Name 'Get-YWVulnerableApplicationVersions' -Format $Format -Output $Output -Body {
        $r = @()
        $watch = @(
            @{ Name = '7-Zip'; Exe = '7z.exe'; Note = 'CVE-2022-29072 (7z.dll help file) and older 7-Zip LPE issues - confirm version against the vendor advisory.' },
            @{ Name = 'WinRAR'; Exe = 'WinRAR.exe'; Note = 'CVE-2023-38831 style archive handling issues; check the version.' },
            @{ Name = 'Notepad++'; Exe = 'notepad++.exe'; Note = 'Plugin autoload from a writable %APPDATA% plugins folder executes with the launching user rights.' },
            @{ Name = 'Git for Windows'; Exe = 'git.exe'; Note = 'CVE-2022-24765 (unsafe directory ownership) and credential helper abuse.' },
            @{ Name = 'Python'; Exe = 'python.exe'; Note = 'Writable site-packages / PATH python.exe planting executes as the caller.' },
            @{ Name = 'Node.js'; Exe = 'node.exe'; Note = 'C:\node_modules and writable global package directories are loaded by privileged tooling.' },
            @{ Name = 'Docker Desktop'; Exe = 'Docker Desktop.exe'; Note = 'docker context / plugin directory tampering runs commands as the desktop user.' },
            @{ Name = 'Veeam'; Exe = 'Veeam.Backup.Manager.exe'; Note = 'CVE-2023-27532: unauthenticated SYSTEM via TCP 9401 in older builds (verify version/patch).' },
            @{ Name = 'AnyDesk'; Exe = 'AnyDesk.exe'; Note = 'Unattended access with a weak password equals direct interactive access.' },
            @{ Name = 'TeamViewer'; Exe = 'TeamViewer.exe'; Note = 'Unattended access configuration is readable/writable in some installs.' },
            @{ Name = 'OpenVPN'; Exe = 'openvpn.exe'; Note = 'Config files frequently carry auth-user-pass credentials.' },
            @{ Name = 'FileZilla'; Exe = 'filezilla.exe'; Note = 'recentservers.xml / sitemanager.xml hold stored credentials.' }
        )
        $appNames = @()
        foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
                'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')) {
            if (-not (Test-Path -ErrorAction SilentlyContinue $k)) { continue }
            foreach ($sub in (Get-ChildItem $k -ErrorAction SilentlyContinue)) {
                $p = Get-YWRegValues $sub.PSPath
                if ($p -and $p.PSObject.Properties.Name -contains 'DisplayName' -and $p.DisplayName) {
                    $appNames += ([string]$p.DisplayName + ' ' + [string]$p.DisplayVersion)
                }
            }
        }
        foreach ($w in $watch) {
            $match = @($appNames | Where-Object { $_ -match [regex]::Escape($w.Name) })
            if ($match.Count -gt 0) {
                $r += New-YWResult -Category 'Applications' -Check 'Get-YWVulnerableApplicationVersions' -Target $w.Name -Status 'Potentially Vulnerable' -Severity 'Medium' `
                    -Detail ("Installed: {0}. {1}" -f ($match -join ', '), $w.Note)
            }
        }
        if ($r.Count -eq 0) {
            $r += New-YWResult -Category 'Applications' -Check 'Get-YWVulnerableApplicationVersions' -Target 'Third-party' -Status 'Info' `
                -Detail 'None of the curated risky products were found in the Uninstall keys.'
        }
        return $r
    }
}

function Get-YWNodeModulesPath {
    <#
    .SYNOPSIS
        C:\node_modules style global module directories (node/electron privilege escalation).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Applications' -Name 'Get-YWNodeModulesPath' -Format $Format -Output $Output -Body {
        $r = @()
        $paths = @('C:\node_modules', "$env:APPDATA\npm", "$env:APPDATA\npm-cache", 'C:\Program Files\nodejs\node_modules')
        foreach ($p in $paths) {
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $p)) { continue }
            $w = Test-YWPathWritable -Path $p
            $r += New-YWResult -Category 'Applications' -Check 'Get-YWNodeModulesPath' -Target $p -Status $(if ($w) { 'Vulnerable' } else { 'Info' }) `
                -Severity $(if ($w) { 'Medium' } else { 'Info' }) `
                -Detail ("Node module directory present (writable: {0}). Modules loaded by a privileged Node/Electron process execute its code." -f $w)
        }
        return $r
    }
}

# ---------------------------------------------------------------------------
# Region: PATH / DLL hijacking
# ---------------------------------------------------------------------------

function Get-YWPathWritableDirectories {
    <#
    .SYNOPSIS
        Machine and user PATH entries that are writable or missing (DLL/exe planting).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'PATH / DLL' -Name 'Get-YWPathWritableDirectories' -Format $Format -Output $Output -Body {
        $r = @()
        $profileRoot = ''
        if ($env:USERPROFILE) { $profileRoot = $env:USERPROFILE.TrimEnd('\').ToLowerInvariant() }
        $machinePath = Get-YWRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' 'Path'
        $userPath = Get-YWRegValue 'HKCU:\Environment' 'Path'
        foreach ($pair in @(@{ Source = 'Machine PATH'; Value = $machinePath }, @{ Source = 'User PATH'; Value = $userPath })) {
            if (-not $pair.Value) { continue }
            foreach ($entry in ($pair.Value -split ';')) {
                $e = $entry.Trim()
                if (-not $e) { continue }
                $full = [Environment]::ExpandEnvironmentVariables($e)
                $inProfile = ($profileRoot -and $full.ToLowerInvariant().StartsWith($profileRoot + '\'))
                if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $full)) {
                    if ($inProfile) {
                        $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWPathWritableDirectories' -Target $full -Status 'Info' -Severity 'Low' `
                            -Detail ("{0} entry does not exist but lives inside this user's profile: creating it only affects processes started by this user." -f $pair.Source)
                    }
                    else {
                        $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWPathWritableDirectories' -Target $full -Status 'Potentially Vulnerable' -Severity 'Medium' `
                            -Detail ("{0} entry does not exist on disk: creating it enables DLL/exe planting for everything that resolves through PATH." -f $pair.Source)
                    }
                    continue
                }
                if (Test-YWPathWritable -Path $full) {
                    if ($inProfile) {
                        $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWPathWritableDirectories' -Target $full -Status 'Info' -Severity 'Low' `
                            -Detail ("{0} entry is writable but inside this user's profile (normal for per-user installs): {1}. Only useful for persistence or for hijacking a process that inherits this PATH." -f $pair.Source, (Get-YWAccessSummary $full))
                    }
                    else {
                        $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWPathWritableDirectories' -Target $full -Status 'Vulnerable' -Severity 'Medium' `
                            -Detail ("{0} entry is writable: {1}" -f $pair.Source, (Get-YWAccessSummary $full))
                    }
                }
            }
        }

        # Writable directories already loaded as modules by running processes
        foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
            $mods = $null
            try { $mods = $p.Modules } catch { continue }
            if (-not $mods) { continue }
            foreach ($m in $mods) {
                if (-not $m.FileName) { continue }
                $dir = Split-Path -Path $m.FileName -Parent
                if (-not $dir) { continue }
                # Modules loaded from the user's own profile are expected; skip them.
                if ($profileRoot -and $dir.ToLowerInvariant().StartsWith($profileRoot + '\')) { continue }
                if (Test-YWPathWritable -Path $dir) {
                    $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWPathWritableDirectories' -Target $m.FileName -Status 'Potentially Vulnerable' -Severity 'Medium' `
                        -Detail ("Module loaded from a writable directory by process {0} (PID {1})." -f $p.ProcessName, $p.Id)
                }
            }
        }
        return $r
    }
}

function Get-YWComHijacking {
    <#
    .SYNOPSIS
        COM InprocServer32 registrations pointing at writable/missing DLLs (COM hijack).
    .DESCRIPTION
        Fast mode checks the per-user hive and the CLSIDs referenced by services and
        scheduled tasks. -Extended walks the full HKLM CLSID tree.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'PATH / DLL' -Name 'Get-YWComHijacking' -Format $Format -Output $Output -Body {
        $r = @()
        $roots = @('HKCU:\Software\Classes\CLSID')
        if ($script:YWExtended) { $roots += 'HKLM:\SOFTWARE\Classes\CLSID' }

        $checked = 0
        foreach ($root in $roots) {
            if (-not (Test-Path -ErrorAction SilentlyContinue $root)) { continue }
            foreach ($k in (Get-ChildItem $root -ErrorAction SilentlyContinue)) {
                $checked++
                $serverKey = Join-Path $k.PSPath 'InprocServer32'
                $dll = Get-YWRegValue $serverKey '(default)'
                if (-not $dll) { continue }
                $path = Resolve-YWPath ([string]$dll)
                if (-not $path) { continue }
                $exists = Test-Path -ErrorAction SilentlyContinue -LiteralPath $path
                $w = $false
                if ($exists) { $w = Test-YWPathWritable -Path $path }
                $dir = Split-Path -Path $path -Parent
                $dirW = $false
                if ($dir -and $exists) { $dirW = Test-YWPathWritable -Path $dir }

                $machine = ($k.PSPath -like 'HKLM*')
                if ($w) {
                    if ($machine) {
                        $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWComHijacking' -Target $k.PSChildName -Status 'Vulnerable' -Severity 'High' `
                            -Detail ("Machine-wide CLSID {0} loads a DLL this user can overwrite: {1}. Any process instantiating the object, including an elevated one, runs the replaced code." -f $k.PSChildName, $path) `
                            -Extra @{ Hive = 'HKLM'; Dll = $path; Rights = (Get-YWAccessSummary -Path $path) }
                    }
                    else {
                        # A per-user registration that shadows a machine-wide CLSID is
                        # the actual hijack primitive; a standalone HKCU CLSID that
                        # points into the user's own profile is just how per-user COM
                        # components are installed.
                        $machineTwin = Test-Path -ErrorAction SilentlyContinue ("HKLM:\SOFTWARE\Classes\CLSID\" + $k.PSChildName)
                        if ($machineTwin) {
                            $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWComHijacking' -Target $k.PSChildName -Status 'Potentially Vulnerable' -Severity 'Medium' `
                                -Detail ("Per-user CLSID {0} overrides the machine-wide registration and loads {1}, which this user can overwrite. Any process that instantiates the class, including an elevated one, runs the replaced code." -f $k.PSChildName, $path) `
                                -Extra @{ Hive = 'HKCU'; Dll = $path; Overrides = 'HKLM' }
                        }
                        else {
                            $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWComHijacking' -Target $k.PSChildName -Status 'Info' -Severity 'Low' `
                                -Detail ("Per-user CLSID {0} points at {1}, a DLL this user already owns, and has no machine-wide counterpart: this is a normal per-user COM registration, not an override." -f $k.PSChildName, $path) `
                                -Extra @{ Hive = 'HKCU'; Dll = $path }
                        }
                    }
                }
                elseif ($dirW) {
                    $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWComHijacking' -Target $k.PSChildName -Status 'Potentially Vulnerable' -Severity 'Medium' `
                        -Detail ("COM DLL directory is writable ({0}) - DLL planting possible if the server is loaded from a different name." -f $dir)
                }
                elseif (-not $exists -and $k.PSPath -like 'HKLM*') {
                    $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWComHijacking' -Target $k.PSChildName -Status 'Potentially Vulnerable' -Severity 'Low' `
                        -Detail ("COM server DLL is missing ({0}): a per-user CLSID override can shadow it." -f $path)
                }
            }
        }
        $r += New-YWResult -Category 'PATH / DLL' -Check 'Get-YWComHijacking' -Target 'Scope' -Status 'Info' `
            -Detail ("{0} CLSID entries inspected (Extended mode: {1})" -f $checked, $script:YWExtended)
        return $r
    }
}

# ---------------------------------------------------------------------------
# Region: Network
# ---------------------------------------------------------------------------


function Get-YWNetworkShares {
    <#
    .SYNOPSIS
        Local SMB shares and the writability of their backing directories.
    .DESCRIPTION
        Win32_Share when WMI is available, otherwise the LanmanServer\Shares
        registry value (readable by every user).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Network' -Name 'Get-YWNetworkShares' -Format $Format -Output $Output -Body {
        $r = @()
        $shares = @()
        if (Test-YWCapability 'Cim') {
            try {
                foreach ($s in (Get-CimInstance -ClassName Win32_Share -ErrorAction Stop)) {
                    $shares += [pscustomobject]@{ Name = [string]$s.Name; Path = [string]$s.Path; Description = [string]$s.Description; Type = [string]$s.Type; Source = 'Win32_Share' }
                }
            }
            catch { }
        }
        if ($shares.Count -eq 0 -and (Test-YWCapability 'NetShare')) {
            # net.exe keeps working when Win32_Share is filtered by CIM / DCOM.
            try {
                foreach ($line in @(& net.exe share 2>$null)) {
                    $m = [regex]::Match([string]$line, '^\s*(\S.*?)\s{2,}([A-Za-z]:\\.*?)\s*$')
                    if (-not $m.Success) { continue }
                    $shares += [pscustomobject]@{
                        Name        = $m.Groups[1].Value.Trim()
                        Path        = $m.Groups[2].Value.Trim()
                        Description = ''
                        Type        = 'net share'
                        Source      = 'net share'
                    }
                }
            }
            catch { }
        }
        if ($shares.Count -eq 0) {
            $props = Get-YWRegValues 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares'
            if ($props) {
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -like 'PS*') { continue }
                    $fields = @{}
                    foreach ($part in ([string]$p.Value -split "`0")) {
                        $kv = $part -split '=', 2
                        if ($kv.Count -eq 2) { $fields[$kv[0]] = $kv[1] }
                    }
                    $shares += [pscustomobject]@{
                        Name        = $p.Name
                        Path        = [string]$fields['Path']
                        Description = [string]$fields['Remark']
                        Type        = [string]$fields['Type']
                        Source      = 'LanmanServer\Shares'
                    }
                }
            }
        }
        if ($shares.Count -eq 0) {
            return (New-YWResult -Category 'Network' -Check 'Get-YWNetworkShares' -Status 'Unknown' -Detail 'No share could be enumerated (Win32_Share and net share denied or empty, and the LanmanServer registry list is unreadable).')
        }
        $r += New-YWResult -Category 'Network' -Check 'Get-YWNetworkShares' -Target 'Inventory' -Status 'Info' `
            -Detail ("{0} shares enumerated (source: {1})" -f $shares.Count, $shares[0].Source)

        foreach ($s in $shares) {
            $path = $s.Path
            $w = $false
            $dirExists = $false
            if ($path -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $path)) {
                $dirExists = $true
                $w = Test-YWPathWritable -Path $path
            }
            $st = 'Info'
            $sev = 'Info'
            if ($w) { $st = 'Potentially Vulnerable'; $sev = 'Medium' }
            $r += New-YWResult -Category 'Network' -Check 'Get-YWNetworkShares' -Target $s.Name -Status $st -Severity $sev `
                -Detail ("Path={0} (exists={1}) Type={2} Description='{3}' directory writable={4}" -f $path, $dirExists, $s.Type, $s.Description, $w)
        }
        return $r
    }
}

function Get-YWHostsFile {
    <#
    .SYNOPSIS
        hosts file content and writability.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Network' -Name 'Get-YWHostsFile' -Format $Format -Output $Output -Body {
        $r = @()
        $hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
        if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $hosts) {
            $entries = @(Get-Content -LiteralPath $hosts -ErrorAction SilentlyContinue | Where-Object { $_ -and $_ -notmatch '^\s*#' })
            $r += New-YWResult -Category 'Network' -Check 'Get-YWHostsFile' -Target $hosts -Status 'Info' `
                -Detail ("{0} active entries: {1}" -f $entries.Count, ($entries -join ' | '))
            if (Test-YWPathWritable -Path $hosts) {
                $r += New-YWResult -Category 'Network' -Check 'Get-YWHostsFile' -Target $hosts -Status 'Vulnerable' -Severity 'Medium' `
                    -Detail 'hosts file is writable: name resolution can be redirected (e.g. to a rogue update/relay server).'
            }
        }
        return $r
    }
}


function Get-YWNetworkInterfaces {
    <#
    .SYNOPSIS
        IP configuration, DNS servers, gateways and suffixes.
    .DESCRIPTION
        IP/MAC come from .NET NetworkInterface (always available), the DHCP and
        DNS configuration from Tcpip\Parameters, and WMI is used only when reachable.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Network' -Name 'Get-YWNetworkInterfaces' -Format $Format -Output $Output -Body {
        $r = @()
        $ifRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces'
        $globalDns = Get-YWRegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'NameServer'
        $globalSuffix = Get-YWRegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'Domain'
        if ($globalSuffix) {
            $r += New-YWResult -Category 'Network' -Check 'Get-YWNetworkInterfaces' -Target 'DNS suffix' -Status 'Info' -Detail ([string]$globalSuffix)
        }

        $seen = @{}
        if (Test-Path -ErrorAction SilentlyContinue $ifRoot) {
            foreach ($k in (Get-ChildItem $ifRoot -ErrorAction SilentlyContinue)) {
                $v = Get-YWRegValues $k.PSPath
                if (-not $v) { continue }
                $ips = @()
                foreach ($n in @('IPAddress', 'DhcpIPAddress')) {
                    if ($v.PSObject.Properties.Name -contains $n) { $ips += @($v.$n) }
                }
                if ($ips.Count -eq 0) { continue }
                $gw = @()
                foreach ($n in @('DefaultGateway', 'DhcpDefaultGateway')) {
                    if ($v.PSObject.Properties.Name -contains $n) { $gw += @($v.$n) }
                }
                $dns = @()
                foreach ($n in @('NameServer', 'DhcpNameServer')) {
                    if ($v.PSObject.Properties.Name -contains $n) { $dns += @($v.$n) }
                }
                $label = [string]$k.PSChildName
                if ($v.PSObject.Properties.Name -contains 'DhcpServer') { $label += ' (DHCP ' + $v.DhcpServer + ')' }
                $seen[[string]$k.PSChildName] = $true
                $r += New-YWResult -Category 'Network' -Check 'Get-YWNetworkInterfaces' -Target $label -Status 'Info' `
                    -Detail ("IPs={0} Gateways={1} DNS={2} Domain={3} source=Tcpip\Parameters" -f ($ips -join ', '), ($gw -join ', '), (($dns -join ', ')), $(if ($v.PSObject.Properties.Name -contains 'Domain') { $v.Domain } else { '' }))
            }
        }

        # .NET view: catches adapters that have no Tcpip registry entry yet (and gives the MAC)
        try {
            foreach ($ni in ([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces())) {
                if ($ni.OperationalStatus -ne 'Up') { continue }
                if ($ni.NetworkInterfaceType -eq 'Loopback') { continue }
                $uni = $ni.GetIPProperties().UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' }
                if (-not $uni) { continue }
                $r += New-YWResult -Category 'Network' -Check 'Get-YWNetworkInterfaces' -Target $ni.Name -Status 'Info' `
                    -Detail ("{0} | MAC {1} | {2} | speed {3}" -f $ni.NetworkInterfaceType, $ni.GetPhysicalAddress(), (($uni | ForEach-Object { $_.Address.ToString() }) -join ', '), $(try { [string]$ni.Speed } catch { '' }))
            }
        }
        catch { }
        return $r
    }
}

function Get-YWListeningPorts {
    <#
    .SYNOPSIS
        Listening TCP/UDP sockets with owning processes.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Network' -Name 'Get-YWListeningPorts' -Format $Format -Output $Output -Body {
        $r = @()
        $owners = Get-YWProcessOwnerMap
        $conns = @()
        try { $conns = @(Get-NetTCPConnection -State Listen -ErrorAction Stop) }
        catch { $conns = @() }
        if ($conns.Count -eq 0) {
            try {
                foreach ($line in (& netstat.exe -ano 2>$null)) {
                    if ($line -match '^\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING\s+(\d+)') {
                        $r += New-YWResult -Category 'Network' -Check 'Get-YWListeningPorts' -Target ("{0}:{1}" -f $matches[1], $matches[2]) -Status 'Info' -Detail ("PID {0}" -f $matches[3])
                    }
                }
            }
            catch { }
            return $r
        }
        foreach ($c in $conns) {
            $proc = $null
            try { $proc = (Get-Process -Id $c.OwningProcess -ErrorAction Stop).ProcessName } catch { }
            $sid = $owners[[int]$c.OwningProcess]
            $st = 'Info'
            $sev = 'Info'
            if ($c.LocalAddress -notin @('127.0.0.1', '::1') -and (Test-YWSidPrivileged $sid)) {
                $st = 'Info'
            }
            $r += New-YWResult -Category 'Network' -Check 'Get-YWListeningPorts' -Target ("{0}:{1}" -f $c.LocalAddress, $c.LocalPort) -Status $st -Severity $sev `
                -Detail ("Process {0} (PID {1}) owner {2}" -f $proc, $c.OwningProcess, $sid)
        }
        return $r
    }
}

function Get-YWRoutingTable {
    <#
    .SYNOPSIS
        IPv4 routing table.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Network' -Name 'Get-YWRoutingTable' -Format $Format -Output $Output -Body {
        $r = @()
        $rows = 0
        try {
            foreach ($route in (Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop)) {
                $rows++
                $r += New-YWResult -Category 'Network' -Check 'Get-YWRoutingTable' -Target $route.DestinationPrefix -Status 'Info' `
                    -Detail ("next hop {0} ifIndex {1} metric {2}" -f $route.NextHop, $route.ifIndex, $route.RouteMetric)
            }
        }
        catch { }

        if ($rows -eq 0 -and (Test-YWCapability 'RoutePrint')) {
            # Get-NetRoute needs the NetTCPIP module and a reachable CIM server;
            # route.exe reads the same table straight from the IP helper API.
            $inTable = $false
            foreach ($line in @(& route.exe print -4 2>$null)) {
                $text = [string]$line
                if ($text -match '^\s*Network Destination') { $inTable = $true; continue }
                if (-not $inTable) { continue }
                if ($text -notmatch '\S') { if ($rows -gt 0) { break } else { continue } }
                $f = @($text.Trim() -split '\s+')
                if ($f.Count -lt 5) { continue }
                if ($f[0] -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { continue }
                $rows++
                $r += New-YWResult -Category 'Network' -Check 'Get-YWRoutingTable' -Target $f[0] -Status 'Info' `
                    -Detail ("mask {0} gateway {1} interface {2} metric {3} (source: route print)" -f $f[1], $f[2], $f[3], $f[4])
            }
        }

        if ($rows -eq 0) {
            $r += New-YWResult -Category 'Network' -Check 'Get-YWRoutingTable' -Status 'Unknown' -Detail 'Neither Get-NetRoute nor route.exe print returned a routing table.'
        }
        return $r
    }
}

function Get-YWArpTable {
    <#
    .SYNOPSIS
        ARP cache (what the host has been talking to).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Network' -Name 'Get-YWArpTable' -Format $Format -Output $Output -Body {
        $r = @()
        try {
            foreach ($line in (& arp.exe -a 2>$null)) {
                if ($line -match '^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f-]{17})\s+(\w+)') {
                    $r += New-YWResult -Category 'Network' -Check 'Get-YWArpTable' -Target $matches[1] -Status 'Info' `
                        -Detail ("MAC {0} type {1}" -f $matches[2], $matches[3])
                }
            }
        }
        catch {
            $r += New-YWResult -Category 'Network' -Check 'Get-YWArpTable' -Status 'Unknown' -Detail 'arp -a failed.'
        }
        return $r
    }
}


function Get-YWFirewallRules {
    <#
    .SYNOPSIS
        Firewall profile state and overly permissive inbound allow rules.
    .DESCRIPTION
        NetSecurity cmdlets when permitted, netsh advfirewall otherwise.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Network' -Name 'Get-YWFirewallRules' -Format $Format -Output $Output -Body {
        $r = @()
        $gotProfile = $false
        if (Test-YWCapability 'NetFirewall') {
            try {
                foreach ($p in (Get-NetFirewallProfile -ErrorAction Stop)) {
                    $gotProfile = $true
                    $r += New-YWResult -Category 'Network' -Check 'Get-YWFirewallRules' -Target $p.Name -Status 'Info' `
                        -Detail ("Enabled={0} DefaultInbound={1} DefaultOutbound={2} LogBlocked={3}" -f $p.Enabled, $p.DefaultInboundAction, $p.DefaultOutboundAction, $p.LogBlocked)
                    if (-not $p.Enabled) {
                        $r += New-YWResult -Category 'Network' -Check 'Get-YWFirewallRules' -Target $p.Name -Status 'Potentially Vulnerable' -Severity 'Low' `
                            -Detail 'Firewall profile is disabled: every listening service is reachable, which widens the attack surface.'
                    }
                }
            }
            catch { }
        }
        if (-not $gotProfile) {
            $out = @()
            try { $out = @(& netsh.exe advfirewall show allprofiles state 2>$null) } catch { }
            $current = ''
            foreach ($line in $out) {
                $t = $line.Trim()
                if ($t -match '^(Domain|Private|Public) Profile Settings') { $current = $matches[1] }
                if ($t -match '^State\s+(ON|OFF)') {
                    $state = $matches[1]
                    $r += New-YWResult -Category 'Network' -Check 'Get-YWFirewallRules' -Target $(if ($current) { $current } else { 'Profile' }) -Status 'Info' `
                        -Detail ("State={0} (netsh)" -f $state)
                    if ($state -eq 'OFF') {
                        $r += New-YWResult -Category 'Network' -Check 'Get-YWFirewallRules' -Target $(if ($current) { $current } else { 'Profile' }) -Status 'Potentially Vulnerable' -Severity 'Low' `
                            -Detail 'Firewall profile is OFF (netsh): all listening services are reachable.'
                    }
                }
            }
            if ($out.Count -eq 0) {
                $r += New-YWResult -Category 'Network' -Check 'Get-YWFirewallRules' -Target 'Profiles' -Status 'Unknown' -Detail 'Neither Get-NetFirewallProfile nor netsh could report the profile state.'
            }
        }

        $broad = 0
        $ruleCount = 0
        if (Test-YWCapability 'NetFirewall') {
            try {
                $rules = @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction Stop)
                $ruleCount = $rules.Count
                foreach ($rule in $rules) {
                    $pf = $null
                    try { $pf = $rule | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue } catch { }
                    $af = $null
                    try { $af = $rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue } catch { }
                    if ($af -and $af.RemoteAddress -contains 'Any' -and $pf -and ($pf.Protocol -eq 'TCP' -or $pf.Protocol -eq 'UDP') -and ($pf.LocalPort -eq 'Any')) {
                        $broad++
                        $r += New-YWResult -Category 'Network' -Check 'Get-YWFirewallRules' -Target $rule.DisplayName -Status 'Potentially Vulnerable' -Severity 'Low' `
                            -Detail ("Rule allows ANY remote address to ANY {0} local port. Profile: {1}" -f $pf.Protocol, $rule.Profile)
                    }
                }
            }
            catch { }
        }
        else {
            # netsh cannot show remote/local filters in one pass; count the allow rules instead
            try {
                $lines = @(& netsh.exe advfirewall firewall show rule name=all dir=in 2>$null)
                $ruleCount = @($lines | Where-Object { $_ -match '^Rule Name:' }).Count
                $r += New-YWResult -Category 'Network' -Check 'Get-YWFirewallRules' -Target 'Inbound rules' -Status 'Info' `
                    -Detail ("{0} inbound rules reported by netsh (per-rule filters need NetSecurity cmdlets, which are denied to this user)" -f $ruleCount)
            }
            catch { }
        }
        $r += New-YWResult -Category 'Network' -Check 'Get-YWFirewallRules' -Target 'Broad rules' -Status 'Info' -Detail ("{0} overly broad rules detected out of {1} inbound allow rules" -f $broad, $ruleCount)
        return $r
    }
}

function Get-YWWslConfiguration {
    <#
    .SYNOPSIS
        WSL presence and configuration (root access to /mnt/c, interop).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Network' -Name 'Get-YWWslConfiguration' -Format $Format -Output $Output -Body {
        $r = @()
        $wsl = Get-Item "$env:SystemRoot\System32\wsl.exe" -ErrorAction SilentlyContinue
        if (-not $wsl) {
            return (New-YWResult -Category 'Network' -Check 'Get-YWWslConfiguration' -Target 'wsl.exe' -Status 'Info' -Detail 'WSL is not installed on this host.')
        }
        $r += New-YWResult -Category 'Network' -Check 'Get-YWWslConfiguration' -Target 'wsl.exe' -Status 'Info' `
            -Detail ("WSL present ({0})" -f $wsl.VersionInfo.FileVersion)
        $lxss = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss'
        if (Test-Path -ErrorAction SilentlyContinue $lxss) {
            foreach ($d in (Get-ChildItem $lxss -ErrorAction SilentlyContinue)) {
                $p = Get-YWRegValues $d.PSPath
                if (-not $p) { continue }
                $r += New-YWResult -Category 'Network' -Check 'Get-YWWslConfiguration' -Target $d.PSChildName -Status 'Potentially Vulnerable' -Severity 'Low' `
                    -Detail ("Distro='{0}' version={1} basePath={2}. WSL root can read/write the Windows filesystem (interop) - review if this user can start a distro." -f `
                        $p.DistributionName, $p.Version, $p.BasePath)
            }
        }
        return $r
    }
}
