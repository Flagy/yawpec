
# ---------------------------------------------------------------------------
# Region: Users & Groups
# ---------------------------------------------------------------------------


function Get-YWProcessOwnerMap {
    <#
    .SYNOPSIS
        PID -> owner SID map; empty when process ownership cannot be attributed.
    .DESCRIPTION
        Get-Process -IncludeUserName needs SeDebug/elevation on hardened hosts, and
        WMI GetOwnerSid is usually denied as well. An empty map is returned in that
        case and the callers say so instead of guessing.
    #>
    if ($null -eq $script:YWProcCache) { $script:YWProcCache = @{} }
    if ($script:YWProcCache.ContainsKey('POWN')) { return $script:YWProcCache['POWN'] }
    $map = @{}
    if (Test-YWCapability 'ProcessUser') {
        try {
            foreach ($p in (Get-Process -IncludeUserName -ErrorAction Stop)) {
                if (-not $p.UserName) { continue }
                try {
                    $map[[int]$p.Id] = ([System.Security.Principal.NTAccount]::new($p.UserName)).Translate([System.Security.Principal.SecurityIdentifier]).Value
                }
                catch { }
            }
        }
        catch { }
    }
    $script:YWProcCache['POWN'] = $map
    return $map
}


function Get-YWPrivilegedSids {
    <#
    .SYNOPSIS
        SIDs considered privileged (SYSTEM, services, Administrators and friends).
    #>
    if ($null -eq $script:YWProcCache) { $script:YWProcCache = @{} }
    if ($script:YWProcCache.ContainsKey('PRIVSID')) { return $script:YWProcCache['PRIVSID'] }
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($s in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-32-544')) { [void]$set.Add($s) }

    $groups = @('Administrators', 'Remote Desktop Users', 'Backup Operators', 'Power Users', 'Hyper-V Administrators')
    $done = $false
    if (Test-YWCapability 'LocalAccounts') {
        foreach ($g in $groups) {
            try {
                foreach ($m in (Get-LocalGroupMember -Group $g -ErrorAction Stop)) {
                    if ($m.SID) { [void]$set.Add($m.SID.Value) }
                }
                $done = $true
            }
            catch { }
        }
    }
    if (-not $done) {
        foreach ($g in $groups) {
            try {
                $group = [ADSI]("WinNT://$env:COMPUTERNAME/$g,group")
                foreach ($m in $group.Invoke('Members')) {
                    try {
                        $bytes = $m.objectSid
                        if ($bytes) { [void]$set.Add(([System.Security.Principal.SecurityIdentifier]::new($bytes, 0)).Value) }
                    }
                    catch { }
                }
            }
            catch { }
        }
    }
    $script:YWProcCache['PRIVSID'] = $set
    return $set
}

function Test-YWSidPrivileged {
    param([string]$Sid)
    if (-not $Sid) { return $false }
    return (Get-YWPrivilegedSids).Contains($Sid)
}


function Get-YWLocalAccountInfo {
    <#
    .SYNOPSIS
        Local users and groups (Get-LocalUser / Get-LocalGroup, ADSI as fallback).
    #>
    if ($null -eq $script:YWProcCache) { $script:YWProcCache = @{} }
    if ($script:YWProcCache.ContainsKey('ACCT')) { return $script:YWProcCache['ACCT'] }

    $users = @()
    $groups = @()

    if (Test-YWCapability 'LocalAccounts') {
        try {
            foreach ($u in (Get-LocalUser -ErrorAction Stop)) {
                $noPwd = $false
                if ($u.PSObject.Properties.Name -contains 'PasswordRequired') { $noPwd = -not [bool]$u.PasswordRequired }
                $last = ''
                try { if ($u.LastLogon) { $last = ([datetime]$u.LastLogon).ToString('yyyy-MM-dd HH:mm') } } catch { }
                $users += [pscustomobject]@{
                    Name        = [string]$u.Name
                    FullName    = [string]$u.FullName
                    Description = [string]$u.Description
                    Disabled    = (-not [bool]$u.Enabled)
                    LockedOut   = $false
                    NoPwdReq    = $noPwd
                    PwdNeverExp = $false
                    HomeDir     = ''
                    Profile     = ''
                    LastLogin   = $last
                }
            }
        }
        catch { $users = @() }
        try {
            foreach ($g in (Get-LocalGroup -ErrorAction Stop)) {
                $members = @()
                try {
                    foreach ($m in (Get-LocalGroupMember -Group $g.Name -ErrorAction Stop)) {
                        $members += ([string]$m.Name -split '\')[-1]
                    }
                }
                catch { }
                $groups += [pscustomobject]@{ Name = [string]$g.Name; Members = $members }
            }
        }
        catch { $groups = @() }
    }

    if ($users.Count -eq 0 -and $groups.Count -eq 0) {
        try {
            $computer = [ADSI]("WinNT://$env:COMPUTERNAME,computer")
            $computer.Children | ForEach-Object {
                $child = $_
                if ($child.SchemaClassName -eq 'user') {
                    $flags = 0
                    try { $flags = [int]$child.Properties['UserFlags'].Value } catch { }
                    $obj = [pscustomobject]@{
                        Name        = $child.Name
                        FullName    = ''
                        Description = ''
                        Disabled    = (($flags -band 0x2) -ne 0)
                        LockedOut   = (($flags -band 0x10) -ne 0)
                        NoPwdReq    = (($flags -band 0x20) -ne 0)
                        PwdNeverExp = (($flags -band 0x10000) -ne 0)
                        HomeDir     = ''
                        Profile     = ''
                        LastLogin   = ''
                    }
                    try { $obj.Description = [string]$child.Properties['Description'].Value } catch { }
                    try { $obj.FullName = [string]$child.Properties['FullName'].Value } catch { }
                    try { $obj.HomeDir = [string]$child.Properties['HomeDirectory'].Value } catch { }
                    try { $obj.Profile = [string]$child.Properties['Profile'].Value } catch { }
                    try { $obj.LastLogin = [string]$child.Properties['LastLogin'].Value } catch { }
                    $users += $obj
                }
                elseif ($child.SchemaClassName -eq 'group') {
                    $members = @()
                    try {
                        foreach ($m in $child.Invoke('Members')) {
                            $path = [string]$m.ADsPath
                            if ($path) { $members += ($path -split '/')[-1] }
                        }
                    }
                    catch { }
                    $groups += [pscustomobject]@{ Name = $child.Name; Members = $members }
                }
            }
        }
        catch { }
    }

    $script:YWProcCache['ACCT'] = @{ Users = $users; Groups = $groups }
    return $script:YWProcCache['ACCT']
}

function Get-YWLocalUsers {
    <#
    .SYNOPSIS
        Local accounts with flags relevant to escalation (disabled, no password, password never expires).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Users & Groups' -Name 'Get-YWLocalUsers' -Format $Format -Output $Output -Body {
        $r = @()
        $acct = Get-YWLocalAccountInfo
        if ($acct.Users.Count -eq 0) {
            return (New-YWResult -Category 'Users & Groups' -Check 'Get-YWLocalUsers' -Status 'Unknown' -Detail 'Local account enumeration returned nothing.')
        }
        foreach ($u in $acct.Users) {
            $r += New-YWResult -Category 'Users & Groups' -Check 'Get-YWLocalUsers' -Target $u.Name -Status 'Info' `
                -Detail ("Disabled={0} LockedOut={1} NoPasswordRequired={2} PasswordNeverExpires={3} LastLogin={4} Home={5} Profile={6} Desc='{7}'" -f `
                    $u.Disabled, $u.LockedOut, $u.NoPwdReq, $u.PwdNeverExp, $u.LastLogin, $u.HomeDir, $u.Profile, $u.Description)
            if ($u.NoPwdReq -and -not $u.Disabled) {
                $r += New-YWResult -Category 'Users & Groups' -Check 'Get-YWLocalUsers' -Target $u.Name -Status 'Potentially Vulnerable' -Severity 'Medium' `
                    -Detail 'Account allows blank passwords (PASSWD_NOTREQD): try an empty password on every exposed service.'
            }
        }
        return $r
    }
}

function Get-YWLocalGroups {
    <#
    .SYNOPSIS
        Local groups and their members.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Users & Groups' -Name 'Get-YWLocalGroups' -Format $Format -Output $Output -Body {
        $r = @()
        $acct = Get-YWLocalAccountInfo
        if ($acct.Groups.Count -eq 0) {
            return (New-YWResult -Category 'Users & Groups' -Check 'Get-YWLocalGroups' -Status 'Unknown' -Detail 'Local group enumeration returned nothing.')
        }
        foreach ($g in $acct.Groups) {
            if ($g.Members.Count -eq 0) { continue }
            $r += New-YWResult -Category 'Users & Groups' -Check 'Get-YWLocalGroups' -Target $g.Name -Status 'Info' `
                -Detail ('Members: ' + ($g.Members -join ', '))
        }
        return $r
    }
}

function Get-YWPrivilegedGroupMembership {
    <#
    .SYNOPSIS
        Privileged local groups and whether the current user belongs to them.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Users & Groups' -Name 'Get-YWPrivilegedGroupMembership' -Format $Format -Output $Output -Body {
        $r = @()
        $acct = Get-YWLocalAccountInfo
        $priv = @('Administrators', 'Backup Operators', 'Remote Desktop Users', 'Remote Management Users',
            'Hyper-V Administrators', 'Network Configuration Operators', 'Print Operators', 'Server Operators',
            'Account Operators', 'Cryptographic Operators', 'Distributed COM Users', 'Performance Monitor Users',
            'IIS_IUSRS', 'Replicator', 'Guests')
        foreach ($g in $acct.Groups) {
            if ($priv -notcontains $g.Name) { continue }
            $mine = $false
            foreach ($m in $g.Members) {
                if ($m -eq $env:USERNAME -or $m -like "*$env:USERNAME") { $mine = $true }
            }
            $st = 'Info'
            $sev = 'Info'
            if ($mine -and $g.Name -eq 'Administrators') { $st = 'Potentially Vulnerable'; $sev = 'High' }
            elseif ($mine) { $st = 'Potentially Vulnerable'; $sev = 'Medium' }
            $r += New-YWResult -Category 'Users & Groups' -Check 'Get-YWPrivilegedGroupMembership' -Target $g.Name -Status $st -Severity $sev `
                -Detail ("Members: {0} | current user member: {1}" -f ($g.Members -join ', '), $mine)
        }
        return $r
    }
}

function Get-YWLoggedOnUsers {
    <#
    .SYNOPSIS
        Interactive/RDP sessions currently established and who owns running processes.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Users & Groups' -Name 'Get-YWLoggedOnUsers' -Format $Format -Output $Output -Body {
        $r = @()
        try {
            $q = @(& quser.exe 2>$null)
            foreach ($line in ($q | Select-Object -Skip 1)) {
                if ($line.Trim()) {
                    $r += New-YWResult -Category 'Users & Groups' -Check 'Get-YWLoggedOnUsers' -Target 'Session' -Status 'Info' -Detail $line.Trim()
                }
            }
            if ($q.Count -le 1) {
                $r += New-YWResult -Category 'Users & Groups' -Check 'Get-YWLoggedOnUsers' -Target 'quser' -Status 'Info' -Detail 'No interactive session reported.'
            }
        }
        catch {
            $r += New-YWResult -Category 'Users & Groups' -Check 'Get-YWLoggedOnUsers' -Target 'quser' -Status 'Unknown' -Detail 'quser unavailable.'
        }

        $owners = New-Object 'System.Collections.Generic.HashSet[string]'
        if (Test-YWCapability 'ProcessUser') {
            try {
                foreach ($p in (Get-Process -IncludeUserName -ErrorAction Stop)) {
                    if ($p.UserName) { [void]$owners.Add($p.UserName) }
                }
            }
            catch { }
        }
        else {
            # Win32_LogonSession and Get-Process -IncludeUserName both need more rights here
            try {
                foreach ($line in @(& qwinsta.exe 2>$null | Select-Object -Skip 1)) {
                    if ($line -match '^\s*(\S+)\s+(\S+)\s+(\d+)\s+(\S+)') {
                        $who = $matches[2]
                        if ($who -and $who -notin @('Disc', 'No', 'Services', 'Listen')) { [void]$owners.Add($who) }
                    }
                }
            }
            catch { }
        }
        if ($owners.Count -gt 0) {
            $r += New-YWResult -Category 'Users & Groups' -Check 'Get-YWLoggedOnUsers' -Target 'Session owners' -Status 'Info' `
                -Detail (($owners | Sort-Object) -join ', ')
        }
        else {
            $r += New-YWResult -Category 'Users & Groups' -Check 'Get-YWLoggedOnUsers' -Target 'Session owners' -Status 'Unknown' `
                -Detail 'No interactive session and no process ownership available (WMI logon sessions and Get-Process -IncludeUserName are both denied to this user).'
        }
        return $r
    }
}

function Get-YWHomeFolders {
    <#
    .SYNOPSIS
        User profile directories: readable/writable profiles are a lateral or escalation path.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Users & Groups' -Name 'Get-YWHomeFolders' -Format $Format -Output $Output -Body {
        $r = @()
        $me = $env:USERNAME.ToLowerInvariant()
        foreach ($d in (Get-ChildItem 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue)) {
            if ($d.Name -in @('Public', 'Default', 'Default User', 'All Users')) { continue }
            $isMine = ($d.Name.ToLowerInvariant() -eq $me)
            $w = Test-YWPathWritable -Path $d.FullName
            if ($w -and -not $isMine) {
                $r += New-YWResult -Category 'Users & Groups' -Check 'Get-YWHomeFolders' -Target $d.FullName -Status 'Vulnerable' -Severity 'High' `
                    -Detail 'Another user profile directory is writable. Planting a PowerShell profile, startup item or DLL in it waits for that user to log in (verify which user actually loads it).'
            }
            elseif ($w) {
                $r += New-YWResult -Category 'Users & Groups' -Check 'Get-YWHomeFolders' -Target $d.FullName -Status 'Info' `
                    -Detail 'Own profile directory is writable (expected).'
            }
            # PowerShell profile files
            $profiles = @(
                (Join-Path $d.FullName 'Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1'),
                (Join-Path $d.FullName 'Documents\PowerShell\Microsoft.PowerShell_profile.ps1')
            )
            foreach ($p in $profiles) {
                if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $p)) { continue }
                if (Test-YWPathWritable -Path $p) {
                    $r += New-YWResult -Category 'Users & Groups' -Check 'Get-YWHomeFolders' -Target $p -Status 'Potentially Vulnerable' -Severity 'Medium' `
                        -Detail 'PowerShell profile script is writable: code executes when that user starts PowerShell (only useful if a more privileged user does so).'
                }
            }
        }
        # Any startup/profile file inside other profiles with write access
        return $r
    }
}

function Get-YWPasswordPolicy {
    <#
    .SYNOPSIS
        Local account policy (lockout, length, age) - raw output of net accounts.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Users & Groups' -Name 'Get-YWPasswordPolicy' -Format $Format -Output $Output -Body {
        $r = @()
        try { $out = @(& net.exe accounts 2>$null) } catch { $out = @() }
        if ($out.Count -eq 0) {
            return (New-YWResult -Category 'Users & Groups' -Check 'Get-YWPasswordPolicy' -Status 'Unknown' -Detail 'net accounts returned nothing.')
        }
        foreach ($line in $out) {
            if ($line.Trim()) {
                $r += New-YWResult -Category 'Users & Groups' -Check 'Get-YWPasswordPolicy' -Target 'net accounts' -Status 'Info' -Detail $line.Trim()
            }
        }
        return $r
    }
}

function Get-YWClipboard {
    <#
    .SYNOPSIS
        Current clipboard content (may hold credentials copied by the user).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Users & Groups' -Name 'Get-YWClipboard' -Format $Format -Output $Output -Body {
        $r = @()
        $text = $null
        try { $text = Get-Clipboard -Raw -ErrorAction Stop } catch { }
        if ([string]::IsNullOrWhiteSpace($text)) {
            return (New-YWResult -Category 'Users & Groups' -Check 'Get-YWClipboard' -Target 'Clipboard' -Status 'Info' -Detail 'Clipboard is empty or not accessible from this session (STA required).')
        }
        $short = $text.Trim()
        if ($short.Length -gt 400) { $short = $short.Substring(0, 400) + '...' }
        $st = 'Info'
        $sev = 'Info'
        if ($text -match '(?i)(passw|pwd|secret|token|user(name)?\s*:)' -or $text.Length -lt 64) {
            $st = 'Potentially Vulnerable'
            $sev = 'Low'
        }
        return (New-YWResult -Category 'Users & Groups' -Check 'Get-YWClipboard' -Target 'Clipboard' -Status $st -Severity $sev -Detail $short)
    }
}

# ---------------------------------------------------------------------------
# Region: Running processes
# ---------------------------------------------------------------------------


function Get-YWRunningProcesses {
    <#
    .SYNOPSIS
        Process inventory, highlighting third-party images and (when available) privileged owners.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Running Processes' -Name 'Get-YWRunningProcesses' -Format $Format -Output $Output -Body {
        $r = @()
        $procs = @(Get-YWProcessData)
        if ($procs.Count -eq 0) {
            return (New-YWResult -Category 'Running Processes' -Check 'Get-YWRunningProcesses' -Status 'Unknown' -Detail 'No process could be enumerated.')
        }
        $owners = Get-YWProcessOwnerMap
        $mine = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
        $source = $procs[0].Source

        $priv = @()
        if ($owners.Count -gt 0) {
            $priv = @($procs | Where-Object { $owners[[int]$_.Id] -and (Test-YWSidPrivileged $owners[[int]$_.Id]) })
        }

        $detail = "{0} processes running (source: {1})" -f $procs.Count, $source
        if ($owners.Count -gt 0) {
            $detail += ", {0} owned by SYSTEM/LOCAL SERVICE/NETWORK SERVICE/Administrators" -f $priv.Count
        }
        else {
            $detail += ", process owners not attributable with the current rights"
        }
        $r += New-YWResult -Category 'Running Processes' -Check 'Get-YWRunningProcesses' -Target 'Inventory' -Status 'Info' -Detail $detail

        $names = @($procs | ForEach-Object { $_.Name } | Sort-Object -Unique)
        $r += New-YWResult -Category 'Running Processes' -Check 'Get-YWRunningProcesses' -Target 'Unique images' -Status 'Info' -Detail ($names -join ', ')

        foreach ($p in ($priv | Select-Object -First 60)) {
            if (-not $p.Path) { continue }
            $r += New-YWResult -Category 'Running Processes' -Check 'Get-YWRunningProcesses' -Target ("{0} (PID {1})" -f $p.Name, $p.Id) -Status 'Info' `
                -Detail ("{0} | owner {1}" -f $p.Path, $owners[[int]$p.Id])
        }

        # Images outside the Windows directory are the interesting ones for DLL/binary hijacks
        $third = @()
        foreach ($p in $procs) {
            if (-not $p.Path) { continue }
            if ($p.Path -like "$env:SystemRoot*") { continue }
            if ($third -contains $p.Path) { continue }
            $third += $p.Path
        }
        if ($third.Count -gt 0) {
            $r += New-YWResult -Category 'Running Processes' -Check 'Get-YWRunningProcesses' -Target 'Non-Windows images' -Status 'Info' `
                -Detail ("{0} unique images outside {1}: {2}" -f $third.Count, $env:SystemRoot, (($third | Select-Object -First 40) -join ' ; '))
        }
        return $r
    }
}


function Get-YWModifiableProcessBinaries {
    <#
    .SYNOPSIS
        Running binaries (or their directories) writable by the current user.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Running Processes' -Name 'Get-YWModifiableProcessBinaries' -Format $Format -Output $Output -Body {
        $r = @()
        $procs = @(Get-YWProcessData)
        $owners = Get-YWProcessOwnerMap
        $mine = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
        $seen = @{}

        foreach ($p in $procs) {
            $path = $p.Path
            if (-not $path) { continue }
            $key = $path.ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            if ($path -like "$env:USERPROFILE*" -or $path -like "$env:TEMP*") { continue }

            $ownerSid = $owners[[int]$p.Id]
            if ($ownerSid -and $ownerSid -eq $mine) { continue }

            $fileW = Test-YWPathWritable -Path $path
            $dir = Split-Path -Path $path -Parent
            $dirW = $false
            if ($dir) { $dirW = Test-YWPathWritable -Path $dir }
            if (-not ($fileW -or $dirW)) { continue }

            $priv = $false
            if ($ownerSid) { $priv = Test-YWSidPrivileged $ownerSid }
            else { $priv = ($path -like "$env:SystemRoot*" -or $path -like "$env:ProgramFiles*" -or $path -like "${env:ProgramFiles(x86)}*") }

            $st = 'Vulnerable'
            $sev = 'High'
            if (-not $priv) { $st = 'Potentially Vulnerable'; $sev = 'Medium' }
            $what = @()
            if ($fileW) { $what += 'binary writable' }
            if ($dirW) { $what += 'directory writable' }
            $r += New-YWResult -Category 'Running Processes' -Check 'Get-YWModifiableProcessBinaries' -Target ("{0} (PID {1})" -f $p.Name, $p.Id) -Status $st -Severity $sev `
                -Detail ("{0} [{1}] owner={2} privileged={3}. Replacing the binary runs code as that identity on next execution/reboot (Yawpec does not exploit it)." -f `
                    $path, ($what -join ', '), $(if ($ownerSid) { $ownerSid } else { 'unknown (WMI denied)' }), $priv) `
                -Extra @{ Path = $path; Rights = (Get-YWAccessSummary $(if ($dirW) { $dir } else { $path })) }
        }
        if ($r.Count -eq 0) {
            $r += New-YWResult -Category 'Running Processes' -Check 'Get-YWModifiableProcessBinaries' -Target 'Result' -Status 'Secure' `
                -Detail ("No writable process image found among {0} running processes" -f $procs.Count)
        }
        return $r
    }
}


function Get-YWInsecureGuiApplications {
    <#
    .SYNOPSIS
        GUI applications owned by another (possibly privileged) user: classic "insecure GUI app" lead.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Running Processes' -Name 'Get-YWInsecureGuiApplications' -Format $Format -Output $Output -Body {
        $r = @()
        $owners = Get-YWProcessOwnerMap
        if ($owners.Count -eq 0) {
            return (New-YWResult -Category 'Running Processes' -Check 'Get-YWInsecureGuiApplications' -Status 'Unknown' `
                -Detail 'Process ownership is not available (WMI and Get-Process -IncludeUserName are denied), so windows belonging to other users cannot be attributed. Check interactively with Get-Process | Where MainWindowTitle if you get a desktop session.')
        }
        $mine = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
        foreach ($p in (Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle })) {
            $sid = $owners[[int]$p.Id]
            if (-not $sid -or $sid -eq $mine) { continue }
            $priv = Test-YWSidPrivileged $sid
            $r += New-YWResult -Category 'Running Processes' -Check 'Get-YWInsecureGuiApplications' -Target $p.ProcessName -Status 'Potentially Vulnerable' -Severity $(if ($priv) { 'Medium' } else { 'Low' }) `
                -Detail ("Window '{0}' (PID {1}) is owned by SID {2} (privileged={3}). If the window is reachable from this session, its file-open/dialog handling can run code as that user." -f `
                    $p.MainWindowTitle, $p.Id, $sid, $priv)
        }
        return $r
    }
}


function Get-YWProcessCommandLineSecrets {
    <#
    .SYNOPSIS
        Command lines of running processes containing credentials.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Running Processes' -Name 'Get-YWProcessCommandLineSecrets' -Format $Format -Output $Output -Body {
        $r = @()
        $pattern = '(?i)(-p\s|password|passwd|pwd=|/p:|--password|secret|token=|apikey|api_key|sa_password|-u\s+\S+\s+-p)'
        $procs = @(Get-YWProcessData)
        $withCmd = @($procs | Where-Object { $_.CommandLine })
        if ($withCmd.Count -eq 0) {
            return (New-YWResult -Category 'Running Processes' -Check 'Get-YWProcessCommandLineSecrets' -Status 'Unknown' `
                -Detail 'Command lines are not readable: WMI Win32_Process is denied, and neither Get-Process nor tasklist (denied) can return them without elevation.')
        }
        foreach ($p in $withCmd) {
            if ($p.CommandLine -match $pattern) {
                $r += New-YWResult -Category 'Running Processes' -Check 'Get-YWProcessCommandLineSecrets' -Target ("{0} (PID {1})" -f $p.Name, $p.Id) -Status 'Potentially Vulnerable' -Severity 'High' `
                    -Detail ('Command line: ' + $p.CommandLine)
            }
        }
        if ($r.Count -eq 0) {
            $r += New-YWResult -Category 'Running Processes' -Check 'Get-YWProcessCommandLineSecrets' -Target 'Result' -Status 'Secure' `
                -Detail ("{0} command lines inspected, no credential pattern matched" -f $withCmd.Count)
        }
        return $r
    }
}


function Get-YWAccessibleSystemProcesses {
    <#
    .SYNOPSIS
        Privileged processes this user can open with PROCESS_DUP_HANDLE / QUERY_INFORMATION.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Running Processes' -Name 'Get-YWAccessibleSystemProcesses' -Format $Format -Output $Output -Body {
        $r = @()
        Initialize-YWNative
        if (([System.Management.Automation.PSTypeName]'YawpecNative').Type -eq $null) {
            return (New-YWResult -Category 'Running Processes' -Check 'Get-YWAccessibleSystemProcesses' -Status 'Unknown' -Detail 'Native helper could not be compiled (Add-Type blocked?).')
        }
        $owners = Get-YWProcessOwnerMap
        if ($owners.Count -eq 0) {
            return (New-YWResult -Category 'Running Processes' -Check 'Get-YWAccessibleSystemProcesses' -Status 'Unknown' `
                -Detail 'Process ownership cannot be attributed (WMI GetOwnerSid and Get-Process -IncludeUserName are denied), so a privileged process cannot be distinguished from a user process. Re-run from an elevated shell to evaluate handle accessibility.')
        }
        $mine = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
        $tested = 0
        foreach ($p in (Get-YWProcessData)) {
            $sid = $owners[[int]$p.Id]
            if (-not $sid -or $sid -eq $mine) { continue }
            if (-not (Test-YWSidPrivileged $sid)) { continue }
            $tested++
            $dup = $false
            $qry = $false
            try {
                $dup = [YawpecNative]::CanOpenProcessWithDupHandle([int]$p.Id)
                $qry = [YawpecNative]::CanOpenProcessQuery([int]$p.Id)
            }
            catch { continue }
            if ($dup -or $qry) {
                $r += New-YWResult -Category 'Running Processes' -Check 'Get-YWAccessibleSystemProcesses' -Target ("{0} (PID {1})" -f $p.Name, $p.Id) -Status 'Potentially Vulnerable' -Severity 'Medium' `
                    -Detail ("Privileged process (owner {0}) is openable by this user: DupHandle={1} QueryInfo={2}. Review for leaked handles / impersonation opportunities." -f $sid, $dup, $qry)
            }
        }
        if ($r.Count -eq 0) {
            $r += New-YWResult -Category 'Running Processes' -Check 'Get-YWAccessibleSystemProcesses' -Target 'Result' -Status 'Secure' `
                -Detail ("{0} privileged processes tested, none openable with DupHandle or QueryInformation" -f $tested)
        }
        return $r
    }
}

function Get-YWServiceInventory {
    <#
    .SYNOPSIS
        Service inventory from the registry (ImagePath, start type, account, type).
    #>
    if ($null -eq $script:YWProcCache) { $script:YWProcCache = @{} }
    if ($script:YWProcCache.ContainsKey('SVC')) { return $script:YWProcCache['SVC'] }
    $list = @()
    try {
        foreach ($k in (Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction Stop)) {
            $props = Get-YWRegValues $k.PSPath
            if (-not $props) { continue }
            $img = $null
            if ($props.PSObject.Properties.Name -contains 'ImagePath') { $img = [string]$props.ImagePath }
            $obj = $null
            if ($props.PSObject.Properties.Name -contains 'ObjectName') { $obj = [string]$props.ObjectName }
            $list += [pscustomobject]@{
                Name         = $k.PSChildName
                ImagePath    = $img
                ObjectName   = $obj
                Start        = $props.Start
                Type         = $props.Type
                DisplayName  = $props.DisplayName
                KeyPath      = $k.PSPath
            }
        }
    }
    catch { }
    $script:YWProcCache['SVC'] = $list
    return $list
}

function Get-YWServiceAccountLabel {
    param($Svc)
    $acct = $Svc.ObjectName
    if (-not $acct) { return 'LocalSystem (default)' }
    return $acct
}

function Get-YWModifiableServices {
    <#
    .SYNOPSIS
        Services whose binary (or binary directory) is writable by the current user.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Services' -Name 'Get-YWModifiableServices' -Format $Format -Output $Output -Body {
        $r = @()
        $svcs = Get-YWServiceInventory
        if ($svcs.Count -eq 0) {
            return (New-YWResult -Category 'Services' -Check 'Get-YWModifiableServices' -Status 'Unknown' -Detail 'Service registry enumeration returned nothing.')
        }
        foreach ($s in $svcs) {
            if (-not $s.ImagePath) { continue }
            if ($s.ImagePath -match '(?i)svchost\.exe') { continue }   # covered by the ServiceDll check
            $path = Resolve-YWPath $s.ImagePath
            if (-not $path) { continue }
            if ($path -match '^\\SystemRoot\\') { $path = $path -replace '^\\SystemRoot', $env:SystemRoot }
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $path)) { continue }

            $fileW = Test-YWPathWritable -Path $path
            $dirW = $false
            $dir = Split-Path -Path $path -Parent
            if ($dir) { $dirW = Test-YWPathWritable -Path $dir }

            if ($fileW -or $dirW) {
                $acc = Get-YWServiceAccountLabel $s
                $what = @()
                if ($fileW) { $what += 'binary writable' }
                if ($dirW) { $what += 'directory writable' }
                $r += New-YWResult -Category 'Services' -Check 'Get-YWModifiableServices' -Target $s.Name -Status 'Vulnerable' -Severity 'High' `
                    -Detail ("{0} runs as {1}. {2}: {3}" -f $s.Name, $acc, ($what -join ' + '), $path) `
                    -Extra @{ Service = $s.Name; Account = $acc; Binary = $path; Rights = (Get-YWAccessSummary $(if ($dirW) { $dir } else { $path })) }
            }
        }
        return $r
    }
}


function Get-YWUnquotedServicePaths {
    <#
    .SYNOPSIS
        Unquoted service paths containing spaces, with the writability of each truncation candidate.
    .DESCRIPTION
        Windows resolves an unquoted ImagePath like C:\Program Files\My App\svc.exe by trying
        C:\Program.exe, then C:\Program Files\My.exe, ... Only candidates that can be created by
        the current user (writable parent) or that already exist and are writable are reported.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Services' -Name 'Get-YWUnquotedServicePaths' -Format $Format -Output $Output -Body {
        $r = @()
        $tested = 0
        foreach ($s in (Get-YWServiceInventory)) {
            if (-not $s.ImagePath) { continue }
            $img = $s.ImagePath.Trim()
            if ($img.StartsWith('"')) { continue }
            if ($img -notmatch '\s') { continue }
            $tested++

            # Only the executable portion of the command line can be hijacked
            $exe = $img
            $m = [regex]::Match($img, '^(.*?\.(exe|com|bat|cmd))(\s|$)', 'IgnoreCase')
            if ($m.Success) { $exe = $m.Groups[1].Value }
            $exe = [Environment]::ExpandEnvironmentVariables($exe)
            if ($exe -notmatch '^[A-Za-z]:\\') { continue }

            $writable = @()
            for ($i = 1; $i -lt $exe.Length; $i++) {
                if ($exe[$i] -ne ' ') { continue }
                $prefix = $exe.Substring(0, $i)
                if ($prefix -notmatch '^[A-Za-z]:\.+') { continue }
                $candidate = $prefix + '.exe'
                if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $candidate) {
                    if (Test-YWPathWritable -Path $candidate) { $writable += ($candidate + ' [exists, writable]') }
                }
                else {
                    $parent = Split-Path -Path $candidate -Parent
                    if ($parent -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $parent) -and (Test-YWPathWritable -Path $parent)) {
                        $writable += ($candidate + ' [creatable]')
                    }
                }
            }

            $acc = Get-YWServiceAccountLabel $s
            if ($writable.Count -gt 0) {
                $r += New-YWResult -Category 'Services' -Check 'Get-YWUnquotedServicePaths' -Target $s.Name -Status 'Vulnerable' -Severity 'High' `
                    -Detail ("Unquoted path with spaces: {0} (runs as {1}). Writable truncation candidate(s): {2}" -f $img, $acc, ($writable -join ', ')) `
                    -Extra @{ Service = $s.Name; ImagePath = $img; Account = $acc }
            }
        }
        if ($r.Count -eq 0) {
            if ($tested -eq 0) {
                $r += New-YWResult -Category 'Services' -Check 'Get-YWUnquotedServicePaths' -Target 'Result' -Status 'Secure' `
                    -Detail 'No service has an unquoted ImagePath containing a space.'
            }
            else {
                $r += New-YWResult -Category 'Services' -Check 'Get-YWUnquotedServicePaths' -Target 'Result' -Status 'Secure' `
                    -Detail ("{0} unquoted ImagePath value(s) containing spaces were evaluated; none has a truncation candidate that this user can create or write (svchost.exe style paths resolve to the real binary first)." -f $tested)
            }
        }
        return $r
    }
}


function Get-YWServiceSddl {
    <#
    .SYNOPSIS
        Service DACL in SDDL form: sc.exe sdshow, else the Security value of the service key.
    #>
    param($Service)
    if (Test-YWCapability 'ScmCli') {
        try {
            $raw = @(& sc.exe sdshow $Service.Name 2>$null)
            $line = $raw | Where-Object { $_ -match 'D:' } | Select-Object -First 1
            if ($line) { return [pscustomobject]@{ Sddl = $line.Trim(); Source = 'sc.exe sdshow' } }
        }
        catch { }
    }
    try {
        $blob = (Get-ItemProperty -LiteralPath (Join-Path $Service.KeyPath 'Security') -Name 'Security' -ErrorAction Stop).Security
        if ($blob -is [byte[]] -and $blob.Length -gt 20) {
            $rsd = New-Object -TypeName System.Security.AccessControl.RawSecurityDescriptor -ArgumentList $blob, 0
            $sddl = $rsd.GetSddlForm([System.Security.AccessControl.AccessControlSections]::All)
            if ($sddl) { return [pscustomobject]@{ Sddl = $sddl; Source = 'registry Security blob' } }
        }
    }
    catch { }
    return $null
}


function Get-YWServicePermissions {
    <#
    .SYNOPSIS
        Service DACLs that grant the current user configuration rights.
    .DESCRIPTION
        Uses sc.exe sdshow when the SCM is reachable, otherwise the binary security
        descriptor stored in HKLM\SYSTEM\CurrentControlSet\Services\<name>\Security.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Services' -Name 'Get-YWServicePermissions' -Format $Format -Output $Output -Body {
        $r = @()
        $isAdmin = Test-YWIsAdmin
        $svcs = @(Get-YWServiceInventory)
        $inspected = 0
        $source = ''
        foreach ($s in $svcs) {
            $d = Get-YWServiceSddl -Service $s
            if (-not $d) { continue }
            $inspected++
            if (-not $source) { $source = $d.Source }
            $mask = 0
            try { $mask = Get-YWSddlAccessForCurrentUser -Sddl $d.Sddl } catch { continue }
            if (Test-YWMaskHasServiceControl -Mask $mask) {
                $st = 'Vulnerable'
                $sev = 'High'
                $note = 'Current user can reconfigure the service (ImagePath change, DACL rewrite or stop/start): a standard service escalation path.'
                if ($isAdmin) { $st = 'Info'; $sev = 'Info'; $note = 'Current user (administrator) can reconfigure the service - expected for admins.' }
                $r += New-YWResult -Category 'Services' -Check 'Get-YWServicePermissions' -Target $s.Name -Status $st -Severity $sev `
                    -Detail ("{0} | account {1} | granted mask 0x{2:X}. {3}" -f $s.Name, (Get-YWServiceAccountLabel $s), $mask, $note) `
                    -Extra @{ SDDL = $d.Sddl; Source = $d.Source }
            }
        }
        if ($inspected -eq 0) {
            $r += New-YWResult -Category 'Services' -Check 'Get-YWServicePermissions' -Status 'Unknown' `
                -Detail ("Service DACLs are not readable: {0} registered services, sc.exe sdshow denied and no Security blob readable. Service configuration rights are still inferred from the service key ACL, see Get-YWServiceRegistryPermissions." -f $svcs.Count)
        }
        else {
            $r += New-YWResult -Category 'Services' -Check 'Get-YWServicePermissions' -Target 'DACL coverage' -Status 'Info' `
                -Detail ("{0} of {1} service DACLs inspected (source: {2})" -f $inspected, $svcs.Count, $source)
        }
        return $r
    }
}

function Get-YWServiceRegistryPermissions {
    <#
    .SYNOPSIS
        Writable service registry keys (ImagePath tampering).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Services' -Name 'Get-YWServiceRegistryPermissions' -Format $Format -Output $Output -Body {
        $r = @()
        $isAdmin = Test-YWIsAdmin
        foreach ($s in (Get-YWServiceInventory)) {
            if (Test-YWRegistryWritable -Key $s.KeyPath) {
                $st = 'Vulnerable'
                $sev = 'High'
                $note = 'Service key is writable: ImagePath / ObjectName / ServiceDll can be changed to run code as the service account.'
                if ($isAdmin) { $st = 'Info'; $sev = 'Info'; $note = 'Administrator can edit the service key (expected).' }
                $rightsText = ''
                $regRights = Get-YWRegistryAccess -Key $s.KeyPath
                if ($regRights) { $rightsText = (($regRights | Sort-Object) -join ', ') }
                $r += New-YWResult -Category 'Services' -Check 'Get-YWServiceRegistryPermissions' -Target $s.Name -Status $st -Severity $sev `
                    -Detail ("{0} runs as {1}. {2}" -f $s.Name, (Get-YWServiceAccountLabel $s), $note) `
                    -Extra @{ Key = $s.KeyPath; Rights = $rightsText }
            }
        }
        return $r
    }
}


function Get-YWServiceRecoveryActions {
    <#
    .SYNOPSIS
        Service failure command lines (sc qfailure, or the FailureCommand registry value) and their writability.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Services' -Name 'Get-YWServiceRecoveryActions' -Format $Format -Output $Output -Body {
        $r = @()
        $useSc = Test-YWCapability 'ScmCli'
        $inspected = 0
        $found = 0
        foreach ($s in (Get-YWServiceInventory)) {
            if ($s.Type -and ([int]$s.Type -band 0x30)) { continue }   # kernel/FS drivers have no recovery actions
            $inspected++
            $cmds = @()
            if ($useSc) {
                $out = @()
                try { $out = @(& sc.exe qfailure $s.Name 2>$null) } catch { }
                foreach ($line in $out) {
                    if ($line -match ':\s*"?[A-Za-z]:\\') {
                        $val = ($line -split ':\s*', 2)[1]
                        if ($val -and $val.Trim()) { $cmds += $val.Trim() }
                    }
                }
            }
            else {
                $fc = Get-YWRegValue $s.KeyPath 'FailureCommand'
                if ($fc) { $cmds += [string]$fc }
            }
            foreach ($c in ($cmds | Sort-Object -Unique)) {
                $path = Resolve-YWPath $c
                if (-not $path) { continue }
                $found++
                $w = Test-YWPathWritable -Path $path
                $dir = Split-Path -Path $path -Parent
                $dw = $false
                if ($dir) { $dw = Test-YWPathWritable -Path $dir }
                if ($w -or $dw) {
                    $r += New-YWResult -Category 'Services' -Check 'Get-YWServiceRecoveryActions' -Target $s.Name -Status 'Vulnerable' -Severity 'High' `
                        -Detail ("Recovery action for {0} points to a writable path: {1} (account {2}). A service failure executes this binary as that account." -f $s.Name, $path, (Get-YWServiceAccountLabel $s))
                }
                else {
                    $r += New-YWResult -Category 'Services' -Check 'Get-YWServiceRecoveryActions' -Target $s.Name -Status 'Info' `
                        -Detail ("Recovery command: {0} (not writable)" -f $path)
                }
            }
        }
        if ($found -eq 0) {
            $r += New-YWResult -Category 'Services' -Check 'Get-YWServiceRecoveryActions' -Target 'Result' -Status 'Secure' `
                -Detail ("No recovery command configured on the {0} services inspected (source: {1})" -f $inspected, $(if ($useSc) { 'sc.exe qfailure' } else { 'registry FailureCommand; sc.exe qfailure is denied' }))
        }
        return $r
    }
}

function Get-YWServiceDllHijacking {
    <#
    .SYNOPSIS
        svchost ServiceDll / host binaries writable by the current user.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Services' -Name 'Get-YWServiceDllHijacking' -Format $Format -Output $Output -Body {
        $r = @()
        $inspected = 0
        $hits = 0
        foreach ($s in (Get-YWServiceInventory)) {
            $paramKey = Join-Path $s.KeyPath 'Parameters'
            $dll = Get-YWRegValue $paramKey 'ServiceDll'
            if (-not $dll) { continue }
            $path = Resolve-YWPath $dll
            if (-not $path) { continue }
            $inspected++
            $w = Test-YWPathWritable -Path $path
            $dir = Split-Path -Path $path -Parent
            $dw = $false
            if ($dir) { $dw = Test-YWPathWritable -Path $dir }
            if ($w -or $dw) {
                $hits++
                $what = @()
                if ($w) { $what += 'DLL writable' }
                if ($dw) { $what += 'DLL directory writable' }
                $r += New-YWResult -Category 'Services' -Check 'Get-YWServiceDllHijacking' -Target $s.Name -Status 'Vulnerable' -Severity 'High' `
                    -Detail ("ServiceDll of {0} is writable ({1}: {2}) and the service runs as {3}: replacing the DLL executes code in that process." -f $s.Name, $path, ($what -join ', '), (Get-YWServiceAccountLabel $s)) `
                    -Extra @{ ServiceDll = $path; Rights = (Get-YWAccessSummary -Path $path) }
            }
        }
        if ($hits -eq 0) {
            $r += New-YWResult -Category 'Services' -Check 'Get-YWServiceDllHijacking' -Target 'Result' -Status 'Secure' `
                -Detail ("None of the {0} ServiceDll paths is writable by the current user." -f $inspected)
        }
        else {
            $r += New-YWResult -Category 'Services' -Check 'Get-YWServiceDllHijacking' -Target 'Scope' -Status 'Info' `
                -Detail ("{0} writable ServiceDll path(s) out of {1} inspected" -f $hits, $inspected)
        }
        return $r
    }
}

function Get-YWThirdPartyServiceVectors {
    <#
    .SYNOPSIS
        Third-party / non-Windows service binaries (writable directories, product-specific leads).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Services' -Name 'Get-YWThirdPartyServiceVectors' -Format $Format -Output $Output -Body {
        $r = @()
        $watch = @(
            @{ Match = 'VS Standard Collector|DiagnosticsHub'; Note = 'Visual Studio diagnostic collector service (known writable-file replacement vector).' },
            @{ Match = 'snort'; Note = 'Snort service: check the dynamic preprocessor directory ACLs (documented DLL planting path).' },
            @{ Match = 'checkmk|check_mk'; Note = 'Checkmk Windows agent: review the repair/update path ACLs.' },
            @{ Match = 'Veeam'; Note = 'Veeam Backup & Replication: CVE-2023-27532 (SYSTEM via TCP 9401) - verify version before use.' },
            @{ Match = 'ADSelfService'; Note = 'ADSelfService Plus: review the SAML service and its config ACLs.' },
            @{ Match = 'jenkins'; Note = 'Jenkins agent/controller: check the service account boundary and workspace ACLs.' },
            @{ Match = 'Openfire'; Note = 'Openfire: embedded database credentials in the install directory.' }
        )
        $count = 0
        foreach ($s in (Get-YWServiceInventory)) {
            if (-not $s.ImagePath) { continue }
            $path = Resolve-YWPath $s.ImagePath
            if (-not $path) { continue }
            if ($path -match '(?i)\\Windows\\(System32|SysWOW64|WinSxS)\\') { continue }
            if ($path -match '(?i)svchost\.exe') { continue }
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $path)) { continue }
            $count++
            $dir = Split-Path -Path $path -Parent
            $dw = $false
            if ($dir) { $dw = Test-YWPathWritable -Path $dir }
            $note = ''
            foreach ($w in $watch) {
                if ($s.Name -match $w.Match -or $path -match $w.Match) { $note = $w.Note }
            }
            $r += New-YWResult -Category 'Services' -Check 'Get-YWThirdPartyServiceVectors' -Target $s.Name -Status $(if ($dw) { 'Potentially Vulnerable' } else { 'Info' }) `
                -Severity $(if ($dw) { 'Medium' } else { 'Info' }) `
                -Detail ("{0} | account {1} | directory writable: {2}{3}" -f $path, (Get-YWServiceAccountLabel $s), $dw, $(if ($note) { ' | ' + $note } else { '' }))
        }
        $r += New-YWResult -Category 'Services' -Check 'Get-YWThirdPartyServiceVectors' -Target 'Summary' -Status 'Info' `
            -Detail ("{0} non-Windows service binaries inventoried" -f $count)
        return $r
    }
}

function Get-YWDriverInventory {
    <#
    .SYNOPSIS
        Kernel drivers: third-party, unsigned or writable images.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Services' -Name 'Get-YWDriverInventory' -Format $Format -Output $Output -Body {
        $r = @()
        $drivers = @(Get-YWServiceInventory | Where-Object { $_.Type -and ([int]$_.Type -band 0x1) })
        $r += New-YWResult -Category 'Services' -Check 'Get-YWDriverInventory' -Target 'Summary' -Status 'Info' `
            -Detail ("{0} kernel/FS driver services registered" -f $drivers.Count)

        $third = 0
        foreach ($d in $drivers) {
            if (-not $d.ImagePath) { continue }
            $path = Resolve-YWPath $d.ImagePath
            if (-not $path) { continue }
            if ($path -match '(?i)^\\SystemRoot') { $path = $path -replace '^\\SystemRoot', $env:SystemRoot }
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $path)) { continue }
            $inbox = ($path -match '(?i)\\Windows\\(System32|SysWOW64)\\drivers\\')
            $w = Test-YWPathWritable -Path $path
            if ($w) {
                $r += New-YWResult -Category 'Services' -Check 'Get-YWDriverInventory' -Target $d.Name -Status 'Vulnerable' -Severity 'Critical' `
                    -Detail ("Driver image is writable by the current user: {0}. A replaced kernel driver loads with SYSTEM rights on reboot/load." -f $path)
                continue
            }
            if (-not $inbox) {
                $third++
                $sig = $null
                try { $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop } catch { }
                $sigStatus = 'unknown'
                $sigName = ''
                if ($sig) {
                    $sigStatus = [string]$sig.Status
                    try { if ($sig.SignerCertificate) { $sigName = [string]$sig.SignerCertificate.Subject } } catch { }
                }
                # Inbox / DriverStore images are catalog signed: Get-AuthenticodeSignature
                # reports NotSigned for them, which is not a finding.
                $catalogSigned = ($path -match '(?i)\\DriverStore\\FileRepository\\') -or ($sigStatus -eq 'Valid')
                $status = 'Info'
                $sev = 'Info'
                $why = 'third-party image, catalog signed'
                if (-not $catalogSigned) {
                    $status = 'Potentially Vulnerable'
                    $sev = 'Medium'
                    $why = 'unsigned image outside the DriverStore'
                }
                $r += New-YWResult -Category 'Services' -Check 'Get-YWDriverInventory' -Target $d.Name -Status $status -Severity $sev `
                    -Detail ("Third-party driver {0} | signature {1} | account {2} | {3}" -f $path, $sigStatus, (Get-YWServiceAccountLabel $d), $why) `
                    -Extra @{ Signer = $sigName; Directory = (Split-Path -Path $path -Parent) }
            }
        }
        $r += New-YWResult -Category 'Services' -Check 'Get-YWDriverInventory' -Target 'Third-party' -Status 'Info' `
            -Detail ("{0} driver images outside the inbox drivers directory" -f $third)
        return $r
    }
}

# ---------------------------------------------------------------------------
# Region: Scheduled tasks & autoruns
# ---------------------------------------------------------------------------


function Get-YWScheduledTasks {
    <#
    .SYNOPSIS
        Scheduled task actions: writable binaries, unquoted paths and writable task definitions.
    .DESCRIPTION
        Task XML files are only parsed when System32\Tasks is readable; otherwise the
        action, the principal and the state come from schtasks.exe /query /fo csv /v.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Scheduled Tasks' -Name 'Get-YWScheduledTasks' -Format $Format -Output $Output -Body {
        $r = @()
        $actions = @()
        $taskRoot = Join-Path $env:SystemRoot 'System32\Tasks'

        if (Test-YWCapability 'TaskXml') {
            foreach ($file in @(Get-ChildItem -LiteralPath $taskRoot -Recurse -File -ErrorAction SilentlyContinue)) {
                if ($file.Length -gt 1MB) { continue }
                $xml = $null
                try { [xml]$xml = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop } catch { continue }
                if (-not $xml.Task) { continue }
                $principal = ''
                $runLevel = ''
                try { $principal = [string]$xml.Task.Principals.Principal.UserId } catch { }
                try { $runLevel = [string]$xml.Task.Principals.Principal.RunLevel } catch { }
                foreach ($a in @($xml.Task.Actions.Exec)) {
                    if (-not $a.Command) { continue }
                    $actions += [pscustomobject]@{
                        Name      = [string]$file.FullName.Replace($taskRoot, '')
                        Command   = [string]$a.Command
                        Arguments = [string]$a.Arguments
                        User      = $principal
                        RunLevel  = $runLevel
                        File      = [string]$file.FullName
                        Source    = 'Task XML'
                    }
                }
            }
        }

        if ($actions.Count -eq 0 -and (Test-YWCapability 'TaskCsv')) {
            $csv = @()
            try { $csv = @(& schtasks.exe /query /fo csv /v 2>$null) } catch { }
            if ($csv.Count -gt 1) {
                $rows = @($csv | ConvertFrom-Csv)
                foreach ($row in $rows) {
                    $run = [string]$row.'Task To Run'
                    if (-not $run) { continue }
                    if ($run -in @('N/A', 'COM handler')) { continue }

                    $cmd = $run
                    $args2 = ''
                    if ($run.StartsWith('"')) {
                        $closing = $run.IndexOf('"', 1)
                        if ($closing -gt 0) {
                            $cmd = $run.Substring(1, $closing - 1).Trim()
                            $args2 = $run.Substring($closing + 1).Trim()
                        }
                    }
                    else {
                        $m = [regex]::Match($run, '^(.*?\.(exe|com|bat|cmd|vbs|ps1))(\s+(.*))?$', 'IgnoreCase')
                        if ($m.Success) {
                            $cmd = $m.Groups[1].Value
                            $args2 = $m.Groups[4].Value
                        }
                        else {
                            $bits = $run -split ' ', 2
                            $cmd = $bits[0]
                            if ($bits.Count -gt 1) { $args2 = $bits[1] }
                        }
                    }
                    $actions += [pscustomobject]@{
                        Name      = [string]$row.TaskName
                        Command   = $cmd
                        Arguments = $args2
                        User      = [string]$row.'Run As User'
                        RunLevel  = ''
                        File      = ''
                        Source    = 'schtasks.exe'
                    }
                }
            }
        }

        if ($actions.Count -eq 0) {
            return (New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWScheduledTasks' -Status 'Unknown' `
                -Detail 'Neither the task definition files nor schtasks.exe output could be read with the current rights.')
        }
        $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWScheduledTasks' -Target 'Inventory' -Status 'Info' `
            -Detail ("{0} task actions parsed (source: {1})" -f $actions.Count, $actions[0].Source)

        $seen = @{}
        foreach ($t in $actions) {
            $cmd = $t.Command
            if (-not $cmd) { continue }

            $path = Resolve-YWPath $cmd
            if (-not $path) { continue }
            $key = $path.ToLowerInvariant()
            if ($seen.ContainsKey($key + '|' + $t.User)) { continue }
            $seen[$key + '|' + $t.User] = $true

            $systemRun = ($t.User -match '(?i)(SYSTEM|LocalService|NetworkService|S-1-5-18)')
            $selfRun = (Test-YWIsCurrentUserPrincipal -Name $t.User)
            $fileW = $false
            $dirW = $false
            if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $path) { $fileW = Test-YWPathWritable -Path $path }
            $dir = Split-Path -Path $path -Parent
            if ($dir) { $dirW = Test-YWPathWritable -Path $dir }

            if ($fileW -or $dirW) {
                $what = @()
                if ($fileW) { $what += 'binary writable' }
                if ($dirW) { $what += 'directory writable' }
                $st = 'Vulnerable'
                $sev = 'High'
                if ($selfRun) { $st = 'Info'; $sev = 'Low' }
                elseif (-not $systemRun) { $st = 'Potentially Vulnerable'; $sev = 'Medium' }
                $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWScheduledTasks' -Target $t.Name -Status $st -Severity $sev `
                    -Detail ("Action '{0} {1}' ({2}) runs as {3}. Task action is {4}: replacing it executes code as that account.{5}" -f `
                        $cmd, $t.Arguments, $path, $(if ($t.User) { $t.User } else { 'unknown' }), ($what -join ' + '), $(if ($selfRun) { ' The principal is this same user, so this is persistence rather than privilege escalation.' } else { '' })) `
                    -Extra @{ Task = $t.Name; Command = $cmd; Arguments = $t.Arguments; User = $t.User; RunLevel = $t.RunLevel; Rights = (Get-YWAccessSummary $(if ($dirW) { $dir } else { $path })) }
                continue
            }

            # Unquoted action with spaces in a path: check the truncation candidates
            if ($cmd -notmatch '^"' -and $cmd -match '\s' -and $cmd -match '^[A-Za-z]:\\') {
                $bad = @()
                for ($i = 1; $i -lt $cmd.Length; $i++) {
                    if ($cmd[$i] -ne ' ') { continue }
                    $prefix = $cmd.Substring(0, $i)
                    if ($prefix -notmatch '^[A-Za-z]:\.+') { continue }
                    $cand = $prefix + '.exe'
                    if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $cand)) {
                        $parent = Split-Path -Path $cand -Parent
                        if ($parent -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $parent) -and (Test-YWPathWritable -Path $parent)) { $bad += ($cand + ' [creatable]') }
                    }
                    elseif (Test-YWPathWritable -Path $cand) { $bad += ($cand + ' [exists, writable]') }
                }
                if ($bad.Count -gt 0) {
                    $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWScheduledTasks' -Target $t.Name -Status $(if ($selfRun) { 'Info' } else { 'Vulnerable' }) -Severity $(if ($selfRun) { 'Low' } elseif ($systemRun) { 'High' } else { 'Medium' }) `
                        -Detail ("Unquoted task action '{0}' runs as {1}. Writable truncation candidate(s): {2}" -f $cmd, $(if ($t.User) { $t.User } else { 'unknown' }), ($bad -join ', '))
                }
            }

            # Write access to the task definition itself (only visible with readable task files)
            if ($t.File -and (Test-YWPathWritable -Path $t.File)) {
                $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWScheduledTasks' -Target $t.Name -Status 'Vulnerable' -Severity 'High' `
                    -Detail ("Task definition file is writable: {0}. The action can be replaced by an arbitrary command." -f $t.File)
            }
        }
        return $r
    }
}

function Get-YWModifiableRegistryAutoruns {
    <#
    .SYNOPSIS
        Run/RunOnce/autorun registry values and whether their target or key is writable.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Scheduled Tasks' -Name 'Get-YWModifiableRegistryAutoruns' -Format $Format -Output $Output -Body {
        $r = @()
        $keys = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices',
            'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
        )
        foreach ($k in $keys) {
            if (-not (Test-Path -ErrorAction SilentlyContinue $k)) { continue }
            $vals = Get-YWRegValues $k
            if (-not $vals) { continue }
            $keyW = Test-YWRegistryWritable -Key $k
            $isWinKey = ($k -like '*CurrentVersion\Windows')
            foreach ($p in $vals.PSObject.Properties) {
                if ($p.Name -like 'PS*') { continue }
                # The CurrentVersion\Windows key holds ~20 settings unrelated to
                # autostart; only the AppInit values are relevant here and their
                # ACLs are analysed by Get-YWAppInitDlls.
                if ($isWinKey -and $p.Name -notin @('AppInit_DLLs', 'LoadAppInit_DLLs')) { continue }
                $st = 'Info'
                $sev = 'Info'
                $notes = @()
                if ($p.Name -eq 'AppInit_DLLs' -and ([string]$p.Value).Trim()) {
                    $notes += 'AppInit_DLLs is populated: it injects into every process that loads user32.dll (see Get-YWAppInitDlls for the ACLs).'
                }
                if ($p.Name -eq 'LoadAppInit_DLLs') {
                    $notes += ("LoadAppInit_DLLs={0} (1 enables the AppInit list)." -f $p.Value)
                }
                $target = Resolve-YWPath ([string]$p.Value)
                $targetW = $false
                if ($target -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $target)) { $targetW = Test-YWPathWritable -Path $target }
                if ($targetW) {
                    $st = 'Vulnerable'
                    $sev = 'High'
                    $notes += 'Autostart binary is writable by the current user.'
                }
                if ($keyW -and $k -like 'HKLM*') {
                    $st = 'Vulnerable'
                    $sev = 'High'
                    $notes += 'Autostart registry key is writable by the current user.'
                }
                if ($st -ne 'Info') {
                    $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWModifiableRegistryAutoruns' -Target ("$k\$($p.Name)") -Status $st -Severity $sev `
                        -Detail ("Value: {0}. {1}" -f $p.Value, ($notes -join ' '))
                }
                else {
                    $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWModifiableRegistryAutoruns' -Target ("$k\$($p.Name)") -Status 'Info' -Detail ([string]$p.Value)
                }
            }
        }
        return $r
    }
}

function Get-YWStartupFolders {
    <#
    .SYNOPSIS
        Startup folders (all users + per user) and write access to other users' folders.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Scheduled Tasks' -Name 'Get-YWStartupFolders' -Format $Format -Output $Output -Body {
        $r = @()
        $allUsers = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"
        $folders = @($allUsers)
        foreach ($u in (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) {
            $folders += (Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')
        }
        $profileRoot = ''
        if ($env:USERPROFILE) { $profileRoot = $env:USERPROFILE.TrimEnd('\').ToLowerInvariant() }

        foreach ($f in ($folders | Sort-Object -Unique)) {
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $f)) { continue }
            $lowF = $f.ToLowerInvariant()
            $isMine = ($profileRoot -and $lowF.StartsWith($profileRoot + '\'))
            $w = Test-YWPathWritable -Path $f
            $items = @(Get-ChildItem -LiteralPath $f -Force -ErrorAction SilentlyContinue)

            if ($w) {
                if ($isMine) {
                    # Belongs to this user: whatever runs from it, runs with the
                    # rights the user already has. Persistence, not escalation.
                    $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWStartupFolders' -Target $f -Status 'Info' -Severity 'Info' `
                        -Detail ("Current user's own Startup folder is writable ({0} item(s)). Anything dropped there runs as this same user on logon: useful for persistence, not for privilege escalation." -f $items.Count)
                }
                elseif ($f -ieq $allUsers) {
                    $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWStartupFolders' -Target $f -Status 'Potentially Vulnerable' -Severity 'Medium' `
                        -Detail ("All Users Startup folder is writable ({0} item(s)). An item dropped here is executed for every interactive logon, including administrators." -f $items.Count)
                }
                else {
                    $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWStartupFolders' -Target $f -Status 'Potentially Vulnerable' -Severity 'Medium' `
                        -Detail ("Startup folder of another user is writable ({0} item(s)). An item dropped here executes when that user logs on." -f $items.Count)
                }
            }

            if (-not $isMine) {
                foreach ($i in $items) {
                    if (Test-YWPathWritable -Path $i.FullName) {
                        $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWStartupFolders' -Target $i.FullName -Status 'Potentially Vulnerable' -Severity 'Medium' `
                            -Detail 'Startup item outside the current user profile is writable by this user.'
                    }
                }
            }
        }

        if ($r.Count -eq 0) {
            $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWStartupFolders' -Target 'Result' -Status 'Secure' `
                -Detail 'No Startup folder writable by this user was found outside the current user profile.'
        }
        return $r
    }
}

function Get-YWLogonScripts {
    <#
    .SYNOPSIS
        Winlogon shell/userinit, logon scripts and IFEO debugger hijacks.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Scheduled Tasks' -Name 'Get-YWLogonScripts' -Format $Format -Output $Output -Body {
        $r = @()
        $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        foreach ($name in @('Shell', 'Userinit', 'Taskman', 'AppSetup')) {
            $v = Get-YWRegValue $winlogon $name
            if (-not $v) { continue }
            $path = Resolve-YWPath ((($v -split ',')[0]).Trim())
            $w = $false
            if ($path -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $path)) { $w = Test-YWPathWritable -Path $path }
            $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWLogonScripts' -Target ("Winlogon\$name") -Status $(if ($w) { 'Vulnerable' } else { 'Info' }) `
                -Severity $(if ($w) { 'High' } else { 'Info' }) -Detail ("{0} = {1} (writable: {2})" -f $name, $v, $w)
        }

        $envKey = 'HKCU:\Environment'
        $ls = Get-YWRegValue $envKey 'UserInitMprLogonScript'
        if ($ls) {
            $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWLogonScripts' -Target 'UserInitMprLogonScript' -Status 'Potentially Vulnerable' -Severity 'Medium' `
                -Detail ("Logon script configured for the current user: {0}" -f $ls)
        }

        # IFEO debugger hijacks
        $ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
        foreach ($k in (Get-ChildItem $ifeo -ErrorAction SilentlyContinue)) {
            $dbg = Get-YWRegValue $k.PSPath 'Debugger'
            if (-not $dbg) { continue }
            $path = Resolve-YWPath $dbg
            $w = $false
            if ($path -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $path)) { $w = Test-YWPathWritable -Path $path }
            $keyW = Test-YWRegistryWritable -Key $k.PSPath
            $st = 'Info'
            $sev = 'Info'
            if ($w -or $keyW) { $st = 'Vulnerable'; $sev = 'High' }
            $r += New-YWResult -Category 'Scheduled Tasks' -Check 'Get-YWLogonScripts' -Target ('IFEO\' + $k.PSChildName) -Status $st -Severity $sev `
                -Detail ("Debugger = {0} (writable: {1}, key writable: {2})" -f $dbg, $w, $keyW)
        }
        return $r
    }
}
