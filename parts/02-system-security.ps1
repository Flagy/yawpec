
# ---------------------------------------------------------------------------
# Region: small generic helpers used by the checks
# ---------------------------------------------------------------------------

function Get-YWRegValue {
    param([string]$Path, [string]$Name)
    try {
        $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    }
    catch { return $null }
}

function Get-YWRegValues {
    param([string]$Path)
    try { return Get-ItemProperty -Path $Path -ErrorAction Stop } catch { return $null }
}

function Format-YWSize {
    param([double]$Bytes)
    if ($Bytes -gt 1GB) { return ('{0:N2} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -gt 1MB) { return ('{0:N2} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -gt 1KB) { return ('{0:N2} KB' -f ($Bytes / 1KB)) }
    return ('{0} B' -f $Bytes)
}

# ---------------------------------------------------------------------------
# Region: Provider capabilities
#
# Windows hosts can deny WMI/CIM, the Service Control Manager, tasklist,
# systeminfo or the event log to an unprivileged user (this is common on
# hardened builds). Every collector below first probes the native provider and
# falls back to registry / filesystem / command line sources, or reports that
# the data is unavailable with the current rights. Nothing is ever written.
# ---------------------------------------------------------------------------

function Test-YWCapability {
    <#
    .SYNOPSIS
        Cached availability probe for a Windows data provider.
    #>
    param([Parameter(Mandatory)][string]$Name)
    if ($null -eq $script:YWCaps) { $script:YWCaps = @{} }
    if ($script:YWCaps.ContainsKey($Name)) { return [bool]$script:YWCaps[$Name] }

    $ok = $false
    try {
        switch ($Name) {
            'Cim' {
                $null = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
                $ok = $true
            }
            'CimProcess' {
                $null = Get-CimInstance -ClassName Win32_Process -ErrorAction Stop | Select-Object -First 1
                $ok = $true
            }
            'Scm' {
                try { Add-Type -AssemblyName System.ServiceProcess -ErrorAction Stop } catch { }
                $sc = [System.ServiceProcess.ServiceController]::GetServices()
                $null = @($sc).Count
                $ok = $true
            }
            'ScmCli' {
                $out = @(& sc.exe query type= driver state= all 2>&1)
                if ($out -and -not ($out -match 'Access is denied|FAILED 5')) { $ok = $true }
            }
            'Hotfix'          { $null = Get-HotFix -ErrorAction Stop; $ok = $true }
            'DefenderStatus'  { $null = Get-MpComputerStatus -ErrorAction Stop; $ok = $true }
            'NetTcpConnection' { $null = Get-NetTCPConnection -ErrorAction Stop; $ok = $true }
            'NetFirewall'     { $null = Get-NetFirewallRule -ErrorAction Stop; $ok = $true }
            'Volume'          { $null = Get-Volume -ErrorAction Stop; $ok = $true }
            'TaskModule'      { $null = Get-ScheduledTask -ErrorAction Stop; $ok = $true }
            'TaskCsv' {
                # Only the first line is inspected: task names legitimately
                # contain the word "Error" (Windows Error Reporting).
                $out = @(& schtasks.exe /query /fo csv /nh 2>&1)
                if ($out.Count -gt 1 -and -not ([string]$out[0] -match '(?i)^(access is denied|error)')) { $ok = $true }
            }
            'TaskXml' {
                $files = @(Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'System32\Tasks') -Recurse -File -ErrorAction SilentlyContinue)
                if ($files.Count -gt 0) { $ok = $true }
            }
            'WinEvent'        { $null = Get-WinEvent -LogName System -MaxEvents 1 -ErrorAction Stop; $ok = $true }
            'ProcessUser'     { $null = @(Get-Process -IncludeUserName -ErrorAction Stop | Select-Object -First 1); $ok = $true }
            'AdsiGroup' {
                $g = [ADSI]("WinNT://$env:COMPUTERNAME/Administrators,group")
                $m = @($g.Invoke('Members'))
                if ($m.Count -gt 0) { $ok = $true }
            }
            'LocalAccounts'   { $null = @(Get-LocalUser -ErrorAction Stop | Select-Object -First 1); $ok = $true }
            'SignatureCheck'  { $null = Get-AuthenticodeSignature -LiteralPath (Join-Path $env:SystemRoot 'System32\notepad.exe') -ErrorAction Stop; $ok = $true }
            'RoutePrint' {
                $out = @(& route.exe print -4 2>&1)
                if ($out.Count -gt 3 -and -not ([string]$out[0] -match '(?i)invalid|denied')) { $ok = $true }
            }
            'NetShare' {
                $out = @(& net.exe share 2>&1)
                if ($out.Count -gt 2 -and -not ([string]$out[0] -match '(?i)denied|error')) { $ok = $true }
            }
            'TaskList' {
                $out = @(& tasklist.exe /v /fo csv 2>&1)
                if ($out.Count -gt 1 -and -not ([string]$out[0] -match '(?i)denied|error')) { $ok = $true }
            }
            default           { $ok = $false }
        }
    }
    catch { $ok = $false }

    $script:YWCaps[$Name] = $ok
    return $ok
}

function Get-YWEnumerationLimitations {
    <#
    .SYNOPSIS
        Human readable list of the providers that are NOT reachable with the current rights.
    #>
    $limits = @()
    if (-not (Test-YWCapability 'Cim'))            { $limits += 'WMI/CIM (Win32_*) denied or unavailable: OS, process, hotfix and share objects fall back to registry/filesystem data.' }
    if (-not (Test-YWCapability 'Scm'))            { $limits += 'Service Control Manager denied: service DACLs, status and recovery commands cannot be read; services are enumerated from HKLM\SYSTEM\CurrentControlSet\Services.' }
    if (-not (Test-YWCapability 'ProcessUser'))    { $limits += 'Process owners cannot be attributed (needs WMI or elevation): process checks report the binary ACL only.' }
    if (-not (Test-YWCapability 'Hotfix'))         { $limits += 'Hotfix list unavailable: patch level is derived from the build/UBR only.' }
    if (-not (Test-YWCapability 'TaskXml'))        { $limits += 'Task definition files (System32\Tasks) are not readable: task actions come from schtasks.exe.' }
    if (-not (Test-YWCapability 'WinEvent'))       { $limits += 'Security event log not readable (expected for a non-elevated user).' }
    return $limits
}

# ---------------------------------------------------------------------------
# Region: Data collectors with provider fallbacks
# ---------------------------------------------------------------------------

function Get-YWDomainInfo {
    <#
    .SYNOPSIS
        Domain/workgroup membership without depending on WMI.
    #>
    if ($null -eq $script:YWProcCache) { $script:YWProcCache = @{} }
    if ($script:YWProcCache.ContainsKey('DOMAIN')) { return $script:YWProcCache['DOMAIN'] }

    $info = [ordered]@{ Domain = ''; PartOfDomain = $false; Machine = $env:COMPUTERNAME; Source = '' }

    if (Test-YWCapability 'Cim') {
        try {
            $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
            if ($cs.Domain) { $info.Domain = [string]$cs.Domain; $info.PartOfDomain = [bool]$cs.PartOfDomain; $info.Source = 'Win32_ComputerSystem' }
        }
        catch { }
    }

    if (-not $info.Domain -and $env:USERDNSDOMAIN) { $info.Domain = $env:USERDNSDOMAIN; $info.PartOfDomain = $true; $info.Source = 'USERDNSDOMAIN' }
    if (-not $info.Domain) {
        $dns = Get-YWRegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'Domain'
        if (-not $dns) { $dns = Get-YWRegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'NV Domain' }
        if ($dns) { $info.Domain = [string]$dns; $info.PartOfDomain = $true; $info.Source = 'Tcpip\Parameters' }
    }
    if (-not $info.Domain -and $env:USERDOMAIN) { $info.Domain = $env:USERDOMAIN; $info.Source = 'USERDOMAIN' }
    if (-not $info.Domain) { $info.Domain = 'WORKGROUP'; $info.Source = 'default' }
    if ($info.Domain -eq $info.Machine) { $info.Domain = 'WORKGROUP'; $info.PartOfDomain = $false }

    $script:YWProcCache['DOMAIN'] = $info
    return $info
}

function Get-YWOsInfo {
    <#
    .SYNOPSIS
        Cached OS information (caption, version, build, UBR, architecture) from registry + environment.
    #>
    if ($null -eq $script:YWProcCache) { $script:YWProcCache = @{} }
    if ($script:YWProcCache.ContainsKey('OS')) { return $script:YWProcCache['OS'] }

    $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os = [ordered]@{
        Caption = ''; Version = ''; Build = ''; UBR = ''; Revision = ''; Edition = ''
        Architecture = ''; InstallDate = ''; CSName = $env:COMPUTERNAME; Domain = ''
        ProductType = 'Workstation'; LastBoot = ''
    }

    # Registry is authoritative and readable by every user
    $os.Caption = [string](Get-YWRegValue $key 'ProductName')
    $os.Edition = [string](Get-YWRegValue $key 'EditionID')
    $os.Build   = [string](Get-YWRegValue $key 'CurrentBuild')
    if (-not $os.Build) { $os.Build = [string](Get-YWRegValue $key 'CurrentBuildNumber') }
    $os.Version = [string](Get-YWRegValue $key 'CurrentVersion')
    $os.UBR     = Get-YWRegValue $key 'UBR'

    $inst = Get-YWRegValue $key 'InstallDate'
    if ($inst -is [int] -or $inst -is [long]) {
        try { $os.InstallDate = ([datetime]'1970-01-01').AddSeconds([double]$inst).ToString('yyyy-MM-dd HH:mm') } catch { }
    }
    elseif ($inst) { $os.InstallDate = [string]$inst }

    try {
        if ([Environment]::Is64BitOperatingSystem) { $os.Architecture = '64-bit' } else { $os.Architecture = '32-bit' }
        if ($os.Architecture -eq '64-bit') { $os.Architecture = '64-bit (' + $env:PROCESSOR_ARCHITECTURE + ')' }
    }
    catch { }

    if (Test-YWCapability 'Cim') {
        try {
            $o = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
            if ($o.Caption) { $os.Caption = $o.Caption }
            if ($o.Version) { $os.Version = $o.Version }
            if ($o.BuildNumber) { $os.Build = $o.BuildNumber }
            if ($o.OSArchitecture) { $os.Architecture = $o.OSArchitecture }
            if ($o.InstallDate) { $os.InstallDate = ([datetime]$o.InstallDate).ToString('yyyy-MM-dd HH:mm') }
            if ($o.LastBootUpTime) { $os.LastBoot = ([datetime]$o.LastBootUpTime).ToString('yyyy-MM-dd HH:mm') }
            if ($o.ProductType) { $os.ProductType = $(if ([int]$o.ProductType -eq 1) { 'Workstation' } elseif ([int]$o.ProductType -eq 2) { 'Domain Controller' } else { 'Server' }) }
        }
        catch { }
    }

    if (-not $os.Version) {
        try { $os.Version = [Environment]::OSVersion.Version.ToString() } catch { }
    }
    if (-not $os.Caption) { $os.Caption = 'Microsoft Windows' }
    if (-not $os.Build) {
        try { $os.Build = [Environment]::OSVersion.Version.Build.ToString() } catch { }
    }
    if ($os.UBR -and $os.Build) { $os.Revision = ('{0}.{1}' -f $os.Build, $os.UBR) } else { $os.Revision = [string]$os.Build }
    $os.Domain = (Get-YWDomainInfo).Domain

    $script:YWProcCache['OS'] = $os
    return $os
}

function Get-YWHotfixList {
    <#
    .SYNOPSIS
        Installed hotfixes, or an empty list when Win32_QuickFixEngineering is unavailable.
    #>
    if ($null -eq $script:YWProcCache) { $script:YWProcCache = @{} }
    if ($script:YWProcCache.ContainsKey('HF')) { return $script:YWProcCache['HF'] }
    $hf = @()
    if (Test-YWCapability 'Hotfix') {
        try { $hf = @(Get-HotFix -ErrorAction Stop | Sort-Object -Property InstalledOn -Descending) } catch { $hf = @() }
    }
    if ($hf.Count -eq 0) {
        # registry based fallback: update packages registered by the servicing stack
        try {
            $seen = @{}
            foreach ($p in (Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction SilentlyContinue)) {
                $props = Get-YWRegValues $p.PSPath
                if (-not $props) { continue }
                if ($props.PSObject.Properties.Name -contains 'ParentKeyName') { continue }
                $name = [string]$props.DisplayName
                if ($name -match '(?i)^(Update for|Security Update for|Hotfix for)') {
                    if ($seen.ContainsKey($name)) { continue }
                    $seen[$name] = $true
                    $hf += [pscustomobject]@{ HotFixID = $(if ([string]$props.KB) { [string]$props.KB } else { $name }); Description = $name; InstalledOn = [string]$props.InstalledOn }
                }
            }
        }
        catch { }
    }
    $script:YWProcCache['HF'] = $hf
    return $hf
}

function Get-YWProcessData {
    <#
    .SYNOPSIS
        Process inventory: WMI when permitted, Get-Process otherwise (Path/CommandLine may be empty).
    #>
    if ($null -eq $script:YWProcCache) { $script:YWProcCache = @{} }
    if ($script:YWProcCache.ContainsKey('PROC')) { return $script:YWProcCache['PROC'] }

    $list = New-Object System.Collections.ArrayList
    if (Test-YWCapability 'CimProcess') {
        try {
            foreach ($p in (Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)) {
                [void]$list.Add([pscustomobject]@{
                    Id = [int]$p.ProcessId; ParentId = [int]$p.ParentProcessId; Name = [string]$p.Name
                    Path = [string]$p.ExecutablePath; CommandLine = [string]$p.CommandLine; Source = 'WMI'
                })
            }
        }
        catch { $list.Clear() }
    }
    if ($list.Count -eq 0) {
        foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
            $path = ''
            try { if ($p.Path) { $path = [string]$p.Path } } catch { }
            [void]$list.Add([pscustomobject]@{
                Id = [int]$p.Id; ParentId = 0; Name = [string]$p.ProcessName
                Path = $path; CommandLine = ''; Source = 'Get-Process'
            })
        }
    }
    $script:YWProcCache['PROC'] = @($list)
    return $script:YWProcCache['PROC']
}

function Get-YWDiskData {
    <#
    .SYNOPSIS
        Local drives with size/free space, WMI or .NET DriveInfo fallback.
    #>
    $disks = @()
    if (Test-YWCapability 'Cim') {
        try {
            foreach ($d in (Get-CimInstance -ClassName Win32_LogicalDisk -ErrorAction Stop)) {
                $disks += [pscustomobject]@{ Name = [string]$d.DeviceID; Label = [string]$d.VolumeName; Type = $(if ([int]$d.DriveType -eq 3) { 'Fixed' } elseif ([int]$d.DriveType -eq 4) { 'Network' } elseif ([int]$d.DriveType -eq 2) { 'Removable' } else { 'Other' }); Size = [double]$d.Size; Free = [double]$d.FreeSpace }
            }
        }
        catch { $disks = @() }
    }
    if ($disks.Count -eq 0) {
        try {
            foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
                if (-not $d.IsReady) { continue }
                $disks += [pscustomobject]@{ Name = $d.Name.TrimEnd('\'); Label = [string]$d.VolumeLabel; Type = [string]$d.DriveType; Size = [double]$d.TotalSize; Free = [double]$d.AvailableFreeSpace }
            }
        }
        catch { }
    }
    return $disks
}

function Get-YWServiceInfo {
    <#
    .SYNOPSIS
        Service status and start type through the SCM, or the registry when the SCM is denied.
    .DESCRIPTION
        Returns $null when the service does not exist. Status is 'Unknown' when it
        could only be derived from HKLM\SYSTEM\CurrentControlSet\Services.
    #>
    param([Parameter(Mandatory)][string]$Name)
    if (Test-YWCapability 'Scm') {
        try {
            $s = Get-Service -Name $Name -ErrorAction Stop
            return [pscustomobject]@{ Name = $s.Name; Status = [string]$s.Status; StartType = [string]$s.StartType; Source = 'SCM' }
        }
        catch { }
    }
    $start = Get-YWRegValue ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $Name) 'Start'
    if ($null -eq $start) { return $null }
    $map = @{ 0 = 'Boot'; 1 = 'System'; 2 = 'Automatic'; 3 = 'Manual'; 4 = 'Disabled' }
    $label = 'Unknown'
    try { $label = [string]($map[[int]$start]) } catch { }
    return [pscustomobject]@{ Name = $Name; Status = 'Unknown'; StartType = $label; Source = 'Registry' }
}

# ---------------------------------------------------------------------------
# Region: Context
# ---------------------------------------------------------------------------

function Get-YWContext {
    <#
    .SYNOPSIS
        Who am I, where am I: identity, groups, integrity level, host and OS.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Context' -Name 'Get-YWContext' -Format $Format -Output $Output -Body {
        $r = @()
        $os = Get-YWOsInfo
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $isAdmin = Test-YWIsAdmin
        $dom = Get-YWDomainInfo

        $r += New-YWResult -Category 'Context' -Check 'Get-YWContext' -Target 'Identity' -Status 'Info' `
            -Detail ("User: {0}\{1} (SID {2}) | Host: {3} | Domain/Workgroup: {4}{5} | Elevated: {6} | PS: {7}" -f `
                $env:USERDOMAIN, $env:USERNAME, $id.User.Value, $env:COMPUTERNAME, $dom.Domain,
                $(if ($dom.PartOfDomain) { ' (domain joined)' } else { ' (workgroup)' }), $isAdmin, $PSVersionTable.PSVersion)

        $r += New-YWResult -Category 'Context' -Check 'Get-YWContext' -Target 'Operating System' -Status 'Info' `
            -Detail ("{0} | Version {1} | Build revision {2} | {3} | Installed {4}" -f `
                $os.Caption, $os.Version, $os.Revision, $os.Architecture, $os.InstallDate)

        $r += New-YWResult -Category 'Context' -Check 'Get-YWContext' -Target 'Process architecture' -Status 'Info' `
            -Detail ("Running PowerShell {0} as a {1} process on a {2} OS (WOW64 redirection {3})" -f `
                $PSVersionTable.PSVersion, $(if ([Environment]::Is64BitProcess) { '64-bit' } else { '32-bit' }), $os.Architecture,
                $(if ([Environment]::Is64BitProcess) { 'not applicable' } else { 'APPLIES - Sysnative required for System32' }))

        $limits = @(Get-YWEnumerationLimitations)
        if ($limits.Count -gt 0) {
            $r += New-YWResult -Category 'Context' -Check 'Get-YWContext' -Target 'Enumeration limitations' -Status 'Info' `
                -Detail ($limits -join ' ')
        }

        # Integrity level from the mandatory label SID in the token groups (locale independent)
        $integrity = 'Unknown'
        try {
            $groups = & whoami.exe /groups /fo csv /nh 2>$null
            foreach ($line in $groups) {
                if ($line -match '(S-1-16-\d+)') {
                    switch ($matches[1]) {
                        'S-1-16-4096'  { $integrity = 'Low' }
                        'S-1-16-8192'  { $integrity = 'Medium' }
                        'S-1-16-8448'  { $integrity = 'Medium Plus' }
                        'S-1-16-12288' { $integrity = 'High' }
                        'S-1-16-16384' { $integrity = 'System' }
                    }
                }
            }
        }
        catch { }
        $iStatus = 'Info'
        $iSev = 'Info'
        if ($integrity -eq 'System' -or $integrity -eq 'High') { $iStatus = 'Info' }
        $r += New-YWResult -Category 'Context' -Check 'Get-YWContext' -Target 'Integrity level' -Status $iStatus -Severity $iSev `
            -Detail ("Current token integrity level: {0}" -f $integrity)

        $groups = @($id.Groups | ForEach-Object { $_.Value })
        $r += New-YWResult -Category 'Context' -Check 'Get-YWContext' -Target 'Token groups' -Status 'Info' `
            -Detail (($groups | Sort-Object) -join ', ')

        return $r
    }
}

function Get-YWTokenPrivileges {
    <#
    .SYNOPSIS
        Assigned token privileges, highlighting the ones that enable local privilege escalation.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Context' -Name 'Get-YWTokenPrivileges' -Format $Format -Output $Output -Body {
        $r = @()
        $danger = @{
            'SeImpersonatePrivilege'            = @('Potentially Vulnerable', 'High', 'Token impersonation (Potato family, JuicyPotato, PrintSpoofer, EfsPotato) can lead to SYSTEM.')
            'SeAssignPrimaryTokenPrivilege'     = @('Potentially Vulnerable', 'High', 'Token substitution (RottenPotato style) can lead to SYSTEM.')
            'SeTcbPrivilege'                    = @('Potentially Vulnerable', 'Critical', 'Act as part of the operating system: full token control.')
            'SeCreateTokenPrivilege'            = @('Potentially Vulnerable', 'Critical', 'Can craft arbitrary tokens.')
            'SeDebugPrivilege'                  = @('Potentially Vulnerable', 'High', 'Can open and dump any process (LSASS, SYSTEM processes).')
            'SeBackupPrivilege'                 = @('Potentially Vulnerable', 'High', 'Can read any file (SAM/SYSTEM hive copy, NTDS.dit).')
            'SeRestorePrivilege'                = @('Potentially Vulnerable', 'High', 'Can write any file, replace protected binaries.')
            'SeTakeOwnershipPrivilege'          = @('Potentially Vulnerable', 'High', 'Can take ownership of any object then re-ACL it.')
            'SeLoadDriverPrivilege'             = @('Potentially Vulnerable', 'High', 'Can load a crafted kernel driver.')
            'SeManageVolumePrivilege'           = @('Potentially Vulnerable', 'Medium', 'Can write raw volume data (CVE-class abuse, file overwrite).')
            'SeRelabelPrivilege'                = @('Potentially Vulnerable', 'Medium', 'Can lower integrity labels of privileged objects.')
            'SeSecurityPrivilege'               = @('Potentially Vulnerable', 'Low', 'Can read/clear the security event log (anti-forensics).')
            'SeEnableDelegationPrivilege'       = @('Potentially Vulnerable', 'Medium', 'Can configure unconstrained delegation.')
            'SeTrustedCredManAccessPrivilege'   = @('Potentially Vulnerable', 'Medium', 'Can dump Credential Manager secrets.')
            'SeCreateGlobalPrivilege'           = @('Info', 'Low', 'Global object creation (session-0 object squatting leads).')
        }

        $rows = @()
        try {
            foreach ($line in (& whoami.exe /priv /fo csv /nh 2>$null)) {
                $cols = ($line -split '","') -replace '"', ''
                if ($cols.Count -ge 3) {
                    $rows += [pscustomobject]@{ Name = $cols[0]; Description = $cols[1]; State = $cols[2] }
                }
            }
        }
        catch { }

        if ($rows.Count -eq 0) {
            return (New-YWResult -Category 'Context' -Check 'Get-YWTokenPrivileges' -Status 'Unknown' `
                    -Detail 'whoami /priv returned no parseable output.')
        }

        foreach ($row in $rows) {
            $enabled = ($row.State -match 'Enabled')
            if ($danger.ContainsKey($row.Name)) {
                $info = $danger[$row.Name]
                $status = $info[0]
                $sev = $info[1]
                if (-not $enabled -and $status -eq 'Potentially Vulnerable') {
                    $sev = 'Low'
                }
                $r += New-YWResult -Category 'Context' -Check 'Get-YWTokenPrivileges' -Target $row.Name -Status $status -Severity $sev `
                    -Detail ("{0} [{1}] - {2}" -f $row.Description, $row.State, $info[2])
            }
        }

        $enabledList = @($rows | Where-Object { $_.State -match 'Enabled' } | ForEach-Object { $_.Name })
        $r += New-YWResult -Category 'Context' -Check 'Get-YWTokenPrivileges' -Target 'Summary' -Status 'Info' `
            -Detail ("{0} privileges enabled: {1}" -f $enabledList.Count, ($enabledList -join ', '))
        return $r
    }
}

# ---------------------------------------------------------------------------
# Region: System Info (HackTricks "System Info")
# ---------------------------------------------------------------------------


function Get-YWSystemInfo {
    <#
    .SYNOPSIS
        OS version, architecture, install date, domain membership, uptime and patch inventory.
    .DESCRIPTION
        All values come from the registry, the environment or .NET so the check
        still produces data when WMI is denied to the current user.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'System Info' -Name 'Get-YWSystemInfo' -Format $Format -Output $Output -Body {
        $r = @()
        $os = Get-YWOsInfo
        $dom = Get-YWDomainInfo

        $r += New-YWResult -Category 'System Info' -Check 'Get-YWSystemInfo' -Target $env:COMPUTERNAME -Status 'Info' `
            -Detail ("{0} | version {1} | build {2} | {3} | installed {4}" -f $os.Caption, $os.Version, $os.Revision, $os.Architecture, $os.InstallDate) `
            -Extra @{ Edition = $os.Edition; UBR = $os.UBR; ProductType = $os.ProductType }

        $r += New-YWResult -Category 'System Info' -Check 'Get-YWSystemInfo' -Target 'Host role' -Status 'Info' `
            -Detail ("PartOfDomain={0} | domain/workgroup {1} | product type {2} | source {3}" -f $dom.PartOfDomain, $dom.Domain, $os.ProductType, $dom.Source)

        # Uptime without WMI: the tick counter is readable by every user
        $boot = $null
        try { $tc = [Environment]::TickCount64; if ($tc) { $boot = (Get-Date).AddMilliseconds(-[double]$tc) } } catch { }
        if (-not $boot) { try { $boot = (Get-Date).AddMilliseconds(-[double][Environment]::TickCount) } catch { } }
        if ($os.LastBoot) {
            $r += New-YWResult -Category 'System Info' -Check 'Get-YWSystemInfo' -Target 'Uptime' -Status 'Info' `
                -Detail ("Last boot (WMI): {0}" -f $os.LastBoot)
        }
        elseif ($boot) {
            $r += New-YWResult -Category 'System Info' -Check 'Get-YWSystemInfo' -Target 'Uptime' -Status 'Info' `
                -Detail ("Estimated last boot {0:yyyy-MM-dd HH:mm} | uptime {1:N1} days (derived from the tick counter, WMI denied)" -f $boot, ((Get-Date) - $boot).TotalDays)
        }

        $hf = @(Get-YWHotfixList)
        if ($hf.Count -gt 0) {
            $r += New-YWResult -Category 'System Info' -Check 'Get-YWSystemInfo' -Target 'Patch inventory' -Status 'Info' `
                -Detail ("{0} hotfix/update entries readable" -f $hf.Count)
        }
        else {
            $r += New-YWResult -Category 'System Info' -Check 'Get-YWSystemInfo' -Target 'Patch inventory' -Status 'Unknown' `
                -Detail ("Hotfix inventory unavailable (Win32_QuickFixEngineering denied). Patch level must be taken from the build revision {0}." -f $os.Revision)
        }

        $limits = @(Get-YWEnumerationLimitations)
        if ($limits.Count -gt 0) {
            $r += New-YWResult -Category 'System Info' -Check 'Get-YWSystemInfo' -Target 'Enumeration limitations' -Status 'Info' `
                -Detail ($limits -join ' ')
        }
        return $r
    }
}


function Get-YWPatchInfo {
    <#
    .SYNOPSIS
        Applied hotfixes (or build revision when they are not readable) and patch staleness.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'System Info' -Name 'Get-YWPatchInfo' -Format $Format -Output $Output -Body {
        $r = @()
        $os = Get-YWOsInfo
        $hf = @(Get-YWHotfixList)

        $r += New-YWResult -Category 'System Info' -Check 'Get-YWPatchInfo' -Target 'Build revision' -Status 'Info' `
            -Detail ("{0} build {1} (UBR {2}). This revision is the only reliable patch indicator when the hotfix list is not readable; compare it with the advisory of each candidate CVE." -f $os.Caption, $os.Build, $os.UBR)

        if ($hf.Count -eq 0) {
            $r += New-YWResult -Category 'System Info' -Check 'Get-YWPatchInfo' -Target 'Hotfix inventory' -Status 'Unknown' `
                -Detail 'No hotfix source is readable with the current rights (Win32_QuickFixEngineering and the Uninstall registry view both returned nothing).'
            return $r
        }

        $withDate = @($hf | Where-Object { $_.InstalledOn } | Sort-Object -Property InstalledOn -Descending)
        $r += New-YWResult -Category 'System Info' -Check 'Get-YWPatchInfo' -Target 'Hotfix inventory' -Status 'Info' `
            -Detail ("{0} hotfix/update entries; {1} carry an install date" -f $hf.Count, $withDate.Count)
        $recent = @($hf | Select-Object -First 15 | ForEach-Object { '{0} ({1})' -f $_.HotFixID, $(if ($_.InstalledOn) { $_.InstalledOn } else { 'n/a' }) })
        $r += New-YWResult -Category 'System Info' -Check 'Get-YWPatchInfo' -Target 'Hotfix list' -Status 'Info' `
            -Detail ($recent -join ', ')

        if ($withDate.Count -gt 0) {
            $latest = $withDate[0]
            $ageDays = $null
            try { $ageDays = ((Get-Date) - [datetime]$latest.InstalledOn).TotalDays } catch { }
            if ($null -ne $ageDays) {
                if ($ageDays -gt 180) {
                    $r += New-YWResult -Category 'System Info' -Check 'Get-YWPatchInfo' -Target 'Patch age' -Status 'Potentially Vulnerable' -Severity 'Medium' `
                        -Detail ("Newest hotfix ({0}) is {1:N0} days old: the host is probably missing recent local privilege escalation fixes. Verify the KB level before assuming exploitability." -f $latest.HotFixID, $ageDays)
                }
                else {
                    $r += New-YWResult -Category 'System Info' -Check 'Get-YWPatchInfo' -Target 'Patch age' -Status 'Info' `
                        -Detail ("Newest hotfix ({0}) installed {1}: {2:N0} days old" -f $latest.HotFixID, $latest.InstalledOn, $ageDays)
                }
            }
        }
        return $r
    }
}

function Get-YWExploitSuggestions {
    <#
    .SYNOPSIS
        Build/UBR based advisory candidates (Watson/WESNG style leads).
    .DESCRIPTION
        Purely informational: Yawpec never tests or triggers an exploit. Every
        candidate must be validated by the operator against the Microsoft
        advisory, the installed superseding update and the exploit prerequisites.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'System Info' -Name 'Get-YWExploitSuggestions' -Format $Format -Output $Output -Body {
        $r = @()
        $os = Get-YWOsInfo
        $build = 0
        try { $build = [int]$os.Build } catch { }

        $r += New-YWResult -Category 'System Info' -Check 'Get-YWExploitSuggestions' -Target 'Methodology' -Status 'Info' `
            -Detail ('Candidates below are derived from the OS build/UBR only. Yawpec does not run exploits: cross-check the KB list, the advisory and the exploit prerequisites (architecture, WOW64, patch level) manually.')

        if ($build -eq 0) {
            return (New-YWResult -Category 'System Info' -Check 'Get-YWExploitSuggestions' -Status 'Unknown' -Detail 'OS build could not be determined.')
        }

        $candidates = @()
        if ($build -lt 7601) {
            $candidates += 'Windows Vista/7 without SP1: MS10-092, MS11-046, MS11-080, MS14-002, MS15-051'
        }
        if ($build -lt 7601) {
            $candidates += 'MS16-032 (Secondary Logon handle), MS16-135 (win32k), CVE-2018-8120'
        }
        if ($build -lt 9600) {
            $candidates += 'Windows 8/8.1: MS16-032, CVE-2018-8120, CVE-2018-8440 (ALPC)'
        }
        if ($build -lt 10240) {
            $candidates += 'CVE-2015-1701 (win32k), CVE-2016-0099 (Secondary Logon)'
        }
        if ($build -lt 14393) {
            $candidates += 'CVE-2016-3225, CVE-2017-0213, MS17-017 (win32k)'
        }
        if ($build -lt 15063) {
            $candidates += 'CVE-2017-0213 (COM elevation), CVE-2017-0263, CVE-2017-11783'
        }
        if ($build -lt 17134) {
            $candidates += 'CVE-2018-8120, CVE-2018-8440 (ALPC task scheduler)'
        }
        if ($build -lt 17763) {
            $candidates += 'CVE-2018-8440, CVE-2019-0841 (AppX), CVE-2019-1064'
        }
        if ($build -lt 18363) {
            $candidates += 'CVE-2019-0841, CVE-2019-1130, CVE-2019-1253, CVE-2019-1388 (hh.exe UAC), CVE-2019-1458, CVE-2019-1476'
        }
        if ($build -lt 19041) {
            $candidates += 'CVE-2020-0787 (BITS), CVE-2020-1013 (WSUS), CVE-2020-1054, CVE-2020-1313, CVE-2020-17087, CVE-2021-1675 (PrintNightmare)'
        }
        if ($build -lt 19045) {
            $candidates += 'CVE-2021-1732 (win32k), CVE-2021-31979, CVE-2022-21882, CVE-2022-37969, CVE-2023-29360, CVE-2023-36802'
        }
        if ($build -lt 22000) {
            $candidates += 'Windows 10 line: verify cumulative update level for any win32k/CLFS/clfs CVE fixed in the installed UBR (e.g. CVE-2024-21338, CVE-2024-26234)'
        }

        if ($candidates.Count -eq 0) {
            $r += New-YWResult -Category 'System Info' -Check 'Get-YWExploitSuggestions' -Target $os.Revision -Status 'Info' `
                -Detail 'No build-range candidate for this revision. Still check the installed KB level against recent local privilege escalation advisories.'
        }
        else {
            foreach ($c in $candidates) {
                $r += New-YWResult -Category 'System Info' -Check 'Get-YWExploitSuggestions' -Target $os.Revision -Status 'Potentially Vulnerable' -Severity 'Medium' `
                    -Detail ("Advisory lead (unverified): {0}" -f $c)
            }
        }
        return $r
    }
}

function Get-YWEnvironment {
    <#
    .SYNOPSIS
        Environment variables, secrets in variables and writable PATH entries.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'System Info' -Name 'Get-YWEnvironment' -Format $Format -Output $Output -Body {
        $r = @()
        $interesting = @()
        foreach ($v in Get-ChildItem Env:) {
            if ($v.Name -match '(?i)(passw|password|pwd|cred|secret|token|apikey|api_key|access_key|private_key)' -and $v.Value) {
                $interesting += ('{0}={1}' -f $v.Name, $v.Value)
            }
        }
        if ($interesting.Count -gt 0) {
            $r += New-YWResult -Category 'System Info' -Check 'Get-YWEnvironment' -Target 'Sensitive variables' -Status 'Potentially Vulnerable' -Severity 'Medium' `
                -Detail ('Credential-looking environment variables: ' + ($interesting -join ' | '))
        }

        $r += New-YWResult -Category 'System Info' -Check 'Get-YWEnvironment' -Target 'Variables' -Status 'Info' `
            -Detail (($(Get-ChildItem Env: | ForEach-Object { '{0}={1}' -f $_.Name, $_.Value })) -join ' | ')

        # PATH inventory. The ACL analysis (writable entry, missing entry whose
        # parent can be created) is performed by Get-YWPathEnvironmentHijack so
        # that the same lead is not reported twice with different severities.
        $paths = @(($env:Path -split ';') | Where-Object { $_ })
        $entries = @()
        foreach ($p in $paths) {
            $full = [Environment]::ExpandEnvironmentVariables($p.Trim().Trim('"')).TrimEnd('\')
            if ($full) { $entries += $full }
        }
        $r += New-YWResult -Category 'System Info' -Check 'Get-YWEnvironment' -Target 'PATH' -Status 'Info' `
            -Detail (("{0} PATH entries: {1}. See Get-YWPathEnvironmentHijack for the ACL analysis of each entry." -f $entries.Count, ($entries -join '; ')))
        return $r
    }
}

function Get-YWPowerShellHistory {
    <#
    .SYNOPSIS
        PSReadLine console history files and secrets inside them.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'System Info' -Name 'Get-YWPowerShellHistory' -Format $Format -Output $Output -Body {
        $r = @()
        $files = New-Object System.Collections.ArrayList

        try {
            $opt = Get-PSReadlineOption -ErrorAction Stop
            if ($opt.HistorySavePath) { [void]$files.Add($opt.HistorySavePath) }
        }
        catch { }
        foreach ($u in (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) {
            [void]$files.Add((Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'))
        }

        foreach ($f in ($files | Sort-Object -Unique)) {
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $f)) { continue }
            $readable = $true
            $content = @()
            try { $content = Get-Content -LiteralPath $f -ErrorAction Stop } catch { $readable = $false }
            if ($readable) {
                $r += New-YWResult -Category 'System Info' -Check 'Get-YWPowerShellHistory' -Target $f -Status 'Potentially Vulnerable' -Severity 'Medium' `
                    -Detail ("PowerShell history is readable ({0} lines). Review it for credentials and admin habits." -f $content.Count)
                $hits = @($content | Where-Object { $_ -match '(?i)(passw|pwd|cred|secret|token|-p\s|net use|runas|invoke-)' } | Select-Object -First 25)
                foreach ($h in $hits) {
                    $r += New-YWResult -Category 'System Info' -Check 'Get-YWPowerShellHistory' -Target $f -Status 'Potentially Vulnerable' -Severity 'Medium' `
                        -Detail ('Interesting command: ' + $h.Trim())
                }
            }
        }
        return $r
    }
}

function Get-YWPowerShellTranscripts {
    <#
    .SYNOPSIS
        PowerShell transcription policy and readable transcript files.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'System Info' -Name 'Get-YWPowerShellTranscripts' -Format $Format -Output $Output -Body {
        $r = @()
        $keys = @(
            'HKCU:\Software\Policies\Microsoft\Windows\PowerShell\Transcription',
            'HKLM:\Software\Policies\Microsoft\Windows\PowerShell\Transcription',
            'HKCU:\Software\Wow6432Node\Policies\Microsoft\Windows\PowerShell\Transcription',
            'HKLM:\Software\Wow6432Node\Policies\Microsoft\Windows\PowerShell\Transcription'
        )
        $outDirs = New-Object System.Collections.ArrayList
        foreach ($k in $keys) {
            if (-not (Test-Path -ErrorAction SilentlyContinue $k)) { continue }
            $vals = Get-YWRegValues $k
            $enabled = Get-YWRegValue $k 'EnableTranscripting'
            $outDir = Get-YWRegValue $k 'OutputDirectory'
            $r += New-YWResult -Category 'System Info' -Check 'Get-YWPowerShellTranscripts' -Target $k -Status 'Info' `
                -Detail ("Transcription policy present. EnableTranscripting={0} OutputDirectory={1} InvocationHeader={2}" -f `
                    $enabled, $outDir, (Get-YWRegValue $k 'EnableInvocationHeader'))
            if ($outDir) { [void]$outDirs.Add($outDir) }
        }
        if ($outDirs.Count -eq 0) {
            $r += New-YWResult -Category 'System Info' -Check 'Get-YWPowerShellTranscripts' -Target 'Policy' -Status 'Info' `
                -Detail 'No transcription policy found. Default transcripts, when enabled locally, land in the user Documents folder.'
        }

        $candidateDirs = @($outDirs) + @('C:\Transcripts', 'C:\Transcript', 'C:\PSLogs', 'C:\Logs\Transcripts')
        foreach ($d in ($candidateDirs | Sort-Object -Unique)) {
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $d)) { continue }
            $files = @(Get-ChildItem -LiteralPath $d -Filter *.txt -ErrorAction SilentlyContinue |
                    Where-Object { $_.Length -lt 2MB } | Select-Object -First 50)
            if ($files.Count -eq 0) { continue }
            if (Test-YWPathWritable -Path $d) {
                $r += New-YWResult -Category 'System Info' -Check 'Get-YWPowerShellTranscripts' -Target $d -Status 'Potentially Vulnerable' -Severity 'Medium' `
                    -Detail 'Transcript directory is writable by the current user (transcript tampering / injection).'
            }
            $r += New-YWResult -Category 'System Info' -Check 'Get-YWPowerShellTranscripts' -Target $d -Status 'Potentially Vulnerable' -Severity 'High' `
                -Detail ("{0} transcript file(s) are readable in this directory; transcripts can contain credentials." -f $files.Count)
        }
        return $r
    }
}

function Get-YWPowerShellLogging {
    <#
    .SYNOPSIS
        PowerShell module logging / script block logging policy (defensive posture).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'System Info' -Name 'Get-YWPowerShellLogging' -Format $Format -Output $Output -Body {
        $r = @()
        $map = @{
            'ModuleLogging'      = @('HKCU:\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging', 'HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging', 'HKLM:\Software\Wow6432Node\Policies\Microsoft\Windows\PowerShell\ModuleLogging')
            'ScriptBlockLogging' = @('HKCU:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', 'HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', 'HKLM:\Software\Wow6432Node\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging')
        }
        foreach ($name in $map.Keys) {
            $found = $false
            foreach ($k in $map[$name]) {
                if (-not (Test-Path -ErrorAction SilentlyContinue $k)) { continue }
                $found = $true
                $v = Get-YWRegValue $k 'Enable'
                $r += New-YWResult -Category 'System Info' -Check 'Get-YWPowerShellLogging' -Target $k -Status 'Info' `
                    -Detail ("{0} policy present (Enable={1})" -f $name, $v)
            }
            if (-not $found) {
                $r += New-YWResult -Category 'System Info' -Check 'Get-YWPowerShellLogging' -Target $name -Status 'Info' `
                    -Detail ("{0} is not configured: PowerShell activity is less likely to be logged." -f $name)
            }
        }
        return $r
    }
}

function Get-YWInternetSettings {
    <#
    .SYNOPSIS
        WinINET/WinHTTP proxy configuration (WSUS/proxy hijack prerequisites).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'System Info' -Name 'Get-YWInternetSettings' -Format $Format -Output $Output -Body {
        $r = @()
        $keys = @(
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings',
            'HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
        )
        foreach ($k in $keys) {
            if (-not (Test-Path -ErrorAction SilentlyContinue $k)) { continue }
            $proxy = Get-YWRegValue $k 'ProxyServer'
            $enable = Get-YWRegValue $k 'ProxyEnable'
            $pac = Get-YWRegValue $k 'AutoConfigURL'
            if ($null -eq $proxy -and $null -eq $pac -and $null -eq $enable) { continue }
            $r += New-YWResult -Category 'System Info' -Check 'Get-YWInternetSettings' -Target $k -Status 'Info' `
                -Detail ("ProxyEnable={0} ProxyServer={1} AutoConfigURL={2}" -f $enable, $proxy, $pac)
            if (-not (Test-YWIsAdmin) -and $k -like 'HKCU*' -and (Test-YWRegistryWritable -Key $k)) {
                $r += New-YWResult -Category 'System Info' -Check 'Get-YWInternetSettings' -Target $k -Status 'Potentially Vulnerable' -Severity 'Low' `
                    -Detail 'User-writable internet settings: a local proxy can be used to intercept the updates of an elevated process (e.g. WSUS CVE-2020-1013 pattern).'
            }
        }
        return $r
    }
}


function Get-YWDrives {
    <#
    .SYNOPSIS
        Logical drives (fixed, removable, mapped network) and their free space.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'System Info' -Name 'Get-YWDrives' -Format $Format -Output $Output -Body {
        $r = @()
        $disks = @(Get-YWDiskData)
        foreach ($d in $disks) {
            $r += New-YWResult -Category 'System Info' -Check 'Get-YWDrives' -Target $d.Name -Status 'Info' `
                -Detail ("{0} ({1}) label='{2}' free={3} of {4}" -f $d.Name, $d.Type, $d.Label, (Format-YWSize $d.Free), (Format-YWSize $d.Size))
        }
        if ($disks.Count -eq 0) {
            $r += New-YWResult -Category 'System Info' -Check 'Get-YWDrives' -Target 'Drives' -Status 'Unknown' `
                -Detail 'No drive could be enumerated (WMI and DriveInfo both returned nothing).'
        }
        try {
            foreach ($p in (Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)) {
                $r += New-YWResult -Category 'System Info' -Check 'Get-YWDrives' -Target ('PSDrive ' + $p.Name) -Status 'Info' `
                    -Detail ("root {0} | free {1} | used {2}" -f $p.Root, (Format-YWSize $p.Free), (Format-YWSize $p.Used))
            }
        }
        catch { }
        return $r
    }
}

function Get-YWDeviceGuardInfo {
    <#
    .SYNOPSIS
        VBS / Credential Guard / HVCI state from the registry, enriched by WMI when available.
    #>
    if ($null -eq $script:YWProcCache) { $script:YWProcCache = @{} }
    if ($script:YWProcCache.ContainsKey('DG')) { return $script:YWProcCache['DG'] }

    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'
    $info = [ordered]@{
        Source             = 'registry'
        VbsConfigured      = Get-YWRegValue $base 'EnableVirtualizationBasedSecurity'
        PlatformSecurity   = Get-YWRegValue $base 'RequirePlatformSecurityFeatures'
        CredentialGuard    = Get-YWRegValue ($base + '\Scenarios\CredentialGuard') 'Enabled'
        Hvci               = Get-YWRegValue ($base + '\Scenarios\HypervisorEnforcedCodeIntegrity') 'Enabled'
        LsaCfgFlags        = Get-YWRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LsaCfgFlags'
        VbsStatus          = 'unknown'
        ServicesRunning    = @()
        ServicesConfigured = @()
        CodeIntegrity      = 'unknown'
    }

    try {
        $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction Stop
        $info.Source = 'Win32_DeviceGuard'
        $info.VbsStatus = [string]$dg.VirtualizationBasedSecurityStatus
        $info.ServicesRunning = @($dg.SecurityServicesRunning)
        $info.ServicesConfigured = @($dg.SecurityServicesConfigured)
        $info.CodeIntegrity = [string]$dg.CodeIntegrityPolicyEnforcementStatus
    }
    catch { }

    $script:YWProcCache['DG'] = $info
    return $info
}

# ---------------------------------------------------------------------------
# Region: Windows Security Controls / AV detectors
# ---------------------------------------------------------------------------

function Get-YWDefenderStatus {
    <#
    .SYNOPSIS
        Antivirus products, Defender real-time state and signature age.
    .DESCRIPTION
        Uses Get-MpComputerStatus when permitted and falls back to the Defender
        registry keys (including the policy keys that disable it).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Security Controls' -Name 'Get-YWDefenderStatus' -Format $Format -Output $Output -Body {
        $r = @()
        $avs = @()
        try { $avs = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop) } catch { }
        foreach ($av in $avs) {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWDefenderStatus' -Target $av.displayName -Status 'Info' `
                -Detail ("Registered AV product | state 0x{0:X} | {1}" -f $av.productState, $av.pathToSignedProductExe)
        }
        if ($avs.Count -eq 0) {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWDefenderStatus' -Target 'SecurityCenter2' -Status 'Unknown' `
                -Detail 'No AntiVirusProduct readable from root\SecurityCenter2 (server SKUs do not expose it, WMI may be filtered, or no AV is registered).'
        }

        $mp = $null
        if (Test-YWCapability 'DefenderStatus') {
            try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { }
        }
        if ($mp) {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWDefenderStatus' -Target 'Defender' -Status 'Info' `
                -Detail ("RealTimeProtection={0} AntivirusEnabled={1} SignatureAge={2}d SignatureVersion={3} TamperProtection={4} AMSI={5}" -f `
                    $mp.RealTimeProtectionEnabled, $mp.AntivirusEnabled, $mp.AntivirusSignatureAge, $mp.AntivirusSignatureVersion, $mp.IsTamperProtected, $mp.AMServiceEnabled)
            if ($mp.RealTimeProtectionEnabled -eq $false) {
                $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWDefenderStatus' -Target 'Defender RealTime' -Status 'Info' `
                    -Detail 'Real-time protection is OFF: file drops and tooling are less likely to be quarantined.'
            }
            return $r
        }

        # registry fallback
        $wd = 'HKLM:\SOFTWARE\Microsoft\Windows Defender'
        $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
        $svcStart = Get-YWRegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\WinDefend' 'Start'
        $rtp = Get-YWRegValue ($wd + '\Real-Time Protection') 'DisableRealtimeMonitoring'
        $disAmsi = Get-YWRegValue $wd 'DisableAntiSpyware'
        $polDis = Get-YWRegValue $pol 'DisableAntiSpyware'
        $polRtp = Get-YWRegValue ($pol + '\Real-Time Protection') 'DisableRealtimeMonitoring'
        $sigVer = Get-YWRegValue ($wd + '\Signature Updates') 'AVSignatureVersion'

        $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWDefenderStatus' -Target 'Defender' -Status 'Info' `
            -Detail 'Get-MpComputerStatus is not available (policy, third-party AV or missing rights): reporting the registry state instead.'
        $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWDefenderStatus' -Target 'WinDefend service' -Status 'Info' `
            -Detail ("WinDefend Start={0} (2=automatic, 3=manual, 4=disabled)" -f $svcStart)
        $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWDefenderStatus' -Target 'Real-time protection' -Status 'Info' `
            -Detail ("DisableRealtimeMonitoring={0} (policy {1}) | AV signature version {2}" -f $rtp, $polRtp, $sigVer)
        if ($disAmsi -eq 1 -or $polDis -eq 1 -or $svcStart -eq 4 -or $rtp -eq 1 -or $polRtp -eq 1) {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWDefenderStatus' -Target 'Defender state' -Status 'Info' -Severity 'Info' `
                -Detail ('Defender is disabled or its real-time component is turned off by policy: payload delivery is unlikely to be intercepted.')
        }
        return $r
    }
}

function Get-YWAppLockerPolicy {
    <#
    .SYNOPSIS
        AppLocker/WDAC policy presence and enforcement mode.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Security Controls' -Name 'Get-YWAppLockerPolicy' -Format $Format -Output $Output -Body {
        $r = @()
        $srp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2'
        if (Test-Path -ErrorAction SilentlyContinue $srp) {
            foreach ($coll in (Get-ChildItem $srp -ErrorAction SilentlyContinue)) {
                $enf = Get-YWRegValue $coll.PSPath 'EnforcementMode'
                $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWAppLockerPolicy' -Target $coll.PSChildName -Status 'Info' `
                    -Detail ("AppLocker collection present, EnforcementMode={0} (0=off,1=enforce,2=audit)" -f $enf)
            }
        }
        else {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWAppLockerPolicy' -Target 'AppLocker' -Status 'Info' `
                -Detail 'No AppLocker policy in the registry.'
        }

        foreach ($f in @("$env:SystemRoot\System32\AppLocker\*.xml", "$env:SystemRoot\System32\CodeIntegrity\SiPolicy.p7b")) {
            foreach ($p in (Get-Item -Path $f -ErrorAction SilentlyContinue)) {
                $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWAppLockerPolicy' -Target $p.FullName -Status 'Info' `
                    -Detail ("Policy file present ({0}, modified {1})" -f (Format-YWSize $p.Length), $p.LastWriteTime)
            }
        }

        $dg = Get-YWDeviceGuardInfo
        $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWAppLockerPolicy' -Target 'DeviceGuard' -Status 'Info' `
            -Detail ("source {0} | CodeIntegrityPolicyEnforcementStatus={1} | SecurityServicesConfigured={2} | SecurityServicesRunning={3} | VBS={4} | HVCI scenario={5}" -f `
                $dg.Source, $dg.CodeIntegrity, ($dg.ServicesConfigured -join ','), ($dg.ServicesRunning -join ','), $dg.VbsStatus, $dg.Hvci)
        return $r
    }
}

function Get-YWUacConfiguration {
    <#
    .SYNOPSIS
        UAC settings and token filtering knobs relevant to privilege escalation.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Security Controls' -Name 'Get-YWUacConfiguration' -Format $Format -Output $Output -Body {
        $r = @()
        $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        $enableLua = Get-YWRegValue $sys 'EnableLUA'
        $consent = Get-YWRegValue $sys 'ConsentPromptBehaviorAdmin'
        $secure = Get-YWRegValue $sys 'PromptOnSecureDesktop'
        $filterAdmin = Get-YWRegValue $sys 'FilterAdministratorToken'
        $latfp = Get-YWRegValue $sys 'LocalAccountTokenFilterPolicy'
        $enabledAdmins = Get-YWRegValue $sys 'EnableLinkedConnections'

        $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWUacConfiguration' -Target 'UAC' -Status 'Info' `
            -Detail ("EnableLUA={0} ConsentPromptBehaviorAdmin={1} PromptOnSecureDesktop={2} FilterAdministratorToken={3} EnableLinkedConnections={4}" -f `
                $enableLua, $consent, $secure, $filterAdmin, $enabledAdmins)

        if ($enableLua -eq 0) {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWUacConfiguration' -Target 'EnableLUA' -Status 'Vulnerable' -Severity 'High' `
                -Detail 'UAC is disabled: an administrator is always running with a full token and any admin-group user gets high integrity without a prompt.'
        }
        if ($consent -eq 0) {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWUacConfiguration' -Target 'ConsentPromptBehaviorAdmin' -Status 'Potentially Vulnerable' -Severity 'Medium' `
                -Detail 'Elevation prompt is disabled (ConsentPromptBehaviorAdmin=0): auto-elevation happens silently for administrators.'
        }
        if ($latfp -eq 1) {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWUacConfiguration' -Target 'LocalAccountTokenFilterPolicy' -Status 'Potentially Vulnerable' -Severity 'Medium' `
                -Detail 'LocalAccountTokenFilterPolicy=1: remote logons by local administrators receive a full token (relevant for lateral movement, not a local EoP).'
        }
        return $r
    }
}

function Get-YWAuditPolicy {
    <#
    .SYNOPSIS
        Advanced audit policy categories (what would be logged).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Security Controls' -Name 'Get-YWAuditPolicy' -Format $Format -Output $Output -Body {
        $r = @()
        $out = @()
        try { $out = @(& auditpol.exe /get /category:* 2>$null) } catch { }
        if ($out.Count -eq 0) {
            return (New-YWResult -Category 'Security Controls' -Check 'Get-YWAuditPolicy' -Target 'auditpol' -Status 'Unknown' `
                    -Detail 'auditpol returned nothing (requires administrative rights).')
        }
        $noAudit = @($out | Where-Object { $_ -match '(?i)no auditing' })
        $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWAuditPolicy' -Target 'Audit summary' -Status 'Info' `
            -Detail ("{0} subcategories report 'No Auditing'" -f $noAudit.Count)
        foreach ($n in ($noAudit | Select-Object -First 20)) {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWAuditPolicy' -Target 'Not audited' -Status 'Info' -Detail $n.Trim()
        }
        return $r
    }
}

function Get-YWWefConfiguration {
    <#
    .SYNOPSIS
        Windows Event Forwarding subscriptions.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Security Controls' -Name 'Get-YWWefConfiguration' -Format $Format -Output $Output -Body {
        $r = @()
        $keys = @(
            'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Forwarding/Operational'
        )
        $found = $false
        foreach ($k in $keys) {
            if (-not (Test-Path -ErrorAction SilentlyContinue $k)) { continue }
            $found = $true
            $props = Get-YWRegValues $k
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -like 'PS*') { continue }
                $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWWefConfiguration' -Target $k -Status 'Info' `
                    -Detail ("{0} = {1}" -f $p.Name, $p.Value)
            }
        }
        if (-not $found) {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWWefConfiguration' -Target 'WEF' -Status 'Info' `
                -Detail 'No WEF subscription configured: events stay local (unless another agent ships them).'
        }
        $wecStart = Get-YWRegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Wecsvc' 'Start'
        $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWWefConfiguration' -Target 'Wecsvc' -Status 'Info' `
            -Detail ("Windows Event Collector service Start={0} (2=automatic, 3=manual, 4=disabled; from the registry because the SCM is not reachable)" -f $wecStart)
        return $r
    }
}

function Get-YWLapsConfiguration {
    <#
    .SYNOPSIS
        LAPS (legacy and Windows LAPS) configuration and readability of the local password.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Security Controls' -Name 'Get-YWLapsConfiguration' -Format $Format -Output $Output -Body {
        $r = @()
        $legacy = 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPx'
        $modern = 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS'
        $found = $false
        foreach ($k in @($legacy, $modern)) {
            if (-not (Test-Path -ErrorAction SilentlyContinue $k)) { continue }
            $found = $true
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWLapsConfiguration' -Target $k -Status 'Info' `
                -Detail 'LAPS policy key present.'
        }
        $dll = Get-Item "$env:SystemRoot\System32\AdmPx.dll" -ErrorAction SilentlyContinue
        $lapsDll = Get-Item "$env:SystemRoot\System32\LAPS.dll" -ErrorAction SilentlyContinue
        if ($dll) { $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWLapsConfiguration' -Target 'AdmPx.dll' -Status 'Info' -Detail ("Legacy LAPS DLL present ({0})" -f $dll.VersionInfo.FileVersion) }
        if ($lapsDll) { $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWLapsConfiguration' -Target 'LAPS.dll' -Status 'Info' -Detail ("Windows LAPS DLL present ({0})" -f $lapsDll.VersionInfo.FileVersion) }
        if (-not $found -and -not $dll -and -not $lapsDll) {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWLapsConfiguration' -Target 'LAPS' -Status 'Info' `
                -Detail 'LAPS is not deployed: the local administrator password may be shared across the estate.'
        }
        return $r
    }
}

function Get-YWWdigest {
    <#
    .SYNOPSIS
        WDigest UseLogonCredential (cleartext credentials in LSASS).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Security Controls' -Name 'Get-YWWdigest' -Format $Format -Output $Output -Body {
        $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
        $v = Get-YWRegValue $k 'UseLogonCredential'
        if ($v -eq 1) {
            return (New-YWResult -Category 'Security Controls' -Check 'Get-YWWdigest' -Target 'UseLogonCredential' -Status 'Potentially Vulnerable' -Severity 'High' `
                    -Detail 'WDigest keeps cleartext credentials in LSASS: credential dumping becomes far more effective.')
        }
        return (New-YWResult -Category 'Security Controls' -Check 'Get-YWWdigest' -Target 'UseLogonCredential' -Status 'Info' `
                -Detail ("UseLogonCredential={0} (absent or 0 means cleartext WDigest is disabled)" -f $v))
    }
}

function Get-YWLsaProtection {
    <#
    .SYNOPSIS
        LSA protection (RunAsPPL) state.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Security Controls' -Name 'Get-YWLsaProtection' -Format $Format -Output $Output -Body {
        $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $ppl = Get-YWRegValue $k 'RunAsPPL'
        $pplBoot = Get-YWRegValue $k 'RunAsPPLBoot'
        $status = 'Info'
        $detail = ("RunAsPPL={0} RunAsPPLBoot={1}" -f $ppl, $pplBoot)
        if ($ppl -ne 1) { $detail += ' - LSASS is not a protected process: credential dumping tools (e.g. mimikatz sekurlsa) are usable as administrator.' }
        return (New-YWResult -Category 'Security Controls' -Check 'Get-YWLsaProtection' -Target 'RunAsPPL' -Status $status -Detail $detail)
    }
}


function Get-YWCredentialGuard {
    <#
    .SYNOPSIS
        Credential Guard / VBS configuration (registry, enriched by WMI when available).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Security Controls' -Name 'Get-YWCredentialGuard' -Format $Format -Output $Output -Body {
        $r = @()
        $dg = Get-YWDeviceGuardInfo
        $running = @($dg.ServicesRunning)
        $cgRunning = ($running -contains 1) -or ($running -contains 2)

        $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWCredentialGuard' -Target 'LsaCfgFlags' -Status 'Info' `
            -Detail ("LsaCfgFlags={0} (1=enabled with UEFI lock, 2=enabled without lock) | CredentialGuard scenario Enabled={1}" -f $dg.LsaCfgFlags, $dg.CredentialGuard)
        $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWCredentialGuard' -Target 'DeviceGuard' -Status 'Info' `
            -Detail ("source {0} | VBS configured={1} status={2} | SecurityServicesRunning={3}" -f $dg.Source, $dg.VbsConfigured, $dg.VbsStatus, ($running -join ','))

        $cgOn = ($dg.LsaCfgFlags -eq 1) -or ($dg.LsaCfgFlags -eq 2) -or ($dg.CredentialGuard -eq 1) -or $cgRunning
        if (-not $cgOn) {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWCredentialGuard' -Target 'Credential Guard' -Status 'Potentially Vulnerable' -Severity 'Medium' `
                -Detail 'Credential Guard is not enabled: LSASS holds reusable secrets (NTLM hashes, Kerberos tickets) that can be dumped once administrative rights are obtained.'
        }
        else {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWCredentialGuard' -Target 'Credential Guard' -Status 'Secure' `
                -Detail 'Credential Guard appears to be configured.'
        }
        return $r
    }
}

function Get-YWCachedLogonsCount {
    <#
    .SYNOPSIS
        Cached domain credential count.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Security Controls' -Name 'Get-YWCachedLogonsCount' -Format $Format -Output $Output -Body {
        $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $v = Get-YWRegValue $k 'CachedLogonsCount'
        $status = 'Info'
        $detail = ("CachedLogonsCount={0}" -f $v)
        if ($null -ne $v -and [int]$v -gt 2) { $detail += ' - several cached domain credential sets are recoverable offline (registry hive / secretsdump).' }
        return (New-YWResult -Category 'Security Controls' -Check 'Get-YWCachedLogonsCount' -Target 'CachedLogonsCount' -Status $status -Detail $detail)
    }
}

function Get-YWAlwaysInstallElevated {
    <#
    .SYNOPSIS
        AlwaysInstallElevated in HKCU and HKLM: any user can install an MSI as SYSTEM.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Security Controls' -Name 'Get-YWAlwaysInstallElevated' -Format $Format -Output $Output -Body {
        $r = @()
        $hklm = Get-YWRegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
        $hkcu = Get-YWRegValue 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
        $detail = ("HKLM AlwaysInstallElevated={0} / HKCU AlwaysInstallElevated={1}" -f $hklm, $hkcu)
        if ($hklm -eq 1 -and $hkcu -eq 1) {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWAlwaysInstallElevated' -Target 'AlwaysInstallElevated' -Status 'Vulnerable' -Severity 'Critical' `
                -Detail ($detail + ' - any user can install an MSI that runs as NT AUTHORITY\SYSTEM (msiexec /i payload.msi).')
        }
        elseif ($hklm -eq 1 -or $hkcu -eq 1) {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWAlwaysInstallElevated' -Target 'AlwaysInstallElevated' -Status 'Potentially Vulnerable' -Severity 'Low' `
                -Detail ($detail + ' - only one of the two keys is set; both are required for the SYSTEM install behaviour.')
        }
        else {
            $r += New-YWResult -Category 'Security Controls' -Check 'Get-YWAlwaysInstallElevated' -Target 'AlwaysInstallElevated' -Status 'Info' -Detail $detail
        }
        return $r
    }
}

# ---------------------------------------------------------------------------
# Region: WSUS
# ---------------------------------------------------------------------------

function Get-YWWSUSConfiguration {
    <#
    .SYNOPSIS
        WSUS client configuration, including plain HTTP WUServer (WSUSpect / CVE-2020-1013 lead).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'WSUS' -Name 'Get-YWWSUSConfiguration' -Format $Format -Output $Output -Body {
        $r = @()
        $wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
        $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
        $server = Get-YWRegValue $wu 'WUServer'
        $statusServer = Get-YWRegValue $wu 'WUStatusServer'
        $useWu = Get-YWRegValue $au 'UseWUServer'

        if (-not $server) {
            return (New-YWResult -Category 'WSUS' -Check 'Get-YWWSUSConfiguration' -Target 'WUServer' -Status 'Info' `
                    -Detail 'No WSUS server configured (client updates directly from Microsoft or another MDM).')
        }
        $r += New-YWResult -Category 'WSUS' -Check 'Get-YWWSUSConfiguration' -Target $server -Status 'Info' `
            -Detail ("WUServer={0} WUStatusServer={1} UseWUServer={2}" -f $server, $statusServer, $useWu)

        if ($server -match '^http://') {
            $sev = 'Medium'
            $st = 'Potentially Vulnerable'
            if ($useWu -eq 1) {
                $r += New-YWResult -Category 'WSUS' -Check 'Get-YWWSUSConfiguration' -Target $server -Status $st -Severity $sev `
                    -Detail 'WSUS metadata is fetched over plain HTTP and UseWUServer=1: the update channel is a documented interception path (WSUSpect/pyWSUS, CVE-2020-1013). Interception requires network position plus proxy/certificate control - verify before use.'
            }
            else {
                $r += New-YWResult -Category 'WSUS' -Check 'Get-YWWSUSConfiguration' -Target $server -Status 'Info' `
                    -Detail 'WUServer is HTTP but UseWUServer is not 1, so this endpoint is not selected by policy.'
            }
        }

        $proxy = Get-YWRegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' 'ProxyServer'
        if ($proxy) {
            $r += New-YWResult -Category 'WSUS' -Check 'Get-YWWSUSConfiguration' -Target 'Proxy' -Status 'Potentially Vulnerable' -Severity 'Low' `
                -Detail ("A user proxy ({0}) is configured and Windows Update uses the current user proxy settings: local PyWSUS interception becomes possible if a privileged update runs in this session." -f $proxy)
        }
        return $r
    }
}

function Get-YWWSUSLocalIndicators {
    <#
    .SYNOPSIS
        Local WSUS artefacts (SUSDB, console, SoftwareDistribution, WID instance).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'WSUS' -Name 'Get-YWWSUSLocalIndicators' -Format $Format -Output $Output -Body {
        $r = @()
        $paths = @(
            'C:\Program Files\Update Services',
            'C:\Program Files\Update Services\Database\SUSDB.mdf',
            'C:\Windows\SoftwareDistribution',
            'C:\Windows\System32\wsusscn2.cab'
        )
        foreach ($p in $paths) {
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $p)) { continue }
            $w = Test-YWPathWritable -Path $p
            $st = 'Info'
            $sev = 'Info'
            if ($w) { $st = 'Potentially Vulnerable'; $sev = 'Low' }
            $r += New-YWResult -Category 'WSUS' -Check 'Get-YWWSUSLocalIndicators' -Target $p -Status $st -Severity $sev `
                -Detail ("Present. Writable by current user: {0}" -f $w)
        }

        $svc = Get-YWServiceInfo -Name 'WsusService'
        if ($svc) {
            $r += New-YWResult -Category 'WSUS' -Check 'Get-YWWSUSLocalIndicators' -Target 'WsusService' -Status 'Potentially Vulnerable' -Severity 'Medium' `
                -Detail ("This host runs the WSUS server role (state {0}, start {1}, source {2}). If the current identity can publish/approve updates, SUSDB custom-update abuse is a documented path (requires DB EXECUTE rights - verify)." -f $svc.Status, $svc.StartType, $svc.Source)
        }
        $wid = Get-YWServiceInfo -Name 'MSSQL$MICROSOFT##WID'
        if ($wid) {
            $r += New-YWResult -Category 'WSUS' -Check 'Get-YWWSUSLocalIndicators' -Target 'WID' -Status 'Info' `
                -Detail ("Windows Internal Database instance present (state {0}, start {1}) - hosts SUSDB." -f $wid.Status, $wid.StartType)
        }
        return $r
    }
}
