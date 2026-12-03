
# ---------------------------------------------------------------------------
# Region: Kernel, pipes, handles, UAC and other escalation surfaces
# ---------------------------------------------------------------------------

function Get-YWNamedPipes {
    <#
    .SYNOPSIS
        Named pipes whose DACL lets the current user write to them, plus pipes
        known to belong to privileged services (tapsrv, spoolss, lsarpc, ...).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Misc Escalation' -Name 'Get-YWNamedPipes' -Format $Format -Output $Output -Body {
        $r = @()
        Initialize-YWNative
        $interesting = @(
            'lsarpc', 'samr', 'netlogon', 'srvsvc', 'spoolss', 'winreg', 'atsvc', 'epmapper',
            'tapsrv', 'atsvc', 'wkssvc', 'eventlog', 'cert', 'keysvc', 'msgsvc', 'ntsvcs',
            'plugplay', 'protected_storage', 'rot', 'scerpc', 'schedsvc', 'winlogonrpc',
            'remcom', 'psexesvc', 'status_*'
        )
        $pipes = @()
        try { $pipes = @(Get-ChildItem -Path '\\.\pipe\' -ErrorAction Stop) } catch { }
        if ($pipes.Count -eq 0) {
            return (New-YWResult -Category 'Misc Escalation' -Check 'Get-YWNamedPipes' -Status 'Unknown' -Detail 'Could not enumerate \\.\pipe\.')
        }

        $writable = 0
        $readableSddl = 0
        foreach ($p in $pipes) {
            $name = $p.Name
            $sddl = $null
            try { $sddl = [YawpecNative]::GetPipeSddl($name) } catch { }
            if ($sddl) { $readableSddl++ }
            $isInteresting = $false
            foreach ($i in $interesting) {
                if ($name -like $i) { $isInteresting = $true; break }
            }

            if ($sddl) {
                $mask = Get-YWSddlAccessForCurrentUser -Sddl $sddl
                if (Test-YWMaskHasFileWrite -Mask $mask) {
                    $writable++
                    # Which ACE gives us the write access? Everyone / Authenticated
                    # Users / Interactive / Users write masks are the default for
                    # named pipe clients and prove nothing on their own.
                    $broad = @('S-1-1-0', 'S-1-5-11', 'S-1-5-4', 'S-1-5-32-545')
                    $broadWrite = $false
                    foreach ($ace in (Parse-YWSddlDacl -Sddl $sddl)) {
                        if ($ace.Type -ne 'Allow' -or $ace.InheritOnly) { continue }
                        if ($broad -notcontains $ace.Sid) { continue }
                        if (Test-YWMaskHasFileWrite -Mask (ConvertTo-YWServiceMask -Mask $ace.Mask)) { $broadWrite = $true; break }
                    }
                    if (-not $broadWrite -and $isInteresting) {
                        $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWNamedPipes' -Target ('\\.\pipe\' + $name) -Status 'Potentially Vulnerable' -Severity 'Low' `
                            -Detail ("Privileged-service pipe whose DACL lets this user write to it (mask 0x{0:X}). Only exploitable if the server impersonates the client or parses attacker-supplied data. SDDL: {1}" -f $mask, $sddl)
                    }
                    else {
                        $why = 'client-side write access is the Windows default for named pipes'
                        if ($isInteresting) { $why = 'the write mask comes from an Everyone / Authenticated Users / Users ACE, which is the Windows default for pipe clients' }
                        $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWNamedPipes' -Target ('\\.\pipe\' + $name) -Status 'Info' `
                            -Detail ("Pipe accepts client writes (mask 0x{0:X}) but {1}; only exploitable if the server impersonates the client or parses attacker data. SDDL: {2}" -f $mask, $why, $sddl)
                    }
                    continue
                }
                if ($isInteresting) {
                    $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWNamedPipes' -Target ('\\.\pipe\' + $name) -Status 'Info' `
                        -Detail ("Privileged-service pipe reachable (mask 0x{0:X}). SDDL: {1}" -f $mask, $sddl)
                    continue
                }
            }
            elseif ($isInteresting) {
                $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWNamedPipes' -Target ('\\.\pipe\' + $name) -Status 'Info' `
                    -Detail 'Privileged-service pipe exposed but its security descriptor could not be read with the current rights.'
            }
        }

        $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWNamedPipes' -Target 'Summary' -Status 'Info' `
            -Detail ("{0} pipes enumerated, {1} DACLs readable, {2} writable by this user." -f $pipes.Count, $readableSddl, $writable)
        return $r
    }
}

function Get-YWLeakedHandlers {
    <#
    .SYNOPSIS
        Processes owned by another (privileged) account whose handle tables this
        user can open with PROCESS_DUP_HANDLE - the classic "leaked handler" lead.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Misc Escalation' -Name 'Get-YWLeakedHandlers' -Format $Format -Output $Output -Body {
        $r = @()
        Initialize-YWNative
        $owners = Get-YWProcessOwnerMap
        $mySid = $null
        try { $mySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch { }
        $hits = 0
        foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
            $sid = $owners[[int]$p.Id]
            if (-not $sid) { continue }
            if ($sid -eq $mySid) { continue }
            if (-not (Test-YWSidPrivileged -Sid $sid)) { continue }
            $canDup = $false
            try { $canDup = [YawpecNative]::CanOpenProcessWithDupHandle($p.Id) } catch { }
            if (-not $canDup) { continue }
            $hits++
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWLeakedHandlers' -Target ("{0} (PID {1})" -f $p.ProcessName, $p.Id) -Status 'Potentially Vulnerable' -Severity 'Medium' `
                -Detail ("Process runs as privileged SID {0} and can be opened with PROCESS_DUP_HANDLE. Dump its handles and look for inheritable privileged objects (tokens, file handles, section objects)." -f $sid)
        }
        if ($hits -eq 0) {
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWLeakedHandlers' -Target 'Summary' -Status 'Info' `
                -Detail 'No privileged process exposes PROCESS_DUP_HANDLE to this user (tapsrv-style leaked handler abuse not directly reachable).'
        }
        return $r
    }
}

function Get-YWUacBypassArtifacts {
    <#
    .SYNOPSIS
        User-hive keys abused by UAC auto-elevation bypasses (fodhelper, sdclt,
        eventvwr, computerdefaults, ...) and the UAC settings that make them work.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Misc Escalation' -Name 'Get-YWUacBypassArtifacts' -Format $Format -Output $Output -Body {
        $r = @()
        $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        $enableLua = Get-YWRegValue $sys 'EnableLUA'
        $consent = Get-YWRegValue $sys 'ConsentPromptBehaviorAdmin'
        $secureDesktop = Get-YWRegValue $sys 'PromptOnSecureDesktop'
        $uacOn = ($enableLua -ne 0)
        $bypassFriendly = ($consent -ne 2) -and ($secureDesktop -ne 1)

        $keys = @(
            @{ Key = 'HKCU:\Software\Classes\ms-settings\shell\open\command'; Vector = 'fodhelper / computerdefaults' },
            @{ Key = 'HKCU:\Software\Classes\ms-settings\CurVer'; Vector = 'ms-settings COM hijack' },
            @{ Key = 'HKCU:\Software\Classes\mscfile\shell\open\command'; Vector = 'eventvwr.exe' },
            @{ Key = 'HKCU:\Software\Classes\Folder\shell\open\command'; Vector = 'sdclt.exe' },
            @{ Key = 'HKCU:\Software\Classes\exefile\shell\runas\command'; Vector = 'runas command hijack' },
            @{ Key = 'HKCU:\Software\Classes\exefile\shell\runasuser\command'; Vector = 'runas command hijack (runasuser)' },
            @{ Key = 'HKCU:\Software\Classes\ms-settings\shell\open\DelegateExecute'; Vector = 'DelegateExecute hijack' },
            @{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\App Paths\wusa.exe'; Vector = 'wusa / App Path hijack' }
        )

        foreach ($k in $keys) {
            if (-not (Test-Path -ErrorAction SilentlyContinue $k.Key)) { continue }
            $vals = Get-YWRegValues $k.Key
            $cmd = ''
            if ($vals) {
                if ($vals.ContainsKey('')) { $cmd = [string]$vals[''] }
                if ($vals.ContainsKey('DelegateExecute')) { $cmd += ' [DelegateExecute=' + $vals['DelegateExecute'] + ']' }
            }
            $st = 'Potentially Vulnerable'
            $sev = 'High'
            if (-not $uacOn) { $st = 'Info'; $sev = 'Info' }
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWUacBypassArtifacts' -Target $k.Key -Status $st -Severity $sev `
                -Detail ("{0} key exists and is user-writable. Vector: {1}. Current command: {2}" -f $k.Key, $k.Vector, $(if ($cmd) { $cmd } else { '(empty)' }))
        }

        $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWUacBypassArtifacts' -Target 'UAC' -Status 'Info' `
            -Detail ("EnableLUA={0} ConsentPromptBehaviorAdmin={1} PromptOnSecureDesktop={2}" -f $enableLua, $consent, $secureDesktop)
        if ($uacOn -and $bypassFriendly) {
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWUacBypassArtifacts' -Target 'Auto-elevation' -Status 'Potentially Vulnerable' -Severity 'Medium' `
                -Detail 'UAC prompts for consent (not credentials) on the normal desktop: auto-elevating Windows binaries can be hijacked from the user hive for a silent high-integrity shell.'
        }
        return $r
    }
}

function Get-YWPotatoVectors {
    <#
    .SYNOPSIS
        Impersonation rights and local RPC/print services that enable the
        Potato family of escalation attacks (SeImpersonate dependent).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Misc Escalation' -Name 'Get-YWPotatoVectors' -Format $Format -Output $Output -Body {
        $r = @()
        $privs = @{}
        try {
            foreach ($line in (& whoami.exe /priv /fo csv /nh 2>$null)) {
                $cols = ($line -split '","') -replace '"', ''
                if ($cols.Count -ge 3) { $privs[$cols[0]] = $cols[2] }
            }
        }
        catch { }

        $imp = @('SeImpersonatePrivilege', 'SeAssignPrimaryTokenPrivilege')
        $hasImp = $false
        foreach ($p in $imp) {
            if ($privs.ContainsKey($p) -and $privs[$p] -match 'Enabled') { $hasImp = $true }
        }

        if ($hasImp) {
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWPotatoVectors' -Target 'Impersonation rights' -Status 'Potentially Vulnerable' -Severity 'High' `
                -Detail 'The token holds SeImpersonate/SeAssignPrimaryToken: any local service that accepts a connection and impersonates the client can be turned into SYSTEM (PrintSpoofer, GodPotato, SweetPotato, RoguePotato).'
        }

        foreach ($svc in @('Spooler', 'RpcSs', 'DcomLaunch', 'LanmanServer', 'EFS')) {
            $s = Get-YWServiceInfo -Name $svc
            if (-not $s) { continue }
            $relevant = $hasImp -and ($s.Status -eq 'Running')
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWPotatoVectors' -Target $svc -Status $(if ($relevant) { 'Potentially Vulnerable' } else { 'Info' }) `
                -Severity $(if ($relevant) { 'Medium' } else { 'Info' }) `
                -Detail ("Service {0} is {1}. {2}" -f $svc, $s.Status, $(if ($relevant) { 'Running service with impersonation rights in the token = Potato primitives available.' } else { 'Not an immediate impersonation primitive.' }))
        }

        # Spooler / print subsystem leads (PrintNightmare and PrintSpoofer)
        $printKeys = @{
            'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' = 'Point and Print'
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Printers\PointAndPrint' = 'Point and Print (legacy)'
        }
        foreach ($k in $printKeys.Keys) {
            if (-not (Test-Path -ErrorAction SilentlyContinue $k)) { continue }
            $vals = Get-YWRegValues $k
            $detail = ''
            if ($vals) { $detail = (($vals.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { '{0}={1}' -f $_.Name, $_.Value }) -join ' ') }
            $st = 'Potentially Vulnerable'
            if ($detail -match '(?i)RestrictDriverInstallationToAdministrators\s*=\s*1') { $st = 'Info' }
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWPotatoVectors' -Target $k -Status $st -Severity 'Medium' `
                -Detail ("Point and Print policy present: {0}" -f $detail)
        }
        $restrict = Get-YWRegValue 'HKLM:\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'RestrictDriverInstallationToAdministrators'
        if ($null -eq $restrict) {
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWPotatoVectors' -Target 'RestrictDriverInstallationToAdministrators' -Status 'Potentially Vulnerable' -Severity 'Medium' `
                -Detail 'RestrictDriverInstallationToAdministrators is not configured: printer driver installation (PrintNightmare / CVE-2021-34527 class) may still be possible when the spooler is running.'
        }
        return $r
    }
}

function Get-YWKrbRelayUpIndicators {
    <#
    .SYNOPSIS
        Conditions that make the KrbRelayUp / RelayUp-style local RBCD attack viable
        (domain joined host, unconstrained delegation, missing LDAP signing).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Misc Escalation' -Name 'Get-YWKrbRelayUpIndicators' -Format $Format -Output $Output -Body {
        $r = @()
        $dom = Get-YWDomainInfo
        $domain = $dom.Domain
        $domainJoined = [bool]$dom.PartOfDomain
        $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWKrbRelayUpIndicators' -Target 'Domain membership' -Status 'Info' `
            -Detail ("PartOfDomain={0} Domain={1} (source: {2})" -f $domainJoined, $domain, $dom.Source)

        if (-not $domainJoined) {
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWKrbRelayUpIndicators' -Target 'KrbRelayUp' -Status 'Secure' `
                -Detail 'Host is not domain joined: local RBCD/Kerberos relay escalation is not applicable.'
            return $r
        }

        $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWKrbRelayUpIndicators' -Target 'KrbRelayUp' -Status 'Potentially Vulnerable' -Severity 'Medium' `
            -Detail 'Domain-joined host: KrbRelayUp is viable when LDAP signing/channel binding are not enforced on the DC and the machine account quota is not zero - verify on the DC, do not assume.'

        $ldap = @('HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters')
        foreach ($k in $ldap) {
            if (-not (Test-Path -ErrorAction SilentlyContinue $k)) { continue }
            $v = Get-YWRegValue $k 'LdapEnforceChannelBinding'
            if ($null -ne $v) {
                $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWKrbRelayUpIndicators' -Target 'LdapEnforceChannelBinding' -Status 'Info' -Detail ("Value on this host (only meaningful on a DC): {0}" -f $v)
            }
        }
        return $r
    }
}

function Get-YWVeeamIndicators {
    <#
    .SYNOPSIS
        Veeam Backup & Replication artefacts (service accounts, stored credentials).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Misc Escalation' -Name 'Get-YWVeeamIndicators' -Format $Format -Output $Output -Body {
        $r = @()
        $found = $false
        foreach ($svcName in @('VeeamBackupSvc', 'VeeamBrokerSvc', 'VeeamCatalogSvc', 'VeeamMountSvc', 'VeeamNFSSvc', 'VeeamTransportSvc', 'VeeamDeploymentSvc')) {
            $s = Get-YWServiceInfo -Name $svcName
            if (-not $s) { continue }
            $found = $true
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWVeeamIndicators' -Target $svcName -Status 'Potentially Vulnerable' -Severity 'Medium' `
                -Detail ("Veeam service present ({0}/{1}). Check its logon account and C:\ProgramData\Veeam for stored credentials; Veeam backup operators can typically read every backed-up file." -f $s.Status, $s.StartType)
        }
        if (Test-Path -ErrorAction SilentlyContinue 'C:\ProgramData\Veeam') {
            $found = $true
            $w = Test-YWPathWritable -Path 'C:\ProgramData\Veeam'
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWVeeamIndicators' -Target 'C:\ProgramData\Veeam' -Status $(if ($w) { 'Vulnerable' } else { 'Info' }) `
                -Severity $(if ($w) { 'High' } else { 'Info' }) `
                -Detail ("Veeam data directory present, writable by this user: {0}" -f $w)
        }
        if (-not $found) {
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWVeeamIndicators' -Target 'Veeam' -Status 'Info' -Detail 'No Veeam components detected.'
        }
        return $r
    }
}

function Get-YWModifiableRegistryKeys {
    <#
    .SYNOPSIS
        Sensitive HKLM keys (SAM/SECURITY/Winlogon/LSA/Environment/IFEO) whose
        ACL allows this user to modify them.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Misc Escalation' -Name 'Get-YWModifiableRegistryKeys' -Format $Format -Output $Output -Body {
        $r = @()
        $keys = @(
            'HKLM:\SAM', 'HKLM:\SECURITY', 'HKLM:\SYSTEM', 'HKLM:\SOFTWARE',
            'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
            'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
            'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa',
            'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders',
            'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager',
            'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment',
            'HKLM:\SYSTEM\CurrentControlSet\Services',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'
        )
        foreach ($k in $keys) {
            if (-not (Test-Path -ErrorAction SilentlyContinue $k)) { continue }
            $writable = Test-YWRegistryWritable -Key $k
            $summary = ''
            $acl = Get-YWRegistryAccess -Key $k
            if ($acl) { $summary = (($acl | Sort-Object) -join ', ') }
            if ($writable) {
                $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWModifiableRegistryKeys' -Target $k -Status 'Vulnerable' -Severity 'High' `
                    -Detail ("User can modify this sensitive key. Effective rights: {0}" -f $summary)
            }
            else {
                $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWModifiableRegistryKeys' -Target $k -Status 'Secure' -Severity 'Info' `
                    -Detail ("No write/ownership rights. Effective rights: {0}" -f $summary)
            }
        }
        return $r
    }
}

function Get-YWWritableSystemDirectories {
    <#
    .SYNOPSIS
        System/Program Files directories writable by the current user.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Misc Escalation' -Name 'Get-YWWritableSystemDirectories' -Format $Format -Output $Output -Body {
        $r = @()
        $dirs = @(
            'C:\Windows', 'C:\Windows\System32', 'C:\Windows\System32\drivers', 'C:\Windows\System32\spool',
            'C:\Windows\System32\wbem', 'C:\Windows\System32\Tasks', 'C:\Windows\Temp', 'C:\Windows\System32\inetsrv',
            'C:\Program Files', 'C:\Program Files\Common Files', 'C:\Program Files (x86)',
            'C:\Program Files (x86)\Common Files', 'C:\ProgramData', 'C:\'
        )
        foreach ($d in $dirs) {
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $d)) { continue }
            $rights = Get-YWFileSystemAccess -Path $d
            if (-not (Test-YWAccessHas -Rights $rights -Names $script:YWWriteRights)) { continue }

            # AppendData alone (FILE_ADD_SUBDIRECTORY) lets the user create
            # folders but no files: that is the Windows default on C:\ and on
            # ProgramData-like roots, so it is informational, not a finding.
            $appendOnly = -not (Test-YWAccessHas -Rights $rights -Names @(
                    'FullControl', 'Modify', 'WriteData', 'CreateFiles', 'WriteAttributes', 'WriteExtendedAttributes'))

            $note = 'Writable directory inside a protected tree.'
            if ($d -like '*\Temp') { $note = 'World-writable temp directory.' }
            # Windows grants Users CreateFiles/WriteData on these two containers by
            # design (the per-user half of a task definition, the shared part of
            # ProgramData). Writing there gives no new rights: registering a task
            # that runs elevated still needs an administrator, and a ProgramData
            # file is only reachable when a privileged component loads it.
            if ($d -in @('C:\ProgramData', 'C:\Windows\System32\Tasks')) {
                $appendOnly = $true
                $byDesign = $true
                $note = 'Users may create files/sub-folders here by default (Windows ACL design); a new file only matters if a privileged component loads it from this path.'
            }
            if ($appendOnly -and -not $byDesign) {
                $note = 'Only AppendData is granted: users may create sub-folders here (Windows default), not files.'
            }
            elseif ($d -eq 'C:\') {
                $note = 'Root of the system drive is writable.'
            }

            if ($appendOnly) {
                $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWWritableSystemDirectories' -Target $d -Status 'Info' -Severity 'Info' `
                    -Detail ("{0} Effective rights: {1}" -f $note, (Get-YWAccessSummary -Path $d))
            }
            else {
                $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWWritableSystemDirectories' -Target $d -Status 'Potentially Vulnerable' -Severity 'Medium' `
                    -Detail ("{0} Effective rights: {1}" -f $note, (Get-YWAccessSummary -Path $d))
            }
        }
        return $r
    }
}

function Get-YWPathEnvironmentHijack {
    <#
    .SYNOPSIS
        PATH entries this user can write to, and missing PATH directories whose
        parent is writable (executable search-order hijacking).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Misc Escalation' -Name 'Get-YWPathEnvironmentHijack' -Format $Format -Output $Output -Body {
        $r = @()
        $pathVar = [Environment]::GetEnvironmentVariable('Path')
        $entries = @($pathVar -split ';' | Where-Object { $_ -and $_.Trim() })
        foreach ($e in $entries) {
            $expanded = [Environment]::ExpandEnvironmentVariables($e.Trim().Trim('"'))
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $expanded)) {
                $parent = Split-Path -Path $expanded -Parent
                if ($parent -and (Test-Path -ErrorAction SilentlyContinue -LiteralPath $parent) -and (Test-YWPathWritable -Path $parent)) {
                    $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWPathEnvironmentHijack' -Target $expanded -Status 'Vulnerable' -Severity 'High' `
                        -Detail 'PATH entry does not exist and its parent is writable: create the folder and drop a binary named like a commonly invoked tool (DLL/EXE search order hijack).'
                }
                else {
                    $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWPathEnvironmentHijack' -Target $expanded -Status 'Info' `
                        -Detail 'PATH entry does not exist but its parent is not writable.'
                }
                continue
            }
            if (Test-YWPathWritable -Path $expanded) {
                $profileRoot = ''
                if ($env:USERPROFILE) { $profileRoot = $env:USERPROFILE.TrimEnd('\').ToLowerInvariant() }
                $low = $expanded.ToLowerInvariant()
                if ($profileRoot -and ($low -eq $profileRoot -or $low.StartsWith($profileRoot + '\'))) {
                    $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWPathEnvironmentHijack' -Target $expanded -Status 'Info' -Severity 'Low' `
                        -Detail ("Writable PATH entry inside this user's own profile. The user already controls this directory, so planting there gives no new rights. Effective rights: {0}" -f (Get-YWAccessSummary -Path $expanded))
                }
                else {
                    $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWPathEnvironmentHijack' -Target $expanded -Status 'Potentially Vulnerable' -Severity 'Medium' `
                        -Detail ("Writable PATH entry. Effective rights: {0}" -f (Get-YWAccessSummary -Path $expanded))
                }
            }
        }
        return $r
    }
}

function Get-YWRdpConfiguration {
    <#
    .SYNOPSIS
        RDP listener configuration and active sessions (session hijacking leads).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Misc Escalation' -Name 'Get-YWRdpConfiguration' -Format $Format -Output $Output -Body {
        $r = @()
        $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
        $deny = Get-YWRegValue $k 'fDenyTSConnections'
        $nla = Get-YWRegValue "$k\WinStations\RDP-Tcp" 'UserAuthentication'
        $secLayer = Get-YWRegValue "$k\WinStations\RDP-Tcp" 'SecurityLayer'
        $port = Get-YWRegValue "$k\WinStations\RDP-Tcp" 'PortNumber'
        $singleSession = Get-YWRegValue $k 'fSingleSessionPerUser'

        $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWRdpConfiguration' -Target 'RDP' -Status 'Info' `
            -Detail ("fDenyTSConnections={0} Port={1} UserAuthentication(NLA)={2} SecurityLayer={3} SingleSessionPerUser={4}" -f $deny, $port, $nla, $secLayer, $singleSession)

        if ($deny -eq 0) {
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWRdpConfiguration' -Target 'RDP listener' -Status 'Potentially Vulnerable' -Severity 'Low' `
                -Detail 'RDP is enabled on this host.'
        }

        $sessions = @()
        try { $sessions = @(& qwinsta.exe 2>$null) } catch { }
        foreach ($s in $sessions) {
            if ($s -match '(?i)\b(rdp-tcp|console)\b') {
                $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWRdpConfiguration' -Target 'Session' -Status 'Potentially Vulnerable' -Severity 'Medium' `
                    -Detail ("Active/disconnected session: {0}. With SeTcbPrivilege or an administrative token, another user's RDP session can be hijacked (tscon)." -f $s.Trim())
            }
        }
        return $r
    }
}

function Get-YWWdacPolicy {
    <#
    .SYNOPSIS
        AppLocker/WDAC code integrity policies that constrain or allow binary execution.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Misc Escalation' -Name 'Get-YWWdacPolicy' -Format $Format -Output $Output -Body {
        $r = @()
        $ci = 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy'
        $umci = Get-YWRegValue $ci 'UMCI_ProductName'
        $hvci = Get-YWRegValue $ci 'HVCI_ProductName'
        if ($umci) {
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWWdacPolicy' -Target 'UMCI' -Status 'Info' -Detail ("User-mode code integrity enabled: {0} (unsigned binaries will not run)." -f $umci)
        }
        if ($hvci) {
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWWdacPolicy' -Target 'HVCI' -Status 'Info' -Detail ("HVCI enabled: {0}" -f $hvci)
        }
        $sipolicy = "$env:SystemRoot\System32\CodeIntegrity\SiPolicy.p7b"
        if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $sipolicy) {
            $f = Get-Item -LiteralPath $sipolicy
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWWdacPolicy' -Target $sipolicy -Status 'Info' `
                -Detail ("Code integrity policy deployed ({0}, modified {1})." -f (Format-YWSize $f.Length), $f.LastWriteTime)
        }
        $appid = Get-YWServiceInfo -Name 'AppIDSvc'
        if ($appid) {
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWWdacPolicy' -Target 'AppIDSvc' -Status 'Info' -Detail ("AppLocker service: {0}" -f $appid.Status)
        }
        return $r
    }
}

function Get-YWRemoteManagementSurfaces {
    <#
    .SYNOPSIS
        WinRM, PowerShell remoting and other management endpoints reachable locally.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Misc Escalation' -Name 'Get-YWRemoteManagementSurfaces' -Format $Format -Output $Output -Body {
        $r = @()
        foreach ($svc in @('WinRM', 'WMSVC', 'TermService', 'SSH', 'sshd')) {
            $s = Get-YWServiceInfo -Name $svc
            if (-not $s) { continue }
            $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWRemoteManagementSurfaces' -Target $svc -Status 'Info' -Detail ("{0} / {1}" -f $s.Status, $s.StartType)
        }
        foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service')) {
            if (-not (Test-Path -ErrorAction SilentlyContinue $k)) { continue }
            $vals = Get-YWRegValues $k
            if ($vals) {
                $txt = (($vals.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | Select-Object -First 6 | ForEach-Object { '{0}={1}' -f $_.Name, $_.Value }) -join ' ')
                $r += New-YWResult -Category 'Misc Escalation' -Check 'Get-YWRemoteManagementSurfaces' -Target $k -Status 'Info' -Detail $txt
            }
        }
        return $r
    }
}
