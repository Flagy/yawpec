
# ---------------------------------------------------------------------------
# Region: Windows credentials
# ---------------------------------------------------------------------------

function Get-YWWinlogonCredentials {
    <#
    .SYNOPSIS
        Autologon credentials stored in the Winlogon key.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWWinlogonCredentials' -Format $Format -Output $Output -Body {
        $r = @()
        $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $user = Get-YWRegValue $k 'DefaultUserName'
        $domain = Get-YWRegValue $k 'DefaultDomainName'
        $pwd = Get-YWRegValue $k 'DefaultPassword'
        $auto = Get-YWRegValue $k 'AutoAdminLogon'
        $count = Get-YWRegValue $k 'AutoLogonCount'

        $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWWinlogonCredentials' -Target 'Winlogon' -Status 'Info' `
            -Detail ("DefaultUserName={0} DefaultDomainName={1} AutoAdminLogon={2} AutoLogonCount={3}" -f $user, $domain, $auto, $count)

        if ($pwd) {
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWWinlogonCredentials' -Target 'DefaultPassword' -Status 'Vulnerable' -Severity 'Critical' `
                -Detail ("Cleartext password stored in the registry for {0}\{1}: '{2}' (AutoAdminLogon={3})" -f $domain, $user, $pwd, $auto)
        }
        elseif ($auto -eq 1) {
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWWinlogonCredentials' -Target 'AutoAdminLogon' -Status 'Potentially Vulnerable' -Severity 'Low' `
                -Detail 'Autologon is enabled but no DefaultPassword is stored in the key (the credential may be held in LSA secrets).'
        }
        return $r
    }
}

function Get-YWUnattendedInstallFiles {
    <#
    .SYNOPSIS
        Unattend/Sysprep answer files and the credentials they may contain.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWUnattendedInstallFiles' -Format $Format -Output $Output -Body {
        $r = @()
        $files = New-Object System.Collections.ArrayList
        foreach ($p in @(
                'C:\unattend.xml', 'C:\autounattend.xml', 'C:\Windows\Panther\unattend.xml',
                'C:\Windows\Panther\Unattend\Unattend.xml', 'C:\Windows\System32\Sysprep\unattend.xml',
                'C:\Windows\System32\Sysprep\Panther\unattend.xml')) {
            if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $p) { [void]$files.Add((Get-Item -LiteralPath $p)) }
        }
        foreach ($f in (Get-YWFileCandidates -Roots @('C:\Windows\Panther', 'C:\Windows\System32\Sysprep') -Patterns @('*.xml') -MaxDepth 3 -MaxFiles 100)) {
            [void]$files.Add($f)
        }
        foreach ($f in ($files | Sort-Object -Property FullName -Unique)) {
            if (-not (Test-YWFileReadable -Path $f.FullName)) {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWUnattendedInstallFiles' -Target $f.FullName -Status 'Info' `
                    -Detail 'Unattend file present but not readable with the current rights.'
                continue
            }
            $hits = @(Select-YWFileSecrets -Path $f.FullName -Regex '(?i)(<Password>|<Value>.*</Value>|AutoLogon|Password|Username)' -Max 10)
            if ($hits.Count -gt 0) {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWUnattendedInstallFiles' -Target $f.FullName -Status 'Vulnerable' -Severity 'High' `
                    -Detail ("Readable unattend file with credential sections: " + ($hits -join ' | '))
            }
            else {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWUnattendedInstallFiles' -Target $f.FullName -Status 'Info' `
                    -Detail 'Readable unattend file without obvious credential fields.'
            }
        }
        return $r
    }
}

function Get-YWSamSystemBackups {
    <#
    .SYNOPSIS
        SAM/SYSTEM/SECURITY hive copies (RegBack, Repair, hives left on disk).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWSamSystemBackups' -Format $Format -Output $Output -Body {
        $r = @()
        $explicit = @(
            'C:\Windows\System32\config\RegBack\SAM',
            'C:\Windows\System32\config\RegBack\SYSTEM',
            'C:\Windows\System32\config\RegBack\SECURITY',
            'C:\Windows\Repair\SAM',
            'C:\Windows\Repair\SYSTEM',
            'C:\Windows\Repair\SECURITY',
            'C:\Windows\System32\config\SAM',
            'C:\Windows\System32\config\SYSTEM',
            'C:\Windows\System32\config\SECURITY'
        )
        foreach ($p in $explicit) {
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $p)) { continue }
            $readable = Test-YWFileReadable -Path $p
            $st = 'Info'
            $sev = 'Info'
            $note = 'Hive present but locked/unreadable - a shadow copy or backup of it is still valuable offline.'
            if ($readable) {
                $st = 'Potentially Vulnerable'
                $sev = 'Medium'
                $note = 'Hive is readable: local account hashes can be extracted offline (verify what the copy actually contains).'
            }
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWSamSystemBackups' -Target $p -Status $st -Severity $sev `
                -Detail ("{0} Readable={1} Size={2}" -f $note, $readable, (Format-YWSize (Get-Item -LiteralPath $p -Force).Length))
        }

        $search = Get-YWFileCandidates -Roots @('C:\Windows\Temp', 'C:\ProgramData', 'C:\', 'C:\Windows\System32\config') -Patterns @('SAM', 'SYSTEM', 'SECURITY', '*.hiv', '*.reg') -MaxDepth 2 -MaxFiles 120
        foreach ($f in $search) {
            if ($f.Name -notmatch '(?i)^(sam|system|security|ntuser\.dat|.*\.hiv|.*\.reg)$') { continue }
            if ($f.Length -lt 1024) { continue }
            if (-not (Test-YWFileReadable -Path $f.FullName)) { continue }
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWSamSystemBackups' -Target $f.FullName -Status 'Potentially Vulnerable' -Severity 'Medium' `
                -Detail ("Readable registry hive/backup ({0}, modified {1}) - candidate for offline credential extraction." -f (Format-YWSize $f.Length), $f.LastWriteTime)
        }
        return $r
    }
}

function Get-YWPuttySessions {
    <#
    .SYNOPSIS
        PuTTY saved sessions (hosts, users, proxy credentials, port forwardings).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWPuttySessions' -Format $Format -Output $Output -Body {
        $r = @()
        $root = 'HKCU:\Software\SimonTatham\PuTTY\Sessions'
        if (-not (Test-Path -ErrorAction SilentlyContinue $root)) {
            return (New-YWResult -Category 'Windows Credentials' -Check 'Get-YWPuttySessions' -Target $root -Status 'Info' -Detail 'No PuTTY sessions in the current user hive.')
        }
        foreach ($s in (Get-ChildItem $root -ErrorAction SilentlyContinue)) {
            $p = Get-YWRegValues $s.PSPath
            if (-not $p) { continue }
            $hostName = $p.HostName
            $userName = $p.UserName
            $proxyUser = $p.ProxyUsername
            $proxyPwd = $p.ProxyPassword
            $fwd = $p.PortForwardings
            $detail = ("Session '{0}' host={1} user={2}" -f $s.PSChildName, $hostName, $userName)
            if ($fwd) { $detail += " portForwardings=$fwd" }
            $st = 'Info'
            $sev = 'Info'
            if ($proxyPwd -or $proxyUser) {
                $st = 'Potentially Vulnerable'
                $sev = 'Medium'
                $detail += (" proxyUser={0} proxyPassword={1}" -f $proxyUser, $proxyPwd)
            }
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWPuttySessions' -Target $s.PSChildName -Status $st -Severity $sev -Detail $detail
        }
        return $r
    }
}

function Get-YWPuttyHostKeys {
    <#
    .SYNOPSIS
        PuTTY cached SSH host keys (known-hosts equivalent).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWPuttyHostKeys' -Format $Format -Output $Output -Body {
        $r = @()
        $root = 'HKCU:\Software\SimonTatham\PuTTY\SshHostKeys'
        if (-not (Test-Path -ErrorAction SilentlyContinue $root)) {
            return (New-YWResult -Category 'Windows Credentials' -Check 'Get-YWPuttyHostKeys' -Target $root -Status 'Info' -Detail 'No cached PuTTY host keys.')
        }
        $vals = Get-YWRegValues $root
        $names = @($vals.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name })
        $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWPuttyHostKeys' -Target $root -Status 'Info' `
            -Detail ("{0} cached host keys: {1}" -f $names.Count, (($names | Select-Object -First 20) -join ', '))
        return $r
    }
}

function Get-YWSSHKeys {
    <#
    .SYNOPSIS
        SSH private keys, authorized_keys and known_hosts readable by this user.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWSSHKeys' -Format $Format -Output $Output -Body {
        $r = @()
        $roots = @()
        foreach ($u in (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) {
            $roots += (Join-Path $u.FullName '.ssh')
        }
        $roots += @("$env:ProgramData\ssh", "$env:USERPROFILE\.ssh")
        $files = Get-YWFileCandidates -Roots $roots -Patterns @('id_rsa*', 'id_dsa*', 'id_ecdsa*', 'id_ed25519*', 'authorized_keys', 'known_hosts', '*.ppk', 'ssh_host_*') -MaxDepth 2 -MaxFiles 80
        foreach ($f in $files) {
            $readable = Test-YWFileReadable -Path $f.FullName
            if (-not $readable) {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWSSHKeys' -Target $f.FullName -Status 'Info' -Detail 'SSH material present but not readable.'
                continue
            }
            $isPrivate = ($f.Name -match '(?i)^(id_(rsa|dsa|ecdsa|ed25519)|.+\.ppk|ssh_host_.*_key)$')
            if ($isPrivate) {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWSSHKeys' -Target $f.FullName -Status 'Vulnerable' -Severity 'High' `
                    -Detail ("Readable SSH private key ({0}, modified {1})." -f (Format-YWSize $f.Length), $f.LastWriteTime)
            }
            else {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWSSHKeys' -Target $f.FullName -Status 'Info' `
                    -Detail ("SSH metadata file readable: {0} lines" -f (@(Get-Content -LiteralPath $f.FullName -ErrorAction SilentlyContinue).Count))
            }
        }
        return $r
    }
}

function Get-YWCloudCredentials {
    <#
    .SYNOPSIS
        Cloud CLI credential files (AWS, Azure, GCloud, Docker, Kubernetes).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWCloudCredentials' -Format $Format -Output $Output -Body {
        $r = @()
        $candidates = @()
        foreach ($u in (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) {
            $b = $u.FullName
            $candidates += @(
                (Join-Path $b '.aws\credentials'), (Join-Path $b '.aws\config'),
                (Join-Path $b '.azure\azureProfile.json'), (Join-Path $b '.azure\accessTokens.json'),
                (Join-Path $b '.config\gcloud\credentials.db'), (Join-Path $b '.config\gcloud\application_default_credentials.json'),
                (Join-Path $b '.kube\config'), (Join-Path $b '.docker\config.json'),
                (Join-Path $b '.terraform.d\credentials.tfrc.json'),
                (Join-Path $b '.git-credentials'), (Join-Path $b '.gitconfig'),
                (Join-Path $b 'AppData\Roaming\gcloud\credentials.db')
            )
        }
        foreach ($c in ($candidates | Sort-Object -Unique)) {
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $c)) { continue }
            if (-not (Test-YWFileReadable -Path $c)) {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWCloudCredentials' -Target $c -Status 'Info' -Detail 'Cloud credential file present but not readable.'
                continue
            }
            $hits = @(Select-YWFileSecrets -Path $c -Regex '(?i)(access_key|secret|token|password|refresh_token|client_secret|aws_access_key_id)' -Max 5)
            $st = 'Potentially Vulnerable'
            $sev = 'Medium'
            if ($hits.Count -gt 0) { $sev = 'High' }
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWCloudCredentials' -Target $c -Status $st -Severity $sev `
                -Detail ("Readable cloud/CLI credential file. Interesting lines: {0}" -f (($hits | Select-Object -First 3) -join ' | '))
        }

        foreach ($v in @('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AZURE_CLIENT_SECRET', 'GOOGLE_APPLICATION_CREDENTIALS', 'DOCKER_AUTH_CONFIG')) {
            $val = [Environment]::GetEnvironmentVariable($v)
            if ($val) {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWCloudCredentials' -Target $v -Status 'Vulnerable' -Severity 'High' `
                    -Detail ("Environment variable holds a cloud credential (value omitted from the report length check: {0} chars)." -f $val.Length)
            }
        }
        return $r
    }
}

function Get-YWMcAfeeSiteList {
    <#
    .SYNOPSIS
        McAfee Agent SiteList.xml (encrypted but reversible credentials).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWMcAfeeSiteList' -Format $Format -Output $Output -Body {
        $r = @()
        $paths = @(
            'C:\ProgramData\McAfee\Common Framework\SiteList.xml',
            'C:\Program Files\McAfee\Common Framework\SiteList.xml',
            'C:\Program Files (x86)\McAfee\Common Framework\SiteList.xml'
        )
        $found = $false
        foreach ($p in $paths) {
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $p)) { continue }
            $found = $true
            $readable = Test-YWFileReadable -Path $p
            $hits = @()
            if ($readable) { $hits = @(Select-YWFileSecrets -Path $p -Regex '(?i)(Password|DomainName|UserName|ServerUrl)' -Max 8) }
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWMcAfeeSiteList' -Target $p -Status $(if ($readable) { 'Vulnerable' } else { 'Potentially Vulnerable' }) `
                -Severity $(if ($readable) { 'High' } else { 'Low' }) `
                -Detail ("Readable={0}. {1}" -f $readable, ($hits -join ' | '))
        }
        if (-not $found) {
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWMcAfeeSiteList' -Target 'SiteList.xml' -Status 'Info' -Detail 'McAfee Agent SiteList.xml not present.'
        }
        return $r
    }
}

function Get-YWCachedGppPasswords {
    <#
    .SYNOPSIS
        Group Policy Preferences files with cpassword (locally cached copies included).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWCachedGppPasswords' -Format $Format -Output $Output -Body {
        $r = @()
        $files = Get-YWFileCandidates -Roots @('C:\ProgramData\Microsoft\Group Policy', 'C:\Windows\SYSVOL', 'C:\Windows\System32\GroupPolicy', 'C:\ProgramData') `
            -Patterns @('Groups.xml', 'Services.xml', 'Scheduledtasks.xml', 'DataSources.xml', 'Printers.xml', 'Drives.xml') -MaxDepth 4 -MaxFiles 150
        foreach ($f in $files) {
            if (-not (Test-YWFileReadable -Path $f.FullName)) { continue }
            $hits = @(Select-YWFileSecrets -Path $f.FullName -Regex '(?i)cpassword' -Max 5)
            if ($hits.Count -gt 0) {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWCachedGppPasswords' -Target $f.FullName -Status 'Vulnerable' -Severity 'High' `
                    -Detail ("cpassword found (AES key is published by Microsoft): " + ($hits -join ' | '))
            }
        }
        return $r
    }
}

function Get-YWIisConfiguration {
    <#
    .SYNOPSIS
        IIS configuration files, connection strings and writability of the web root.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWIisConfiguration' -Format $Format -Output $Output -Body {
        $r = @()
        $cfgs = @(
            "$env:SystemRoot\System32\inetsrv\config\applicationHost.config",
            "$env:SystemRoot\System32\inetsrv\config\administration.config",
            "$env:SystemRoot\System32\inetsrv\config\redirection.config"
        )
        foreach ($c in $cfgs) {
            if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $c)) { continue }
            $readable = Test-YWFileReadable -Path $c
            $dirW = Test-YWPathWritable -Path (Split-Path -Path $c -Parent)
            $hits = @()
            if ($readable) { $hits = @(Select-YWFileSecrets -Path $c -Regex '(?i)(password|userName|connectionString|physicalPath)' -Max 10) }
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWIisConfiguration' -Target $c -Status $(if ($dirW) { 'Vulnerable' } elseif ($readable) { 'Potentially Vulnerable' } else { 'Info' }) `
                -Severity $(if ($dirW) { 'High' } elseif ($readable) { 'Medium' } else { 'Info' }) `
                -Detail ("Readable={0} configDirWritable={1}. {2}" -f $readable, $dirW, (($hits | Select-Object -First 5) -join ' | '))
        }

        if (Test-Path -ErrorAction SilentlyContinue 'C:\inetpub') {
            foreach ($d in (Get-ChildItem 'C:\inetpub' -Directory -ErrorAction SilentlyContinue)) {
                if (Test-YWPathWritable -Path $d.FullName) {
                    $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWIisConfiguration' -Target $d.FullName -Status 'Vulnerable' -Severity 'High' `
                        -Detail 'IIS directory is writable: dropping an .aspx/.asp shell executes as the application pool identity (not necessarily privileged - verify the pool account).'
                }
            }
        }

        $appcmd = Get-Item "$env:SystemRoot\System32\inetsrv\appcmd.exe" -ErrorAction SilentlyContinue
        if ($appcmd) {
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWIisConfiguration' -Target 'appcmd.exe' -Status 'Info' `
                -Detail ("IIS is installed (appcmd {0}). 'appcmd list apppool /text:*' exposes pool identities and passwords when run with sufficient rights." -f $appcmd.VersionInfo.FileVersion)
        }
        return $r
    }
}

function Get-YWOpenVpnConfig {
    <#
    .SYNOPSIS
        OpenVPN client configurations and embedded credentials.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWOpenVpnConfig' -Format $Format -Output $Output -Body {
        $r = @()
        $roots = @('C:\Program Files\OpenVPN\config', 'C:\Program Files (x86)\OpenVPN\config', "$env:ProgramData\OpenVPN", "$env:USERPROFILE\OpenVPN")
        foreach ($u in (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) {
            $roots += (Join-Path $u.FullName 'OpenVPN\config')
            $roots += (Join-Path $u.FullName 'AppData\Roaming\OpenVPN')
        }
        $files = Get-YWFileCandidates -Roots $roots -Patterns @('*.ovpn', '*.conf', '*.crt', '*.key', '*auth*') -MaxDepth 3 -MaxFiles 80
        foreach ($f in $files) {
            if (-not (Test-YWFileReadable -Path $f.FullName)) { continue }
            $hits = @(Select-YWFileSecrets -Path $f.FullName -Regex '(?i)(auth-user-pass|password|<key>|BEGIN .*PRIVATE KEY)' -Max 5)
            $st = 'Info'
            $sev = 'Info'
            if ($f.Extension -match '(?i)\.(key|pem)' -or $hits.Count -gt 0) { $st = 'Potentially Vulnerable'; $sev = 'Medium' }
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWOpenVpnConfig' -Target $f.FullName -Status $st -Severity $sev `
                -Detail ("Readable VPN material. {0}" -f ($hits -join ' | '))
        }
        return $r
    }
}

function Get-YWPasswordFiles {
    <#
    .SYNOPSIS
        Files whose name suggests stored credentials (pass/cred/secret/kdbx/rdg/ovpn).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWPasswordFiles' -Format $Format -Output $Output -Body {
        $r = @()
        $roots = @()
        foreach ($u in (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) {
            $roots += (Join-Path $u.FullName 'Desktop')
            $roots += (Join-Path $u.FullName 'Documents')
            $roots += (Join-Path $u.FullName 'Downloads')
            $roots += (Join-Path $u.FullName 'AppData\Roaming')
        }
        $roots += @('C:\ProgramData', 'C:\Temp', 'C:\Backup', 'C:\Backups')
        $depth = 2
        if ($script:YWExtended) { $depth = 4 }
        $patterns = @('*pass*', '*pwd*', '*cred*', '*secret*', '*.kdbx', '*.psafe3', '*vpn*', '*rdp*', '*.rdg', '*.ovpn', 'unattend*.xml', '*vnc*')
        $files = Get-YWFileCandidates -Roots $roots -Patterns $patterns -MaxDepth $depth -MaxFiles 250
        foreach ($f in $files) {
            if ($f.Length -gt 5MB) { continue }
            if (-not (Test-YWFileReadable -Path $f.FullName)) { continue }
            $st = 'Potentially Vulnerable'
            $sev = 'Low'
            if ($f.Extension -match '(?i)\.(kdbx|psafe3|rdg|ovpn)') {
                $st = 'Potentially Vulnerable'
                $sev = 'Medium'
            }
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWPasswordFiles' -Target $f.FullName -Status $st -Severity $sev `
                -Detail ("Readable candidate credential file ({0}, modified {1})." -f (Format-YWSize $f.Length), $f.LastWriteTime)
        }
        return $r
    }
}

function Get-YWRecycleBin {
    <#
    .SYNOPSIS
        Files readable in the recycle bin of any user.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWRecycleBin' -Format $Format -Output $Output -Body {
        $r = @()
        $root = 'C:\$Recycle.Bin'
        if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $root)) {
            return (New-YWResult -Category 'Windows Credentials' -Check 'Get-YWRecycleBin' -Target $root -Status 'Info' -Detail 'Recycle bin root not found.')
        }
        foreach ($sid in (Get-ChildItem -LiteralPath $root -Force -ErrorAction SilentlyContinue)) {
            $files = @(Get-ChildItem -LiteralPath $sid.FullName -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^\$I' })
            if ($files.Count -eq 0) { continue }
            $readable = @($files | Where-Object { Test-YWFileReadable -Path $_.FullName })
            $st = 'Info'
            $sev = 'Info'
            if ($readable.Count -gt 0) { $st = 'Potentially Vulnerable'; $sev = 'Low' }
            $names = @($files | Select-Object -First 10 | ForEach-Object { '{0} ({1})' -f $_.Name, (Format-YWSize $_.Length) })
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWRecycleBin' -Target $sid.Name -Status $st -Severity $sev `
                -Detail ("{0} deleted files, {1} readable. {2}" -f $files.Count, $readable.Count, ($names -join ', '))
        }
        return $r
    }
}

function Get-YWRegistrySecrets {
    <#
    .SYNOPSIS
        Registry values whose name looks like a credential (VNC, PuTTY, SAP, OpenSSH, mRemoteNG, ...).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWRegistrySecrets' -Format $Format -Output $Output -Body {
        $r = @()
        $roots = @(
            'HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node',
            'HKCU:\SOFTWARE'
        )
        $depth = 2
        if ($script:YWExtended) { $depth = 4 }
        $regex = '(?i)(passw|pwd|secret|credential|apikey|api_key|token|connectionstring)'
        $inspected = 0
        foreach ($root in $roots) {
            if (-not (Test-Path -ErrorAction SilentlyContinue $root)) { continue }
            foreach ($k in (Get-ChildItem $root -Recurse -Depth $depth -ErrorAction SilentlyContinue)) {
                $inspected++
                if ($inspected -gt 6000) { break }
                $p = Get-YWRegValues $k.PSPath
                if (-not $p) { continue }
                foreach ($prop in $p.PSObject.Properties) {
                    if ($prop.Name -like 'PS*') { continue }
                    if ($prop.Name -notmatch $regex) { continue }
                    $val = [string]$prop.Value
                    if (-not $val) { continue }
                    if ($val.Length -lt 3) { continue }
                    $severity = 'Medium'
                    $status = 'Potentially Vulnerable'
                    if ($k.PSPath -match '(?i)Winlogon|Lsa|VNC|mRemoteNG') { $severity = 'High' }
                    $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWRegistrySecrets' -Target ("{0} :: {1}" -f $k.PSPath.Replace('Microsoft.PowerShell.Core\Registry::', ''), $prop.Name) `
                        -Status $status -Severity $severity -Detail ("Value: {0}" -f $val)
                }
            }
        }
        $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWRegistrySecrets' -Target 'Scope' -Status 'Info' `
            -Detail ("{0} registry keys inspected (depth {1})" -f $inspected, $depth)
        return $r
    }
}

function Get-YWBrowserCredentialStores {
    <#
    .SYNOPSIS
        Browser credential databases and cookie stores (DPAPI protected, but readable).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWBrowserCredentialStores' -Format $Format -Output $Output -Body {
        $r = @()
        $browsers = @(
            @{ Name = 'Chrome'; Root = 'AppData\Local\Google\Chrome\User Data'; Files = @('Login Data', 'Cookies', 'Local State', 'Web Data') },
            @{ Name = 'Edge'; Root = 'AppData\Local\Microsoft\Edge\User Data'; Files = @('Login Data', 'Cookies', 'Local State', 'Web Data') },
            @{ Name = 'Brave'; Root = 'AppData\Local\BraveSoftware\Brave-Browser\User Data'; Files = @('Login Data', 'Cookies', 'Local State') },
            @{ Name = 'Firefox'; Root = 'AppData\Roaming\Mozilla\Firefox\Profiles'; Files = @('logins.json', 'key4.db', 'cookies.sqlite', 'places.sqlite') }
        )
        foreach ($u in (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) {
            foreach ($b in $browsers) {
                $base = Join-Path $u.FullName $b.Root
                if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $base)) { continue }
                $foundFiles = New-Object System.Collections.ArrayList
                foreach ($fname in $b.Files) {
                    foreach ($f in (Get-ChildItem -LiteralPath $base -Filter $fname -Recurse -Depth 2 -File -ErrorAction SilentlyContinue)) {
                        [void]$foundFiles.Add($f)
                    }
                }
                foreach ($f in $foundFiles) {
                    if (-not (Test-YWFileReadable -Path $f.FullName)) { continue }
                    $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWBrowserCredentialStores' -Target $f.FullName -Status 'Potentially Vulnerable' -Severity 'Medium' `
                        -Detail ("{0} credential store readable (DPAPI protection applies: the decryption key belongs to {1})." -f $b.Name, $u.Name)
                }
            }
        }
        return $r
    }
}

function Get-YWStickyNotes {
    <#
    .SYNOPSIS
        Sticky Notes database (often holds passwords typed by the user).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWStickyNotes' -Format $Format -Output $Output -Body {
        $r = @()
        $files = Get-YWFileCandidates -Roots @('C:\Users') -Patterns @('plum.sqlite', 'plum.sqlite-wal') -MaxDepth 6 -MaxFiles 40
        foreach ($f in $files) {
            $readable = Test-YWFileReadable -Path $f.FullName
            if (-not $readable) { continue }
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWStickyNotes' -Target $f.FullName -Status 'Potentially Vulnerable' -Severity 'Medium' `
                -Detail ("Sticky Notes database readable ({0}). Notes are searchable for credentials." -f (Format-YWSize $f.Length))
        }
        return $r
    }
}

function Get-YWRecentlyRunCommands {
    <#
    .SYNOPSIS
        RunMRU history and typed paths (what the user executed in the Run dialog).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWRecentlyRunCommands' -Format $Format -Output $Output -Body {
        $r = @()
        $mru = Get-YWRegValues 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
        if ($mru) {
            $entries = @($mru.PSObject.Properties | Where-Object { $_.Name -match '^[a-z]$' } | ForEach-Object { $_.Value })
            if ($entries.Count -gt 0) {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWRecentlyRunCommands' -Target 'RunMRU' -Status 'Potentially Vulnerable' -Severity 'Low' `
                    -Detail ("Commands typed in the Run dialog: {0}" -f ($entries -join ' | '))
            }
        }
        $typed = Get-YWRegValues 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths'
        if ($typed) {
            $entries = @($typed.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Value })
            if ($entries.Count -gt 0) {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWRecentlyRunCommands' -Target 'TypedPaths' -Status 'Info' -Detail (($entries | Select-Object -First 15) -join ' | ')
            }
        }
        return $r
    }
}

function Get-YWSavedRdpConnections {
    <#
    .SYNOPSIS
        Saved RDP targets and .rdp files.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWSavedRdpConnections' -Format $Format -Output $Output -Body {
        $r = @()
        $root = 'HKCU:\Software\Microsoft\Terminal Server Client\Servers'
        if (Test-Path -ErrorAction SilentlyContinue $root) {
            foreach ($s in (Get-ChildItem $root -ErrorAction SilentlyContinue)) {
                $u = Get-YWRegValue $s.PSPath 'UsernameHint'
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWSavedRdpConnections' -Target $s.PSChildName -Status 'Info' `
                    -Detail ("Saved RDP target. UsernameHint={0}" -f $u)
            }
        }
        $files = Get-YWFileCandidates -Roots @('C:\Users') -Patterns @('*.rdp') -MaxDepth 4 -MaxFiles 60
        foreach ($f in $files) {
            if (-not (Test-YWFileReadable -Path $f.FullName)) { continue }
            $hits = @(Select-YWFileSecrets -Path $f.FullName -Regex '(?i)(full address|username|password 51|alternate shell|prompt for credentials)' -Max 6)
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWSavedRdpConnections' -Target $f.FullName -Status 'Potentially Vulnerable' -Severity 'Low' `
                -Detail ($hits -join ' | ')
        }
        return $r
    }
}

function Get-YWPowerShellCredentialFiles {
    <#
    .SYNOPSIS
        Scripts and files holding PowerShell credentials (PSCredential, ConvertFrom-SecureString).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWPowerShellCredentialFiles' -Format $Format -Output $Output -Body {
        $r = @()
        $roots = @()
        foreach ($u in (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) {
            $roots += (Join-Path $u.FullName 'Documents')
            $roots += (Join-Path $u.FullName 'Desktop')
        }
        $roots += @('C:\ProgramData', 'C:\Scripts', 'C:\Tools', 'C:\IT')
        $files = Get-YWFileCandidates -Roots $roots -Patterns @('*.ps1', '*.psm1', '*.cred', '*.ps1xml', '*.bat', '*.cmd') -MaxDepth 3 -MaxFiles 200
        foreach ($f in $files) {
            if ($f.Length -gt 2MB) { continue }
            if (-not (Test-YWFileReadable -Path $f.FullName)) { continue }
            $hits = @(Select-YWFileSecrets -Path $f.FullName -Regex '(?i)(ConvertFrom-SecureString|PSCredential|Get-Credential|password\s*=|passwd)' -Max 6)
            if ($hits.Count -eq 0) { continue }
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWPowerShellCredentialFiles' -Target $f.FullName -Status 'Potentially Vulnerable' -Severity 'High' `
                -Detail (($hits | Select-Object -First 4) -join ' | ')
        }
        return $r
    }
}

function Get-YWAppCmdConfiguration {
    <#
    .SYNOPSIS
        appcmd / IIS administration artifacts (app pool identities, config writability).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWAppCmdConfiguration' -Format $Format -Output $Output -Body {
        $r = @()
        $appcmd = "$env:SystemRoot\System32\inetsrv\appcmd.exe"
        if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $appcmd)) {
            return (New-YWResult -Category 'Windows Credentials' -Check 'Get-YWAppCmdConfiguration' -Target 'appcmd.exe' -Status 'Info' -Detail 'IIS administration tooling is not installed.')
        }
        $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWAppCmdConfiguration' -Target 'appcmd.exe' -Status 'Potentially Vulnerable' -Severity 'Low' `
            -Detail 'appcmd.exe is present: if this user can invoke it, app pool identities and their plaintext passwords can be listed (appcmd list apppool /text:*) and configuration can be changed.'
        foreach ($svc in @('W3SVC', 'WAS')) {
            $s = Get-YWServiceInfo -Name $svc
            if ($s) {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWAppCmdConfiguration' -Target $svc -Status 'Info' -Detail ("Service {0} / {1}" -f $s.Status, $s.StartType)
            }
        }
        return $r
    }
}

function Get-YWSccmScClient {
    <#
    .SYNOPSIS
        SCCM client artifacts (SCClient / policy secrets / ccmsetup logs).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWSccmScClient' -Format $Format -Output $Output -Body {
        $r = @()
        $ccm = Get-YWServiceInfo -Name 'CcmExec'
        if (-not $ccm) {
            return (New-YWResult -Category 'Windows Credentials' -Check 'Get-YWSccmScClient' -Target 'CcmExec' -Status 'Info' -Detail 'SCCM client is not installed.')
        }
        $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWSccmScClient' -Target 'CcmExec' -Status 'Potentially Vulnerable' -Severity 'Medium' `
            -Detail ("SCCM client present ({0}). Review root\ccm WMI classes, C:\Windows\CCM\Logs and the Network Access Account policy." -f $ccm.Status)

        $logs = Get-YWFileCandidates -Roots @("$env:SystemRoot\CCM\Logs", "$env:SystemRoot\ccmsetup\Logs") -Patterns @('*.log') -MaxDepth 1 -MaxFiles 20
        foreach ($l in $logs) {
            if (-not (Test-YWFileReadable -Path $l.FullName)) { continue }
            $hits = @(Select-YWFileSecrets -Path $l.FullName -Max 3)
            if ($hits.Count -gt 0) {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWSccmScClient' -Target $l.FullName -Status 'Potentially Vulnerable' -Severity 'Medium' `
                    -Detail (($hits | Select-Object -First 3) -join ' | ')
            }
        }
        foreach ($p in @("$env:SystemRoot\CCM\SCClient.exe", "$env:SystemRoot\CCM\SCToastNotification.exe")) {
            if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $p) {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWSccmScClient' -Target $p -Status 'Potentially Vulnerable' -Severity 'Medium' `
                    -Detail 'SCClient present: the SCCM client push/delivery mechanism is a documented escalation path when combined with a rogue management point.'
            }
        }
        return $r
    }
}

function Get-YWWifiProfiles {
    <#
    .SYNOPSIS
        Saved Wi-Fi profiles and cleartext PSK (netsh wlan show profile key=clear).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWWifiProfiles' -Format $Format -Output $Output -Body {
        $r = @()
        $profiles = @()
        try { $profiles = @(& netsh.exe wlan show profiles 2>$null) } catch { }
        $names = @()
        foreach ($line in $profiles) {
            if ($line -match ':\s*(\S.*)$') {
                $candidate = $matches[1].Trim()
                if ($candidate -and $candidate -notmatch '^(Policy|User)' -and $candidate.Length -gt 1 -and $line -match 'All User Profile|Profile') {
                    if ($line -match ':\s') { $names += $candidate }
                }
            }
        }
        $names = @($names | Sort-Object -Unique)
        if ($names.Count -eq 0) {
            return (New-YWResult -Category 'Windows Credentials' -Check 'Get-YWWifiProfiles' -Target 'netsh wlan' -Status 'Info' -Detail 'No saved Wi-Fi profiles (or WLAN service unavailable).')
        }
        foreach ($n in $names) {
            $out = @()
            try { $out = @(& netsh.exe wlan show profile name="$n" key=clear 2>$null) } catch { }
            $key = $null
            foreach ($line in $out) {
                if ($line -match '(?i)^\s*(Key Content|Contenuto chiave|Schluesselinhalt|Contenido de la clave|Contenu de la cle)\s*:\s*(.+)$') { $key = $matches[2].Trim() }
            }
            $st = 'Info'
            $sev = 'Info'
            if ($key) { $st = 'Vulnerable'; $sev = 'High' }
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWWifiProfiles' -Target $n -Status $st -Severity $sev `
                -Detail ("Profile '{0}' PSK={1}" -f $n, $(if ($key) { "'$key'" } else { 'not recoverable without elevation or not stored' }))
        }
        return $r
    }
}

function Get-YWDPAPIArtifacts {
    <#
    .SYNOPSIS
        DPAPI master keys, credential blobs and vault directories readable by this user.
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWDPAPIArtifacts' -Format $Format -Output $Output -Body {
        $r = @()
        foreach ($u in (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) {
            $protect = Join-Path $u.FullName 'AppData\Roaming\Microsoft\Protect'
            if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $protect) {
                $keys = @(Get-ChildItem -LiteralPath $protect -Recurse -File -Force -ErrorAction SilentlyContinue)
                if ($keys.Count -gt 0) {
                    $readable = @($keys | Where-Object { Test-YWFileReadable -Path $_.FullName }).Count
                    $st = 'Info'
                    $sev = 'Info'
                    if ($readable -gt 0) { $st = 'Potentially Vulnerable'; $sev = 'Medium' }
                    $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWDPAPIArtifacts' -Target $protect -Status $st -Severity $sev `
                        -Detail ("{0} master key files, {1} readable by this user. Decryption still requires the user's password or domain DPAPI key." -f $keys.Count, $readable)
                }
            }
            $credDir = Join-Path $u.FullName 'AppData\Local\Microsoft\Credentials'
            if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $credDir) {
                $blobs = @(Get-ChildItem -LiteralPath $credDir -File -Force -ErrorAction SilentlyContinue)
                if ($blobs.Count -gt 0) {
                    $readable = @($blobs | Where-Object { Test-YWFileReadable -Path $_.FullName }).Count
                    $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWDPAPIArtifacts' -Target $credDir -Status 'Potentially Vulnerable' -Severity 'Low' `
                        -Detail ("{0} DPAPI credential blobs, {1} readable." -f $blobs.Count, $readable)
                }
            }
            $vault = Join-Path $u.FullName 'AppData\Local\Microsoft\Vault'
            if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $vault) {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWDPAPIArtifacts' -Target $vault -Status 'Potentially Vulnerable' -Severity 'Low' `
                    -Detail 'Windows Vault directory present: vault-schema files can be enumerated with the VaultCmd tooling.'
            }
        }
        return $r
    }
}

function Get-YWCredentialManager {
    <#
    .SYNOPSIS
        Entries in the Windows Credential Manager (cmdkey /list).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWCredentialManager' -Format $Format -Output $Output -Body {
        $r = @()
        $out = @()
        try { $out = @(& cmdkey.exe /list 2>$null) } catch { }
        if ($out.Count -eq 0) {
            return (New-YWResult -Category 'Windows Credentials' -Check 'Get-YWCredentialManager' -Target 'cmdkey' -Status 'Info' -Detail 'No stored credentials visible to this user.')
        }
        foreach ($line in $out) {
            if ($line.Trim()) {
                $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWCredentialManager' -Target 'cmdkey' -Status 'Info' -Detail $line.Trim()
            }
        }
        return $r
    }
}

function Get-YWLogFileSecrets {
    <#
    .SYNOPSIS
        Log files containing credential-like strings (Extended: wider scan).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWLogFileSecrets' -Format $Format -Output $Output -Body {
        $r = @()
        $roots = @('C:\ProgramData', 'C:\Windows\Temp', 'C:\Temp', 'C:\inetpub\logs', 'C:\Windows\CCM\Logs')
        $depth = 2
        if ($script:YWExtended) { $roots += @('C:\Program Files', 'C:\Program Files (x86)'); $depth = 3 }
        $files = Get-YWFileCandidates -Roots $roots -Patterns @('*.log', '*.txt', '*.out') -MaxDepth $depth -MaxFiles 300
        foreach ($f in $files) {
            if ($f.Length -gt 5MB -or $f.Length -lt 32) { continue }
            if (-not (Test-YWFileReadable -Path $f.FullName)) { continue }
            $hits = @(Select-YWFileSecrets -Path $f.FullName -Regex '(?i)(password|passwd|pwd=|secret|apikey|token=)' -Max 3)
            if ($hits.Count -eq 0) { continue }
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWLogFileSecrets' -Target $f.FullName -Status 'Potentially Vulnerable' -Severity 'Medium' `
                -Detail (($hits) -join ' | ')
        }
        return $r
    }
}

function Get-YWConfigFileSecrets {
    <#
    .SYNOPSIS
        Configuration files (.config/.ini/.json/.xml) containing credentials (Extended widens the scan).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWConfigFileSecrets' -Format $Format -Output $Output -Body {
        $r = @()
        $roots = @('C:\ProgramData', 'C:\inetpub', 'C:\Temp', 'C:\Tools')
        $depth = 2
        if ($script:YWExtended) { $roots += @('C:\Program Files', 'C:\Program Files (x86)', 'C:\Users'); $depth = 3 }
        $files = Get-YWFileCandidates -Roots $roots -Patterns @('*.config', '*.ini', '*.json', '*.yml', '*.yaml', 'web.config', 'app.config') -MaxDepth $depth -MaxFiles 300
        foreach ($f in $files) {
            if ($f.Length -gt 2MB -or $f.Length -lt 16) { continue }
            if (-not (Test-YWFileReadable -Path $f.FullName)) { continue }
            $hits = @(Select-YWFileSecrets -Path $f.FullName -Regex '(?i)(password\s*[=:]|passwd|pwd\s*[=:]|secret|connectionstring|apikey|api_key)' -Max 3)
            if ($hits.Count -eq 0) { continue }
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWConfigFileSecrets' -Target $f.FullName -Status 'Potentially Vulnerable' -Severity 'Medium' `
                -Detail (($hits) -join ' | ')
        }
        return $r
    }
}

function Get-YWFileZillaCredentials {
    <#
    .SYNOPSIS
        FileZilla stored credentials (sitemanager.xml / recentservers.xml).
    #>
    [CmdletBinding()]
    param([Alias('f')][string]$Format, [Alias('o')][string]$Output)
    Invoke-YWCheckBody -Category 'Windows Credentials' -Name 'Get-YWFileZillaCredentials' -Format $Format -Output $Output -Body {
        $r = @()
        $roots = @()
        foreach ($u in (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) {
            $roots += (Join-Path $u.FullName 'AppData\Roaming\FileZilla')
        }
        $files = Get-YWFileCandidates -Roots $roots -Patterns @('sitemanager.xml', 'recentservers.xml', 'filezilla.xml') -MaxDepth 2 -MaxFiles 30
        foreach ($f in $files) {
            if (-not (Test-YWFileReadable -Path $f.FullName)) { continue }
            $hits = @(Select-YWFileSecrets -Path $f.FullName -Regex '(?i)(<Pass|encoding="base64">|Host>)' -Max 5)
            $r += New-YWResult -Category 'Windows Credentials' -Check 'Get-YWFileZillaCredentials' -Target $f.FullName -Status 'Potentially Vulnerable' -Severity 'High' `
                -Detail ("FileZilla saved credentials (base64 encoded, trivially decoded): {0}" -f (($hits | Select-Object -First 3) -join ' | '))
        }
        return $r
    }
}
