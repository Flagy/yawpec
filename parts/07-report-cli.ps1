
# ---------------------------------------------------------------------------
# Region: check catalog
# ---------------------------------------------------------------------------

$script:YWCheckCatalog = @(
    @{ Category = 'Context'; Name = 'Get-YWContext'; Description = 'Current user, groups, integrity level and elevation state' }
    @{ Category = 'Context'; Name = 'Get-YWTokenPrivileges'; Description = 'Assigned token privileges and their escalation impact' }
    @{ Category = 'Context'; Name = 'Get-YWIntegrityLevels'; Description = 'Mandatory integrity level and elevation state of the token' }

    @{ Category = 'System Info'; Name = 'Get-YWSystemInfo'; Description = 'OS build, hardware and computer role' }
    @{ Category = 'System Info'; Name = 'Get-YWPatchInfo'; Description = 'Installed hotfixes / patch level' }
    @{ Category = 'System Info'; Name = 'Get-YWExploitSuggestions'; Description = 'Kernel exploit leads for the detected build (unverified)' }
    @{ Category = 'System Info'; Name = 'Get-YWEnvironment'; Description = 'Environment variables that leak credentials or paths' }
    @{ Category = 'System Info'; Name = 'Get-YWDrives'; Description = 'Volumes, filesystems and free space' }
    @{ Category = 'System Info'; Name = 'Get-YWPowerShellHistory'; Description = 'PSReadline ConsoleHost_history.txt' }
    @{ Category = 'System Info'; Name = 'Get-YWPowerShellTranscripts'; Description = 'PowerShell transcription logs' }
    @{ Category = 'System Info'; Name = 'Get-YWPowerShellLogging'; Description = 'PowerShell script block / module logging policy' }
    @{ Category = 'System Info'; Name = 'Get-YWInternetSettings'; Description = 'WinINET proxy and auto-configuration settings' }

    @{ Category = 'Security Controls'; Name = 'Get-YWDefenderStatus'; Description = 'Defender / AV state and exclusions' }
    @{ Category = 'Security Controls'; Name = 'Get-YWAppLockerPolicy'; Description = 'AppLocker rules and enforcement' }
    @{ Category = 'Security Controls'; Name = 'Get-YWUacConfiguration'; Description = 'UAC policy knobs' }
    @{ Category = 'Security Controls'; Name = 'Get-YWAuditPolicy'; Description = 'Audit policy (detection surface)' }
    @{ Category = 'Security Controls'; Name = 'Get-YWWefConfiguration'; Description = 'Windows Event Forwarding subscriptions' }
    @{ Category = 'Security Controls'; Name = 'Get-YWLapsConfiguration'; Description = 'LAPS presence and readability' }
    @{ Category = 'Security Controls'; Name = 'Get-YWWdigest'; Description = 'WDigest UseLogonCredential' }
    @{ Category = 'Security Controls'; Name = 'Get-YWLsaProtection'; Description = 'RunAsPPL / LSA protection' }
    @{ Category = 'Security Controls'; Name = 'Get-YWCredentialGuard'; Description = 'Credential Guard / Device Guard state' }
    @{ Category = 'Security Controls'; Name = 'Get-YWCachedLogonsCount'; Description = 'Cached domain logon credential count' }
    @{ Category = 'Security Controls'; Name = 'Get-YWAlwaysInstallElevated'; Description = 'AlwaysInstallElevated MSI policy' }
    @{ Category = 'Security Controls'; Name = 'Get-YWSysmonAndEdr'; Description = 'Sysmon driver/configuration and AMSI providers' }

    @{ Category = 'WSUS'; Name = 'Get-YWWSUSConfiguration'; Description = 'WSUS server and policy (HTTP update hijack lead)' }
    @{ Category = 'WSUS'; Name = 'Get-YWWSUSLocalIndicators'; Description = 'Local WSUS artefacts and update caches' }

    @{ Category = 'Users & Groups'; Name = 'Get-YWLocalUsers'; Description = 'Local accounts, flags and last logon' }
    @{ Category = 'Users & Groups'; Name = 'Get-YWLocalGroups'; Description = 'Local groups and membership' }
    @{ Category = 'Users & Groups'; Name = 'Get-YWPrivilegedGroupMembership'; Description = 'Membership of privileged groups' }
    @{ Category = 'Users & Groups'; Name = 'Get-YWLoggedOnUsers'; Description = 'Interactive / RDP / network sessions' }
    @{ Category = 'Users & Groups'; Name = 'Get-YWHomeFolders'; Description = 'Other users home directories readable' }
    @{ Category = 'Users & Groups'; Name = 'Get-YWPasswordPolicy'; Description = 'Local password and lockout policy' }
    @{ Category = 'Users & Groups'; Name = 'Get-YWClipboard'; Description = 'Clipboard contents of the current session' }

    @{ Category = 'Running Processes'; Name = 'Get-YWRunningProcesses'; Description = 'Process inventory with owners' }
    @{ Category = 'Running Processes'; Name = 'Get-YWModifiableProcessBinaries'; Description = 'Running binaries in writable locations' }
    @{ Category = 'Running Processes'; Name = 'Get-YWInsecureGuiApplications'; Description = 'GUI apps running at higher integrity' }
    @{ Category = 'Running Processes'; Name = 'Get-YWProcessCommandLineSecrets'; Description = 'Command lines with credentials' }
    @{ Category = 'Running Processes'; Name = 'Get-YWAccessibleSystemProcesses'; Description = 'Privileged processes reachable with our rights' }

    @{ Category = 'Services'; Name = 'Get-YWModifiableServices'; Description = 'Service binaries/ACLs writable by this user' }
    @{ Category = 'Services'; Name = 'Get-YWUnquotedServicePaths'; Description = 'Unquoted service paths with writable prefixes' }
    @{ Category = 'Services'; Name = 'Get-YWServicePermissions'; Description = 'Service security descriptors granting control' }
    @{ Category = 'Services'; Name = 'Get-YWServiceRegistryPermissions'; Description = 'Service registry key ACLs' }
    @{ Category = 'Services'; Name = 'Get-YWServiceRecoveryActions'; Description = 'Recovery actions pointing at replaceable binaries' }
    @{ Category = 'Services'; Name = 'Get-YWServiceDllHijacking'; Description = 'Svchost ServiceDll paths that can be hijacked' }
    @{ Category = 'Services'; Name = 'Get-YWThirdPartyServiceVectors'; Description = 'Known third-party service escalation vectors' }
    @{ Category = 'Services'; Name = 'Get-YWDriverInventory'; Description = 'Kernel drivers and their paths' }

    @{ Category = 'Scheduled Tasks'; Name = 'Get-YWScheduledTasks'; Description = 'Tasks with writable binaries/arguments or privileged context' }
    @{ Category = 'Scheduled Tasks'; Name = 'Get-YWModifiableRegistryAutoruns'; Description = 'Autorun registry keys writable by this user' }
    @{ Category = 'Scheduled Tasks'; Name = 'Get-YWStartupFolders'; Description = 'Startup folders writable by this user' }
    @{ Category = 'Scheduled Tasks'; Name = 'Get-YWLogonScripts'; Description = 'Logon scripts, UserInit and IFEO hijack leads' }
    @{ Category = 'Scheduled Tasks'; Name = 'Get-YWTaskScriptTargets'; Description = 'Tasks running scripts from writable locations' }

    @{ Category = 'Applications'; Name = 'Get-YWInstalledApplications'; Description = 'Installed software inventory' }
    @{ Category = 'Applications'; Name = 'Get-YWVulnerableApplicationVersions'; Description = 'Known-vulnerable application versions' }
    @{ Category = 'Applications'; Name = 'Get-YWWritableApplicationDirectories'; Description = 'Application directories writable by this user' }
    @{ Category = 'Applications'; Name = 'Get-YWNodeModulesPath'; Description = 'Node.js module resolution hijack leads' }

    @{ Category = 'PATH / DLL'; Name = 'Get-YWPathWritableDirectories'; Description = 'Writable directories in PATH and app trees' }
    @{ Category = 'PATH / DLL'; Name = 'Get-YWComHijacking'; Description = 'COM hijacking via user-hive CLSID keys' }
    @{ Category = 'PATH / DLL'; Name = 'Get-YWAppInitDlls'; Description = 'AppInit_DLLs entries and their ACLs' }
    @{ Category = 'PATH / DLL'; Name = 'Get-YWImageFileExecutionOptions'; Description = 'IFEO debugger and VerifierDlls hijack leads' }
    @{ Category = 'PATH / DLL'; Name = 'Get-YWTapiProviders'; Description = 'Telephony (tapsrv) provider DLLs' }

    @{ Category = 'Network'; Name = 'Get-YWNetworkShares'; Description = 'SMB shares and permissions' }
    @{ Category = 'Network'; Name = 'Get-YWNetworkInterfaces'; Description = 'Interfaces, gateways and DNS' }
    @{ Category = 'Network'; Name = 'Get-YWListeningPorts'; Description = 'Listening TCP/UDP ports and owners' }
    @{ Category = 'Network'; Name = 'Get-YWRoutingTable'; Description = 'Routing table' }
    @{ Category = 'Network'; Name = 'Get-YWArpTable'; Description = 'ARP neighbours' }
    @{ Category = 'Network'; Name = 'Get-YWHostsFile'; Description = 'Hosts file entries' }
    @{ Category = 'Network'; Name = 'Get-YWFirewallRules'; Description = 'Firewall profile state and rules' }
    @{ Category = 'Network'; Name = 'Get-YWWslConfiguration'; Description = 'WSL distribution and filesystem access' }

    @{ Category = 'Windows Credentials'; Name = 'Get-YWWinlogonCredentials'; Description = 'Autologon credentials' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWUnattendedInstallFiles'; Description = 'Unattend/Sysprep files with credentials' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWSamSystemBackups'; Description = 'SAM/SYSTEM/SECURITY hive copies' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWPuttySessions'; Description = 'PuTTY saved sessions' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWPuttyHostKeys'; Description = 'PuTTY cached host keys' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWSSHKeys'; Description = 'SSH private keys and authorized_keys' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWCloudCredentials'; Description = 'Cloud CLI credential files and env vars' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWMcAfeeSiteList'; Description = 'McAfee Agent SiteList.xml' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWCachedGppPasswords'; Description = 'Group Policy Preferences cpassword' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWIisConfiguration'; Description = 'IIS config files and web root writability' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWOpenVpnConfig'; Description = 'OpenVPN profiles and keys' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWPasswordFiles'; Description = 'Files named like credential stores' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWRecycleBin'; Description = 'Readable recycle bin contents' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWRegistrySecrets'; Description = 'Registry values that look like credentials' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWBrowserCredentialStores'; Description = 'Browser login/cookie databases' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWStickyNotes'; Description = 'Sticky Notes database' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWRecentlyRunCommands'; Description = 'RunMRU and typed paths' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWSavedRdpConnections'; Description = 'Saved RDP targets and .rdp files' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWPowerShellCredentialFiles'; Description = 'Scripts holding PSCredential objects' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWAppCmdConfiguration'; Description = 'appcmd / IIS administration artifacts' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWSccmScClient'; Description = 'SCCM client artifacts and logs' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWWifiProfiles'; Description = 'Wi-Fi PSK recovery via netsh' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWDPAPIArtifacts'; Description = 'DPAPI master keys and blobs' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWCredentialManager'; Description = 'Credential Manager entries' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWLogFileSecrets'; Description = 'Log files with credential strings' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWConfigFileSecrets'; Description = 'Config files with credential strings' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWFileZillaCredentials'; Description = 'FileZilla stored credentials' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWSspProviders'; Description = 'Security Support Providers loaded by lsass' }
    @{ Category = 'Windows Credentials'; Name = 'Get-YWAlternateDataStreams'; Description = 'Alternate data streams in drop folders' }

    @{ Category = 'Misc Escalation'; Name = 'Get-YWNamedPipes'; Description = 'Writable named pipes and privileged pipe endpoints' }
    @{ Category = 'Misc Escalation'; Name = 'Get-YWLeakedHandlers'; Description = 'Privileged processes with duplicate-handle access' }
    @{ Category = 'Misc Escalation'; Name = 'Get-YWUacBypassArtifacts'; Description = 'Auto-elevation hijack keys and UAC state' }
    @{ Category = 'Misc Escalation'; Name = 'Get-YWPotatoVectors'; Description = 'Impersonation privileges, spooler and Point and Print' }
    @{ Category = 'Misc Escalation'; Name = 'Get-YWKrbRelayUpIndicators'; Description = 'KrbRelayUp preconditions on domain-joined hosts' }
    @{ Category = 'Misc Escalation'; Name = 'Get-YWVeeamIndicators'; Description = 'Veeam Backup components and directories' }
    @{ Category = 'Misc Escalation'; Name = 'Get-YWModifiableRegistryKeys'; Description = 'Sensitive HKLM keys writable by this user' }
    @{ Category = 'Misc Escalation'; Name = 'Get-YWWritableSystemDirectories'; Description = 'Writable system and Program Files directories' }
    @{ Category = 'Misc Escalation'; Name = 'Get-YWPathEnvironmentHijack'; Description = 'PATH entries writable or creatable by this user' }
    @{ Category = 'Misc Escalation'; Name = 'Get-YWRdpConfiguration'; Description = 'RDP listener configuration and sessions' }
    @{ Category = 'Misc Escalation'; Name = 'Get-YWWdacPolicy'; Description = 'WDAC / code integrity policies' }
    @{ Category = 'Misc Escalation'; Name = 'Get-YWRemoteManagementSurfaces'; Description = 'WinRM, SSH and remote management surfaces' }
    @{ Category = 'Misc Escalation'; Name = 'Get-YWDriverSignatureEnforcement'; Description = 'Test signing, integrity checks and HVCI state' }
)

# ---------------------------------------------------------------------------
# Region: report export
# ---------------------------------------------------------------------------

function ConvertTo-YWHtmlEncoded {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $t = $Text -replace '&', '&amp;'
    $t = $t -replace '<', '&lt;'
    $t = $t -replace '>', '&gt;'
    $t = $t -replace '"', '&quot;'
    return $t
}

function Get-YWStatusCounts {
    param($Results)
    $h = [ordered]@{}
    foreach ($s in $script:YWStatusOrder) { $h[$s] = 0 }
    foreach ($r in $Results) {
        if ($h.Contains($r.Status)) { $h[$r.Status] = $h[$r.Status] + 1 }
        else { $h[$r.Status] = 1 }
    }
    return $h
}

function Export-YWReport {
    <#
    .SYNOPSIS
        Renders the collected findings to TXT, CSV, JSON or self-contained HTML.
    #>
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline = $true)]$InputObject,
        [string]$Format,
        [string]$Output,
        [string]$Title,
        [switch]$AsString
    )
    begin { $all = New-Object System.Collections.ArrayList }
    process { foreach ($o in @($InputObject)) { if ($null -ne $o) { [void]$all.Add($o) } } }
    end {
        if (-not $Output -and -not $AsString) { return }
        $results = @($all)
        $fmt = $Format
        if (-not $fmt) {
            switch -Regex ($Output) {
                '(?i)\.html?$' { $fmt = 'HTML' }
                '(?i)\.json$' { $fmt = 'JSON' }
                '(?i)\.csv$' { $fmt = 'CSV' }
                default { $fmt = 'TXT' }
            }
        }
        if ($Output) {
            $dir = Split-Path -Path $Output -Parent
            if ($dir -and -not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $dir)) {
                try { New-Item -ItemType Directory -Path $dir -Force | Out-Null } catch { }
            }
        }
        if (-not $Title) { $Title = "$($script:YWName) report" }
        $counts = Get-YWStatusCounts -Results $results
        $text = ''

        switch ($fmt.ToUpper()) {
            'HTML' { $text = Export-YWHtmlReport -Results $results -Title $Title -Counts $counts -AsString }
            'JSON' {
                $json = @($results) | ConvertTo-Json -Depth 5
                if ($results.Count -le 1) { $json = '[' + $json + ']' }
                $text = $json
            }
            'CSV' {
                $rows = foreach ($r in $results) {
                    [pscustomobject]@{
                        Timestamp = $r.Timestamp
                        Host      = $r.Host
                        User      = $r.User
                        Category  = $r.Category
                        Check     = $r.Check
                        Target    = $r.Target
                        Status    = $r.Status
                        Severity  = $r.Severity
                        Detail    = $r.Detail
                        Extra     = (($r.Extra.GetEnumerator() | ForEach-Object { '{0}={1}' -f $_.Key, $_.Value }) -join '; ')
                    }
                }
                $text = (@($rows) | ConvertTo-Csv -NoTypeInformation) -join "`r`n"
            }
            default {
                $sb = New-Object System.Text.StringBuilder
                [void]$sb.AppendLine('=' * 100)
                [void]$sb.AppendLine((' {0} v{1} - {2}' -f $script:YWName, $script:YWVersion, $Title))
                [void]$sb.AppendLine((' Host: {0}   User: {1}   Date: {2}' -f $env:COMPUTERNAME, "$env:USERDOMAIN\$env:USERNAME", (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')))
                [void]$sb.AppendLine((' Source methodology: {0}' -f $script:YWSourceUrl))
                [void]$sb.AppendLine('=' * 100)
                [void]$sb.AppendLine('')
                foreach ($k in $counts.Keys) {
                    [void]$sb.AppendLine(('  {0,-24} {1}' -f $k, $counts[$k]))
                }
                [void]$sb.AppendLine('')
                $current = ''
                foreach ($r in $results) {
                    if ($r.Category -ne $current) {
                        $current = $r.Category
                        [void]$sb.AppendLine('')
                        [void]$sb.AppendLine('-' * 100)
                        [void]$sb.AppendLine((' {0}' -f $current.ToUpper()))
                        [void]$sb.AppendLine('-' * 100)
                    }
                    [void]$sb.AppendLine(('[{0}] [{1}] {2}' -f $r.Status, $r.Severity, $r.Check))
                    [void]$sb.AppendLine(('    Target : {0}' -f $r.Target))
                    if ($r.Detail) {
                        foreach ($line in ($r.Detail -split "`n")) {
                            [void]$sb.AppendLine(('    Detail : {0}' -f $line.TrimEnd()))
                        }
                    }
                    if ($r.Extra -and $r.Extra.Count -gt 0) {
                        foreach ($k in $r.Extra.Keys) {
                            if ([string]::IsNullOrEmpty($r.Extra[$k])) { continue }
                            [void]$sb.AppendLine(('    {0,-7}: {1}' -f $k, $r.Extra[$k]))
                        }
                    }
                }
                [void]$sb.AppendLine('')
                [void]$sb.AppendLine('=' * 100)
                [void]$sb.AppendLine(' Enumeration only. Yawpec never exploits, elevates or modifies the target.')
                [void]$sb.AppendLine('=' * 100)
                $text = $sb.ToString()
            }
        }

        if ($AsString) { return $text }
        Set-Content -LiteralPath $Output -Value $text -Encoding UTF8
    }
}

function Export-YWHtmlReport {
    param($Results, [string]$Output, [string]$Title, $Counts, [switch]$AsString)

    $sb = New-Object System.Text.StringBuilder
    $css = @'
:root {
  --bg: #12161c; --panel: #1a212a; --panel2: #202935; --border: #2b3644;
  --text: #d7dee8; --muted: #8a97a8; --accent: #4da3ff;
  --red: #e5484d; --orange: #f5a623; --yellow: #d6c53c; --green: #46a758; --gray: #7d8b9c;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font-family: "Segoe UI", Roboto, Helvetica, Arial, sans-serif; font-size: 14px; }
header { padding: 28px 32px 18px; border-bottom: 1px solid var(--border); background: linear-gradient(180deg,#18202a,#12161c); }
h1 { margin: 0 0 6px; font-size: 26px; letter-spacing: .5px; }
h1 span { color: var(--accent); }
.meta { color: var(--muted); font-size: 13px; line-height: 1.7; }
.meta b { color: var(--text); font-weight: 600; }
.cards { display: flex; flex-wrap: wrap; gap: 12px; padding: 18px 32px 6px; }
.card { flex: 1 1 130px; background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }
.card .n { font-size: 24px; font-weight: 700; display: block; }
.card .l { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .6px; }
.card.vuln .n { color: var(--red); } .card.pot .n { color: var(--orange); }
.card.info .n { color: var(--accent); } .card.sec .n { color: var(--green); }
.card.unk .n { color: var(--gray); }
.controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; padding: 16px 32px; position: sticky; top: 0;
  background: rgba(18,22,28,.96); border-bottom: 1px solid var(--border); z-index: 5; backdrop-filter: blur(4px); }
button.f { background: var(--panel2); color: var(--text); border: 1px solid var(--border); border-radius: 999px;
  padding: 6px 14px; cursor: pointer; font-size: 13px; }
button.f:hover { border-color: var(--accent); }
button.f.active { background: var(--accent); color: #0b1220; border-color: var(--accent); font-weight: 600; }
input[type=text] { flex: 1 1 220px; min-width: 180px; background: var(--panel2); border: 1px solid var(--border);
  color: var(--text); border-radius: 8px; padding: 7px 11px; font-size: 13px; }
main { padding: 8px 32px 60px; }
h2 { font-size: 16px; text-transform: uppercase; letter-spacing: 1px; color: var(--accent);
  margin: 30px 0 10px; padding-bottom: 6px; border-bottom: 1px solid var(--border); }
h2 .cnt { color: var(--muted); font-size: 12px; letter-spacing: 0; text-transform: none; margin-left: 8px; }
table { width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
thead th { text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: .7px; color: var(--muted);
  background: var(--panel2); padding: 9px 12px; border-bottom: 1px solid var(--border); }
tbody td { padding: 9px 12px; border-bottom: 1px solid #232c38; vertical-align: top; line-height: 1.5; }
tbody tr:last-child td { border-bottom: none; }
tbody tr:hover { background: #1e2733; }
td.chk { font-family: Consolas, "Courier New", monospace; font-size: 12px; color: #b9c6d8; white-space: nowrap; }
td.tgt { font-family: Consolas, "Courier New", monospace; font-size: 12px; word-break: break-all; max-width: 340px; }
td.det { color: #c3cedd; }
.badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 700;
  text-transform: uppercase; letter-spacing: .5px; white-space: nowrap; }
.s-vuln { background: rgba(229,72,77,.16); color: var(--red); border: 1px solid rgba(229,72,77,.5); }
.s-pot { background: rgba(245,166,35,.14); color: var(--orange); border: 1px solid rgba(245,166,35,.45); }
.s-info { background: rgba(77,163,255,.14); color: var(--accent); border: 1px solid rgba(77,163,255,.45); }
.s-sec { background: rgba(70,167,88,.14); color: var(--green); border: 1px solid rgba(70,167,88,.45); }
.s-unk { background: rgba(125,139,156,.16); color: var(--gray); border: 1px solid rgba(125,139,156,.45); }
.sev { font-size: 12px; font-weight: 600; }
.sev-Critical { color: var(--red); } .sev-High { color: #ff7b72; } .sev-Medium { color: var(--orange); }
.sev-Low { color: var(--yellow); } .sev-Info { color: var(--muted); }
.extra { display: block; color: var(--muted); font-size: 12px; font-family: Consolas, "Courier New", monospace; margin-top: 3px; }
footer { padding: 22px 32px 48px; color: var(--muted); font-size: 12px; border-top: 1px solid var(--border); line-height: 1.8; }
.empty { color: var(--muted); font-style: italic; padding: 10px 2px; }
.hidden { display: none !important; }
'@

    $js = @'
(function () {
  var rows = Array.prototype.slice.call(document.querySelectorAll('tbody tr.finding'));
  var buttons = Array.prototype.slice.call(document.querySelectorAll('button.f'));
  var search = document.getElementById('q');
  var sevSel = document.getElementById('sev');
  var state = { status: 'all', sev: 'all', q: '' };

  function apply() {
    rows.forEach(function (r) {
      var okStatus = state.status === 'all' || r.getAttribute('data-status') === state.status;
      var okSev = state.sev === 'all' || r.getAttribute('data-severity') === state.sev;
      var okText = !state.q || (r.getAttribute('data-search') || '').indexOf(state.q) !== -1;
      r.classList.toggle('hidden', !(okStatus && okSev && okText));
    });
    document.querySelectorAll('section.cat').forEach(function (s) {
      var visible = s.querySelectorAll('tbody tr.finding:not(.hidden)').length;
      s.classList.toggle('hidden', visible === 0);
      var c = s.querySelector('.cnt');
      if (c) { c.textContent = visible + ' shown'; }
    });
  }

  buttons.forEach(function (b) {
    b.addEventListener('click', function () {
      buttons.forEach(function (x) { x.classList.remove('active'); });
      b.classList.add('active');
      state.status = b.getAttribute('data-status');
      apply();
    });
  });
  if (search) { search.addEventListener('input', function () { state.q = search.value.toLowerCase(); apply(); }); }
  if (sevSel) { sevSel.addEventListener('change', function () { state.sev = sevSel.value; apply(); }); }
  document.getElementById('expand').addEventListener('click', function () {
    var tds = document.querySelectorAll('td.det');
    var on = this.getAttribute('data-on') === '1';
    tds.forEach(function (t) { t.style.whiteSpace = on ? 'normal' : 'normal'; });
    this.setAttribute('data-on', on ? '0' : '1');
  });
})();
'@

    $statusClass = @{
        'Vulnerable'             = 's-vuln'
        'Potentially Vulnerable' = 's-pot'
        'Info'                   = 's-info'
        'Secure'                 = 's-sec'
        'Unknown'                = 's-unk'
    }

    # category order: catalog first, then anything else found
    $catOrder = New-Object System.Collections.ArrayList
    foreach ($c in $script:YWCheckCatalog) { if (-not $catOrder.Contains($c.Category)) { [void]$catOrder.Add($c.Category) } }
    foreach ($r in $Results) { if (-not $catOrder.Contains($r.Category)) { [void]$catOrder.Add($r.Category) } }

    [void]$sb.AppendLine('<!DOCTYPE html>')
    [void]$sb.AppendLine('<html lang="en"><head><meta charset="utf-8">')
    [void]$sb.AppendLine('<meta name="viewport" content="width=device-width, initial-scale=1">')
    [void]$sb.AppendLine(('<title>{0}</title>' -f (ConvertTo-YWHtmlEncoded $Title)))
    [void]$sb.AppendLine('<style>')
    [void]$sb.AppendLine($css)
    [void]$sb.AppendLine('</style></head><body>')

    [void]$sb.AppendLine('<header>')
    [void]$sb.AppendLine(('<h1>Yawpec <span>- Yet Another Windows PrivEsc Checker</span></h1>'))
    [void]$sb.AppendLine('<div class="meta">')
    [void]$sb.AppendLine(('<b>Report:</b> {0}<br>' -f (ConvertTo-YWHtmlEncoded $Title)))
    [void]$sb.AppendLine(('<b>Host:</b> {0} &nbsp;|&nbsp; <b>User:</b> {1} &nbsp;|&nbsp; <b>Generated:</b> {2}<br>' -f `
                (ConvertTo-YWHtmlEncoded $env:COMPUTERNAME), (ConvertTo-YWHtmlEncoded "$env:USERDOMAIN\$env:USERNAME"), (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')))
    [void]$sb.AppendLine(('<b>Version:</b> {0} &nbsp;|&nbsp; <b>Findings:</b> {1} &nbsp;|&nbsp; <b>Methodology:</b> HackTricks Windows Local Privilege Escalation<br>' -f `
                $script:YWVersion, $Results.Count))
    [void]$sb.AppendLine('<b>Read-only enumeration.</b> Nothing was exploited, elevated or modified on the host.')
    [void]$sb.AppendLine('</div></header>')

    [void]$sb.AppendLine('<div class="cards">')
    $cardDefs = @(
        @{ Key = 'Vulnerable'; Cls = 'vuln' },
        @{ Key = 'Potentially Vulnerable'; Cls = 'pot' },
        @{ Key = 'Info'; Cls = 'info' },
        @{ Key = 'Secure'; Cls = 'sec' },
        @{ Key = 'Unknown'; Cls = 'unk' }
    )
    foreach ($cd in $cardDefs) {
        $n = 0
        if ($Counts.Contains($cd.Key)) { $n = $Counts[$cd.Key] }
        [void]$sb.AppendLine(('<div class="card {0}"><span class="n">{1}</span><span class="l">{2}</span></div>' -f $cd.Cls, $n, $cd.Key))
    }
    [void]$sb.AppendLine('</div>')

    [void]$sb.AppendLine('<div class="controls">')
    [void]$sb.AppendLine('<button class="f active" data-status="all">All</button>')
    [void]$sb.AppendLine('<button class="f" data-status="Vulnerable">Vulnerable</button>')
    [void]$sb.AppendLine('<button class="f" data-status="Potentially Vulnerable">Potentially Vulnerable</button>')
    [void]$sb.AppendLine('<button class="f" data-status="Info">Info</button>')
    [void]$sb.AppendLine('<button class="f" data-status="Secure">Secure</button>')
    [void]$sb.AppendLine('<button class="f" data-status="Unknown">Unknown</button>')
    [void]$sb.AppendLine('<select id="sev" style="background:#202935;color:#d7dee8;border:1px solid #2b3644;border-radius:8px;padding:7px 10px;">')
    [void]$sb.AppendLine('<option value="all">All severities</option><option value="Critical">Critical</option><option value="High">High</option><option value="Medium">Medium</option><option value="Low">Low</option><option value="Info">Info</option>')
    [void]$sb.AppendLine('</select>')
    [void]$sb.AppendLine('<input type="text" id="q" placeholder="Filter by check, target or detail...">')
    [void]$sb.AppendLine('</div>')

    [void]$sb.AppendLine('<main>')
    foreach ($cat in $catOrder) {
        $catResults = @($Results | Where-Object { $_.Category -eq $cat })
        if ($catResults.Count -eq 0) { continue }
        [void]$sb.AppendLine(('<section class="cat"><h2>{0}<span class="cnt">{1} findings</span></h2>' -f (ConvertTo-YWHtmlEncoded $cat), $catResults.Count))
        [void]$sb.AppendLine('<table><thead><tr><th>Status</th><th>Severity</th><th>Check</th><th>Target</th><th>Detail</th></tr></thead><tbody>')
        foreach ($r in $catResults) {
            $cls = 's-unk'
            if ($statusClass.ContainsKey($r.Status)) { $cls = $statusClass[$r.Status] }
            $detailHtml = ConvertTo-YWHtmlEncoded $r.Detail
            if ($r.Extra -and $r.Extra.Count -gt 0) {
                foreach ($k in $r.Extra.Keys) {
                    if ([string]::IsNullOrEmpty($r.Extra[$k])) { continue }
                    $detailHtml += ('<span class="extra">{0}: {1}</span>' -f (ConvertTo-YWHtmlEncoded $k), (ConvertTo-YWHtmlEncoded $r.Extra[$k]))
                }
            }
            $searchText = ("{0} {1} {2} {3}" -f $r.Check, $r.Target, $r.Detail, $r.Status).ToLowerInvariant()
            [void]$sb.AppendLine(('<tr class="finding" data-status="{0}" data-severity="{1}" data-search="{2}">' -f `
                        (ConvertTo-YWHtmlEncoded $r.Status), (ConvertTo-YWHtmlEncoded $r.Severity), (ConvertTo-YWHtmlEncoded $searchText)))
            [void]$sb.AppendLine(('<td><span class="badge {0}">{1}</span></td>' -f $cls, (ConvertTo-YWHtmlEncoded $r.Status)))
            [void]$sb.AppendLine(('<td><span class="sev sev-{0}">{1}</span></td>' -f (ConvertTo-YWHtmlEncoded $r.Severity), (ConvertTo-YWHtmlEncoded $r.Severity)))
            [void]$sb.AppendLine(('<td class="chk">{0}</td>' -f (ConvertTo-YWHtmlEncoded $r.Check)))
            [void]$sb.AppendLine(('<td class="tgt">{0}</td>' -f (ConvertTo-YWHtmlEncoded $r.Target)))
            [void]$sb.AppendLine(('<td class="det">{0}</td>' -f $detailHtml))
            [void]$sb.AppendLine('</tr>')
        }
        [void]$sb.AppendLine('</tbody></table></section>')
    }
    [void]$sb.AppendLine('</main>')

    [void]$sb.AppendLine('<footer>')
    [void]$sb.AppendLine(('Yawpec v{0} &mdash; OSCP-compliant, read-only enumeration. Every finding is a lead that must be verified manually.<br>' -f $script:YWVersion))
    [void]$sb.AppendLine(('Methodology: <a style="color:#4da3ff" href="{0}">{0}</a>' -f $script:YWSourceUrl))
    [void]$sb.AppendLine('</footer>')
    [void]$sb.AppendLine('<script>')
    [void]$sb.AppendLine($js)
    [void]$sb.AppendLine('</script></body></html>')

    if ($AsString) { return $sb.ToString() }
    Set-Content -LiteralPath $Output -Value $sb.ToString() -Encoding UTF8
}

# ---------------------------------------------------------------------------
# Region: orchestration
# ---------------------------------------------------------------------------

function Show-YWBanner {
    param([string]$Title)
    $line = '=' * 92
    Write-Host $line -ForegroundColor DarkCyan
    Write-Host ('  Yawpec v{0}  -  Yet Another Windows PrivEsc Checker' -f $script:YWVersion) -ForegroundColor Cyan
    if ($Title) { Write-Host ('  ' + $Title) -ForegroundColor Cyan }
    Write-Host ('  Host: {0}   User: {1}   {2}' -f $env:COMPUTERNAME, "$env:USERDOMAIN\$env:USERNAME", (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')) -ForegroundColor DarkGray
    Write-Host '  Read-only enumeration. No exploitation, no elevation, no configuration changes.' -ForegroundColor DarkGray
    Write-Host $line -ForegroundColor DarkCyan
}

function Show-YWSummary {
    param($Results)
    if ($null -eq $Results -or $Results.Count -eq 0) {
        Write-Host '  No findings collected.' -ForegroundColor Yellow
        return
    }
    $counts = Get-YWStatusCounts -Results $Results
    Write-Host ''
    Write-Host ('  ' + ('-' * 60)) -ForegroundColor DarkCyan
    foreach ($k in $counts.Keys) {
        $color = Get-YWStatusColor $k
        Write-Host ('   {0,-26} {1,5}' -f $k, $counts[$k]) -ForegroundColor $color
    }
    Write-Host ('   {0,-26} {1,5}' -f 'Total', $Results.Count) -ForegroundColor Cyan
    Write-Host ('  ' + ('-' * 60)) -ForegroundColor DarkCyan

    $top = @($Results | Where-Object { $_.Status -eq 'Vulnerable' -or $_.Status -eq 'Potentially Vulnerable' } |
            Sort-Object -Property @{ Expression = { [array]::IndexOf(@('Critical', 'High', 'Medium', 'Low', 'Info'), $_.Severity) } })
    if ($top.Count -gt 0) {
        Write-Host '  Highest impact leads:' -ForegroundColor Yellow
        foreach ($t in ($top | Select-Object -First 10)) {
            Write-Host ('   - [{0}/{1}] {2} :: {3}' -f $t.Severity, $t.Status, $t.Check, $t.Target) -ForegroundColor (Get-YWStatusColor $t.Status)
        }
    }
}

function ConvertTo-YWSplitList {
    <#
    .SYNOPSIS
        Accepts both "a,b,c" and "a b c" style selections (powershell.exe -File
        passes commas literally, so they are split here).
    #>
    param([string[]]$Values)
    $out = @()
    foreach ($v in @($Values)) {
        if ([string]::IsNullOrWhiteSpace($v)) { continue }
        foreach ($piece in ($v -split ',')) {
            $p2 = $piece.Trim()
            if ($p2) { $out += $p2 }
        }
    }
    return $out
}

function Get-YWSelectedChecks {
    param([string[]]$Categories, [string[]]$Exclude)
    $Categories = ConvertTo-YWSplitList -Values $Categories
    $Exclude = ConvertTo-YWSplitList -Values $Exclude
    $list = @($script:YWCheckCatalog)
    if ($Categories -and $Categories.Count -gt 0) {
        $list = @($list | Where-Object { $Categories -contains $_.Category })
    }
    if ($Exclude -and $Exclude.Count -gt 0) {
        $list = @($list | Where-Object { -not ($Exclude -contains $_.Name -or $Exclude -contains $_.Category) })
    }
    return $list
}

function Invoke-AllChecks {
    <#
    .SYNOPSIS
        Runs every Yawpec enumeration check (default) and reports the results.

    .DESCRIPTION
        Read-only aggregation of all checks. Each individual check can also be
        invoked directly with its own name (see -ListChecks).

    .PARAMETER Format
        Report format when -Output is used: Console (default), TXT, HTML, JSON, CSV.

    .PARAMETER Output
        Report file path. When set, findings are collected silently and written once.

    .PARAMETER Extended
        Enables the slower, wider scans (deep registry and file searches).

    .PARAMETER Quiet
        Suppresses the per-finding console output.

    .PARAMETER Categories
        Restrict the run to these categories (see -ListChecks).

    .PARAMETER Exclude
        Skip these checks or categories (see -ListChecks).

    .PARAMETER ListChecks
        Print the catalog of checks and exit.

    .EXAMPLE
        Invoke-AllChecks

    .EXAMPLE
        Invoke-AllChecks -f HTML -o C:\Temp\yawpec.html

    .EXAMPLE
        Invoke-AllChecks -Categories 'Services','Windows Credentials' -Extended

    .EXAMPLE
        Invoke-AllChecks -Exclude 'Get-YWRegistrySecrets','Windows Credentials'
    #>
    [CmdletBinding()]
    [Alias('Invoke-PrivescCheck')]
    param(
        [Alias('f')][string]$Format,
        [Alias('o')][string]$Output,
        [switch]$Extended,
        [switch]$Quiet,
        [string[]]$Categories,
        [string[]]$Exclude,
        [switch]$ListChecks
    )

    if ($ListChecks) {
        $i = 0
        foreach ($c in $script:YWCheckCatalog) {
            $i++
            Write-Host ('{0,3}. [{1}] {2}' -f $i, $c.Category, $c.Name) -ForegroundColor Cyan
            Write-Host ('     ' + $c.Description) -ForegroundColor DarkGray
        }
        Write-Host ''
        Write-Host ('{0} checks in {1} categories.' -f $script:YWCheckCatalog.Count, (@($script:YWCheckCatalog | ForEach-Object { $_.Category } | Sort-Object -Unique)).Count) -ForegroundColor Yellow
        return
    }

    $script:YWExtended = [bool]$Extended
    $targets = Get-YWSelectedChecks -Categories $Categories -Exclude $Exclude
    if ($targets.Count -eq 0) {
        Write-Host 'No checks matched the selection. Use -ListChecks to see the catalog.' -ForegroundColor Red
        return
    }

    $structured = (-not $Output) -and (Test-YWIsStructuredFormat $Format)
    $start = $script:YWFindings.Count
    $silentSave = $script:YWSilent
    if ($Output -or $structured) { $script:YWSilent = $true }

    if (-not $structured) { Show-YWBanner -Title ('Full enumeration: {0} checks' -f $targets.Count) }
    $i = 0
    foreach ($t in $targets) {
        $i++
        if (-not $script:YWSilent) {
            Write-Host ''
            Write-Host ('>>> [{0}/{1}] {2}  ({3})' -f $i, $targets.Count, $t.Name, $t.Category) -ForegroundColor Cyan
            Write-Host ('    ' + $t.Description) -ForegroundColor DarkGray
        }
        try {
            & $t.Name | Out-Null
        }
        catch {
            $err = New-YWResult -Category $t.Category -Check $t.Name -Status 'Unknown' -Detail ('Unhandled error: ' + $_.Exception.Message)
            if (-not $script:YWSilent) { Write-YWConsoleResult $err }
            [void]$script:YWFindings.Add($err)
        }
    }

    $results = @($script:YWFindings[$start..($script:YWFindings.Count - 1)] | Where-Object { $null -ne $_ })
    if ($script:YWFindings.Count -eq $start) { $results = @() }

    $script:YWSilent = $silentSave

    if ($structured) {
        Export-YWReport -InputObject $results -Format $Format -Title 'Full enumeration' -AsString
        return
    }

    if (-not $Quiet) { Show-YWSummary -Results $results }

    if ($Output) {
        Export-YWReport -InputObject $results -Format $Format -Output $Output -Title 'Full enumeration'
        Write-Host ''
        Write-Host ('  Report written to {0}' -f (Resolve-Path -LiteralPath $Output)) -ForegroundColor Green
    }
    else {
        Write-Host ''
        Write-Host '  Tip: use -f HTML -o report.html for a full report.' -ForegroundColor DarkGray
    }
}

function Show-YWUsage {
    Write-Host ''
    Write-Host '  Yawpec - Yet Another Windows PrivEsc Checker' -ForegroundColor Cyan
    Write-Host '  Read-only Windows local privilege escalation enumeration (OSCP safe).' -ForegroundColor DarkGray
    Write-Host ''
    Write-Host '  USAGE' -ForegroundColor Yellow
    Write-Host '    . .\Yawpec.ps1                      # dot-source once per session'
    Write-Host '    Invoke-AllChecks                     # run every check to stdout'
    Write-Host '    Invoke-AllChecks -f HTML -o C:\Temp\yawpec.html'
    Write-Host '    Invoke-AllChecks -Extended -f JSON -o C:\Temp\yawpec.json'
    Write-Host '    Invoke-AllChecks -ListChecks         # catalog of the checks'
    Write-Host '    Get-YWUnquotedServicePaths           # run a single check'
    Write-Host '    Get-YWModifiableServices -f HTML -o .\services.html'
    Write-Host ''
    Write-Host '  ONE-LINER (no dot-source needed)' -ForegroundColor Yellow
    Write-Host '    .\Yawpec.ps1                        # every check, console output'
    Write-Host '    .\Yawpec.ps1 -f HTML -o C:\Temp\yawpec.html'
    Write-Host '    .\Yawpec.ps1 -Check Get-YWUnquotedServicePaths -f JSON -o unquoted.json'
    Write-Host '    .\Yawpec.ps1 -Categories Services,''Windows Credentials'' -Extended'
    Write-Host '    .\Yawpec.ps1 -Exclude ''Get-YWRegistrySecrets'' -f TXT -o out.txt'
    Write-Host '    .\Yawpec.ps1 -ListChecks'
    Write-Host ''
    Write-Host '  FORMATS' -ForegroundColor Yellow
    Write-Host '    Console (default), TXT, HTML, JSON, CSV'
    Write-Host '    With -o the format picks the file type; without -o a structured format goes to stdout.'
    Write-Host ''
    Write-Host '  NOTES' -ForegroundColor Yellow
    Write-Host '    * No exploitation, no privilege elevation, no files written to the host.'
    Write-Host '    * ACL math only: Yawpec never probes write access by attempting a write.'
    Write-Host '    * Methodology: HackTricks Windows Local Privilege Escalation.'
    Write-Host ''
}

function Invoke-YWCommandLine {
    <#
    .SYNOPSIS
        Script entry point: turns the command line parameters into check runs.
    .DESCRIPTION
        -Check runs the named checks (exact name, substring or category) and can
        write a single report for all of them. Without -Check the whole catalog
        runs through Invoke-AllChecks. Nothing here exploits or elevates.
    #>
    param(
        [string[]]$Check,
        [string]$Format = 'Console',
        [string]$Output,
        [string[]]$Categories,
        [string[]]$Exclude,
        [switch]$Extended,
        [switch]$Quiet,
        [switch]$ListChecks,
        [Alias('h')][switch]$Help
    )

    if ($Help) { Show-YWBanner; Show-YWUsage; return }
    if ($ListChecks) { Invoke-AllChecks -ListChecks; return }

    $Check = ConvertTo-YWSplitList -Values $Check

    $script:YWExtended = [bool]$Extended

    if (-not $Check -or $Check.Count -eq 0) {
        Invoke-AllChecks -Format $Format -Output $Output -Extended:$Extended -Quiet:$Quiet -Categories $Categories -Exclude $Exclude
        return
    }

    $catalog = @($script:YWCheckCatalog)
    $names = @()
    foreach ($want in $Check) {
        $hits = @($catalog | Where-Object { $_.Name -eq $want -or $_.Name -like ('*' + $want + '*') -or $_.Category -eq $want })
        if ($hits.Count -eq 0) {
            Write-Host ('  No check matches ''{0}''. Use -ListChecks to see the catalog.' -f $want) -ForegroundColor Red
            continue
        }
        foreach ($h in $hits) { $names += $h.Name }
    }
    $names = @($names | Select-Object -Unique)

    # -Categories / -Exclude also apply to an explicit -Check selection, so that a
    # wrapper script can pass a fixed list and still trim it at the command line.
    $Categories = ConvertTo-YWSplitList -Values $Categories
    $Exclude = ConvertTo-YWSplitList -Values $Exclude
    if (($Categories -and $Categories.Count -gt 0) -or ($Exclude -and $Exclude.Count -gt 0)) {
        $kept = @()
        foreach ($n in $names) {
            $e = $catalog | Where-Object { $_.Name -eq $n } | Select-Object -First 1
            if ($Categories -and $Categories.Count -gt 0 -and -not ($Categories -contains $e.Category)) { continue }
            if ($Exclude -and $Exclude.Count -gt 0 -and ($Exclude -contains $n -or $Exclude -contains $e.Category)) {
                Write-Host ('  Skipping {0} (-Exclude).' -f $n) -ForegroundColor DarkGray
                continue
            }
            $kept += $n
        }
        $names = @($kept)
    }

    if ($names.Count -eq 0) {
        Write-Host '  Nothing left to run after -Categories / -Exclude.' -ForegroundColor Yellow
        return
    }

    $structured = (-not $Output) -and (Test-YWIsStructuredFormat $Format)
    $start = $script:YWFindings.Count
    $savedSilent = $script:YWSilent
    if ($Output -or $structured) { $script:YWSilent = $true }

    if (-not $Quiet -and -not $structured) {
        Show-YWBanner -Title ('Selected checks: {0}' -f $names.Count)
    }

    foreach ($name in $names) {
        $entry = $catalog | Where-Object { $_.Name -eq $name } | Select-Object -First 1
        if (-not $Quiet -and -not $structured) {
            Write-Host ''
            Write-Host ('>>> {0}  ({1})' -f $name, $entry.Category) -ForegroundColor Cyan
        }
        try { & $name | Out-Null }
        catch {
            $err = New-YWResult -Category $entry.Category -Check $name -Status 'Unknown' -Detail ('Unhandled error: ' + $_.Exception.Message)
            if (-not $script:YWSilent) { Write-YWConsoleResult $err }
            [void]$script:YWFindings.Add($err)
        }
    }

    $results = @()
    if ($script:YWFindings.Count -gt $start) { $results = @($script:YWFindings[$start..($script:YWFindings.Count - 1)] | Where-Object { $null -ne $_ }) }

    $script:YWSilent = $savedSilent

    if ($structured) {
        Export-YWReport -InputObject $results -Format $Format -Title 'Selected checks' -AsString
        return
    }

    if (-not $Quiet) { Show-YWSummary -Results $results }

    if ($Output) {
        Export-YWReport -InputObject $results -Format $Format -Output $Output -Title 'Selected checks'
        Write-Host ''
        Write-Host ('  Report written to {0}' -f (Resolve-Path -LiteralPath $Output)) -ForegroundColor Green
    }
}

# Dispatcher: only runs when Yawpec.ps1 is executed, never when it is
# dot-sourced (. .\Yawpec.ps1). That keeps the "one check at a time" workflow of
# PowerUp / PrivescCheck intact.
if ($MyInvocation.InvocationName -ne '.') {
    if ($PSBoundParameters.Count -eq 0) {
        Show-YWBanner
        Show-YWUsage
    }
    else {
        Invoke-YWCommandLine -Check $Check -Format $Format -Output $Output -Categories $Categories -Exclude $Exclude -Extended:$Extended -Quiet:$Quiet -ListChecks:$ListChecks -Help:$Help
    }
}
