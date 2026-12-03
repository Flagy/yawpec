<#
.SYNOPSIS
    Yawpec - Yet Another Windows PrivEsc Checker.

.DESCRIPTION
    Read-only Windows local privilege escalation enumeration.
    Every check maps to a section of the HackTricks "Windows Local Privilege
    Escalation" methodology (https://hacktricks.wiki/windows-hardening/windows-local-privilege-escalation/index.html).

    Yawpec is OSCP-safe by design:
      * It NEVER exploits anything, never elevates, never changes configuration.
      * It NEVER writes files to the target (ACL math only, no write probes).
      * It only reads registry, ACLs, WMI, files and command output.
    Everything it reports is a finding/lead that a human then verifies manually.

.PARAMETER Format
    Output format of the collected results: Console (default), TXT, HTML, JSON, CSV.

.PARAMETER Output
    Path of the report file. When omitted, results go to stdout only.

.EXAMPLE
    . .\Yawpec.ps1
    Invoke-AllChecks

.EXAMPLE
    . .\Yawpec.ps1
    Invoke-AllChecks -f HTML -o C:\temp\yawpec.html

.EXAMPLE
    . .\Yawpec.ps1
    Get-YWUnquotedServicePaths

.EXAMPLE
    . .\Yawpec.ps1
    Get-YWModifiableServices -f JSON -o .\services.json

.NOTES
    Author : Riccardo
    License: MIT
    Version: 1.0.0
#>

#Requires -Version 3.0

# ---------------------------------------------------------------------------
# Command line entry point.
#
#   . .\Yawpec.ps1            dot-source: every check is then callable by name
#   .\Yawpec.ps1              same as Invoke-AllChecks (Console output)
#   .\Yawpec.ps1 -f HTML -o C:\Temp\yawpec.html
#   .\Yawpec.ps1 -Check Get-YWUnquotedServicePaths
#   .\Yawpec.ps1 -ListChecks
#
# Dot-sourcing never triggers a scan: the dispatcher at the end of the file
# only runs when the script is invoked (InvocationName is the script itself).
# ---------------------------------------------------------------------------
[CmdletBinding()]
param(
    [Alias('f')][ValidateSet('Console', 'TXT', 'HTML', 'JSON', 'CSV')][string]$Format = 'Console',
    [Alias('o')][string]$Output,
    [string[]]$Check,
    [string[]]$Categories,
    [string[]]$Exclude,
    [switch]$Extended,
    [switch]$Quiet,
    [switch]$ListChecks,
    [switch]$Help
)

$script:YWVersion        = '1.0.0'
$script:YWName           = 'Yawpec'
$script:YWSourceUrl      = 'https://hacktricks.wiki/windows-hardening/windows-local-privilege-escalation/index.html'
$script:YWFindings       = New-Object System.Collections.ArrayList
$script:YWSilent         = $false
$script:YWExtended       = $false
$script:YWAccessCache    = @{}
$script:YWSidCache       = $null
$script:YWOwnerSidCache  = @{}
$script:YWProcCache      = $null
$script:YWCurrentCheck   = ''
$script:YWStatusOrder    = @('Vulnerable', 'Potentially Vulnerable', 'Unknown', 'Info', 'Secure')

# ---------------------------------------------------------------------------
# Region: result model, console writer, generic plumbing
# ---------------------------------------------------------------------------

function New-YWResult {
    <#
    .SYNOPSIS
        Builds a normalized finding object used by every Yawpec check.
    .DESCRIPTION
        Status   : Vulnerable | Potentially Vulnerable | Info | Secure | Unknown
        Severity : Critical | High | Medium | Low | Info
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][string]$Check,
        [string]$Target = '',
        [ValidateSet('Vulnerable', 'Potentially Vulnerable', 'Info', 'Secure', 'Unknown')]
        [string]$Status = 'Info',
        [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')]
        [string]$Severity = 'Info',
        [string]$Detail = '',
        [hashtable]$Extra
    )

    $e = @{}
    if ($Extra) { foreach ($k in $Extra.Keys) { $e[$k] = [string]$Extra[$k] } }

    [pscustomobject]@{
        Timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Host      = $env:COMPUTERNAME
        User      = "$env:USERDOMAIN\$env:USERNAME"
        Category  = $Category
        Check     = $Check
        Target    = $Target
        Status    = $Status
        Severity  = $Severity
        Detail    = $Detail
        Extra     = $e
    }
}

function Get-YWStatusColor {
    param([string]$Status)
    switch ($Status) {
        'Vulnerable'             { 'Red' }
        'Potentially Vulnerable' { 'Yellow' }
        'Secure'                 { 'Green' }
        'Unknown'                { 'DarkGray' }
        default                  { 'Gray' }
    }
}

function Write-YWConsoleResult {
    param($Result)
    $color  = Get-YWStatusColor $Result.Status
    $header = '  [{0}] {1} :: {2}' -f $Result.Status, $Result.Severity, $Result.Target
    Write-Host $header -ForegroundColor $color
    if ($Result.Detail) {
        foreach ($line in ($Result.Detail -split "`n")) {
            Write-Host ('      ' + $line.TrimEnd()) -ForegroundColor DarkGray
        }
    }
    if ($Result.Extra -and $Result.Extra.Count -gt 0) {
        foreach ($k in $Result.Extra.Keys) {
            if ([string]::IsNullOrEmpty($Result.Extra[$k])) { continue }
            Write-Host ('      {0}: {1}' -f $k, $Result.Extra[$k]) -ForegroundColor DarkGray
        }
    }
}

function Test-YWIsStructuredFormat {
    <#
    .SYNOPSIS
        True when the format name asks for a structured report (HTML/JSON/CSV/TXT)
        rather than plain console output.
    #>
    param([string]$Format)
    if ([string]::IsNullOrWhiteSpace($Format)) { return $false }
    return ($Format -notmatch '^(?i)\s*c(onsole)?\s*$')
}

function Out-YWResult {
    <#
    .SYNOPSIS
        Registers findings in the global collection, prints them (unless silent)
        and optionally exports them to a file.
    #>
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline = $true)]$InputObject,
        [string]$Format,
        [string]$Output,
        [string]$Title
    )
    begin {
        $collected = New-Object System.Collections.ArrayList
        # A non-console format without a file means "render this check to stdout".
        $asText = (-not $Output) -and (Test-YWIsStructuredFormat $Format)
    }
    process {
        if ($null -ne $InputObject) {
            foreach ($o in @($InputObject)) {
                if ($null -eq $o) { continue }
                [void]$collected.Add($o)
                [void]$script:YWFindings.Add($o)
                if (-not $script:YWSilent -and -not $asText) { Write-YWConsoleResult $o }
            }
        }
    }
    end {
        if ($Output) {
            Export-YWReport -InputObject $collected -Format $Format -Output $Output -Title $Title
        }
        elseif ($asText -and $collected.Count -gt 0) {
            Export-YWReport -InputObject $collected -Format $Format -Title $Title -AsString
        }
    }
}

function Invoke-YWCheckBody {
    <#
    .SYNOPSIS
        Standard wrapper: runs a check scriptblock, traps errors, guarantees the
        check always reports something, then routes the results.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Body,
        [string]$Format,
        [string]$Output
    )

    $script:YWCurrentCheck = $Name
    $results = @()
    try {
        $results = @(& $Body)
    }
    catch {
        $results = @(New-YWResult -Category $Category -Check $Name -Status 'Unknown' -Severity 'Info' `
                -Detail ('Check could not complete: ' + $_.Exception.Message))
    }

    $results = @($results | Where-Object { $null -ne $_ })
    if ($results.Count -eq 0) {
        $results = @(New-YWResult -Category $Category -Check $Name -Target 'n/a' -Status 'Secure' -Severity 'Info' `
                -Detail 'Check executed, nothing matched the tested criteria.')
    }

    $results | Out-YWResult -Format $Format -Output $Output -Title ($Category + ' - ' + $Name)
}

function Write-YWVerbose {
    param([string]$Message)
    if ($script:YWSilent) { return }
    Write-Host ('    [.] ' + $Message) -ForegroundColor DarkGray
}

function Test-YWIsCurrentUserPrincipal {
    <#
    .SYNOPSIS
        True when a task / service principal string names the current account.
    .DESCRIPTION
        schtasks reports the principal either as DOMAIN\user, as a bare user name
        or as a SID. Anything the current user already controls cannot be used to
        escalate, so these findings are reported as informational.
    #>
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    $n = $Name.Trim()
    if ($n -match '(?i)(SYSTEM|LocalService|NetworkService|IUSR|TrustedInstaller|-18$|-19$|-20$)') { return $false }
    if ($n -ieq $env:USERNAME) { return $true }
    if ($n -ieq "$env:USERDOMAIN\$env:USERNAME") { return $true }
    try {
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if ($n -ieq $sid) { return $true }
        $rid = ($sid -split '-')[-1]
        if ($n -match ('-' + [regex]::Escape($rid) + '$')) { return $true }
    }
    catch { }
    return $false
}

function Test-YWIsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { return $false }
}

# ---------------------------------------------------------------------------
# Region: identity / ACL helpers (purely read-only ACL math)
# ---------------------------------------------------------------------------

function Get-YWTokenSids {
    <#
    .SYNOPSIS
        SIDs that the current token really carries, deny-only groups excluded.
    .DESCRIPTION
        A UAC-limited token keeps Administrators (S-1-5-32-544) as a "deny only"
        group. Treating that SID as granting access makes every ACL that grants
        Administrators (C:\Windows\System32, Program Files, most services) look
        writable to a standard user, which is exactly the false positive that
        ruins an enumeration report. whoami /groups is used because .NET cannot
        expose group attributes. Well-known SIDs that are always present in an
        interactive logon are added explicitly.
    #>
    if ($null -ne $script:YWSidCache) { return $script:YWSidCache }

    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    # Everyone, Authenticated Users, INTERACTIVE, CONSOLE LOGON
    foreach ($wellKnown in @('S-1-1-0', 'S-1-5-11', 'S-1-5-4', 'S-1-2-1')) {
        [void]$set.Add($wellKnown)
    }

    $parsed = $false
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        [void]$set.Add($id.User.Value)
        $csv = @(& whoami.exe /groups /fo csv /nh 2>$null)
        foreach ($line in $csv) {
            $m = [regex]::Match([string]$line, '"(S-1-[0-9\-]+)"')
            if (-not $m.Success) { continue }
            if ([string]$line -match 'deny only') { continue }
            [void]$set.Add($m.Groups[1].Value)
        }
        if ($csv.Count -gt 0) { $parsed = $true }
    }
    catch { }

    if (-not $parsed) {
        # Fallback: .NET group list, minus Administrators when not elevated.
        try {
            $id = [Security.Principal.WindowsIdentity]::GetCurrent()
            foreach ($g in $id.Groups) { [void]$set.Add($g.Value) }
            if (-not (Test-YWIsAdmin)) { [void]$set.Remove('S-1-5-32-544') }
        }
        catch { }
    }

    if (Test-YWIsAdmin) { [void]$set.Add('S-1-5-32-544') }

    $script:YWSidCache = $set
    return $set
}

# File system access-mask constants (winnt.h)
$script:YWFsGenericRead    = [int64]0x120089
$script:YWFsGenericWrite   = [int64]0x120116
$script:YWFsGenericExecute = [int64]0x1200A0
$script:YWFsGenericAll     = [int64]0x1F01FF
$script:YWFsAll            = [int64]0x1F01FF
$script:YWFsWriteBits      = [int64](0x2 -bor 0x4 -bor 0x10 -bor 0x100)   # add file / add subdir / write EA / write attributes
$script:YWFsModifyMask     = [int64]0x1301BF
$script:YWFsReadExecute    = [int64]0x1200A0

# Registry access-mask constants (winnt.h)
$script:YWRegGenericAll   = [int64]0xF003F
$script:YWRegGenericRead  = [int64]0x20019
$script:YWRegGenericWrite = [int64]0x20006
$script:YWRegWriteBits    = [int64](0x2 -bor 0x4 -bor 0x20 -bor 0x10000 -bor 0x40000 -bor 0x80000)

function ConvertTo-YWFileMask {
    <#
    .SYNOPSIS
        Normalises a file system access mask: folds the generic bits into their
        specific equivalents and drops everything Yawpec does not evaluate.
    #>
    param([int64]$Mask)
    $m = $Mask
    if ($m -band 0x10000000) { $m = $m -bor $script:YWFsGenericAll }
    if ($m -band 0x80000000) { $m = $m -bor $script:YWFsGenericRead }
    if ($m -band 0x40000000) { $m = $m -bor $script:YWFsGenericWrite }
    if ($m -band 0x20000000) { $m = $m -bor $script:YWFsGenericExecute }
    return ($m -band $script:YWFsAll)
}

function ConvertTo-YWRegistryMask {
    param([int64]$Mask)
    $m = $Mask
    if ($m -band 0x10000000) { $m = $m -bor $script:YWRegGenericAll }
    if ($m -band 0x80000000) { $m = $m -bor $script:YWRegGenericRead }
    if ($m -band 0x40000000) { $m = $m -bor $script:YWRegGenericWrite }
    if ($m -band 0x20000000) { $m = $m -bor $script:YWRegGenericRead }
    return ($m -band [int64]0xF003F)
}

function ConvertTo-YWFileRightNames {
    <#
    .SYNOPSIS
        Turns an effective file system access mask into the right names used by
        the rest of Yawpec (FullControl, Modify, Write, Delete, WriteDAC, ...).
    #>
    param([int64]$Mask)
    $names = New-Object 'System.Collections.Generic.HashSet[string]'
    if (($Mask -band $script:YWFsAll) -eq $script:YWFsAll) { [void]$names.Add('FullControl') }
    # Granular names: 0x2 FILE_WRITE_DATA, 0x4 FILE_APPEND_DATA,
    # 0x10 FILE_WRITE_EA, 0x40 FILE_DELETE_CHILD, 0x100 FILE_WRITE_ATTRIBUTES.
    if ($Mask -band 0x2) { [void]$names.Add('Write'); [void]$names.Add('WriteData'); [void]$names.Add('CreateFiles') }
    if ($Mask -band 0x4) { [void]$names.Add('Write'); [void]$names.Add('AppendData') }
    if ($Mask -band 0x10) { [void]$names.Add('Write'); [void]$names.Add('WriteExtendedAttributes') }
    if ($Mask -band 0x100) { [void]$names.Add('Write'); [void]$names.Add('WriteAttributes') }
    if ($Mask -band 0x40) { [void]$names.Add('DeleteSubdirectoriesAndFiles') }
    if (($Mask -band $script:YWFsModifyMask) -eq $script:YWFsModifyMask) { [void]$names.Add('Modify') }
    if (($Mask -band $script:YWFsReadExecute) -eq $script:YWFsReadExecute) { [void]$names.Add('ReadAndExecute') }
    if ($Mask -band 0x10000) { [void]$names.Add('Delete') }
    if ($Mask -band 0x40000) { [void]$names.Add('WriteDAC'); [void]$names.Add('ChangePermissions') }
    if ($Mask -band 0x80000) { [void]$names.Add('WriteOwner'); [void]$names.Add('TakeOwnership') }
    if ($Mask -band 0x1) { [void]$names.Add('ReadData') }
    return $names
}

function ConvertTo-YWRegistryRightNames {
    param([int64]$Mask)
    $names = New-Object 'System.Collections.Generic.HashSet[string]'
    if (($Mask -band [int64]0xF003F) -eq [int64]0xF003F) { [void]$names.Add('FullControl') }
    if ($Mask -band 0x2) { [void]$names.Add('SetValue'); [void]$names.Add('WriteKey') }
    if ($Mask -band 0x4) { [void]$names.Add('CreateSubKey'); [void]$names.Add('WriteKey') }
    if ($Mask -band 0x20) { [void]$names.Add('CreateLink') }
    if ($Mask -band 0x10000) { [void]$names.Add('Delete') }
    if ($Mask -band 0x40000) { [void]$names.Add('ChangePermissions'); [void]$names.Add('WriteDAC') }
    if ($Mask -band 0x80000) { [void]$names.Add('TakeOwnership'); [void]$names.Add('WriteOwner') }
    return $names
}

function Get-YWOwnerSid {
    <#
    .SYNOPSIS
        SID of the owner of an ACL object (cached, empty string on failure).
    #>
    param([string]$Owner)
    if ([string]::IsNullOrWhiteSpace($Owner)) { return '' }
    if ($script:YWOwnerSidCache.ContainsKey($Owner)) { return $script:YWOwnerSidCache[$Owner] }
    $sid = ''
    try {
        $sid = (New-Object System.Security.Principal.NTAccount($Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
    catch { }
    $script:YWOwnerSidCache[$Owner] = $sid
    return $sid
}

function Get-YWFileSystemAccess {
    <#
    .SYNOPSIS
        Effective (allow minus deny) file system rights of the current token on a
        path, as a set of right names. Returns $null when the ACL is unreadable.
    .DESCRIPTION
        Pure ACL arithmetic, no write probe: the DACL is read, every ACE whose
        SID is carried by the token is summed (allow mask OR, deny mask OR), the
        deny mask is subtracted, generic bits are folded and OWNER RIGHTS /
        CREATOR OWNER ACEs only count when the token actually owns the object.
    #>
    param([Parameter(Mandatory = $true)][string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $key = 'FS|' + $Path.ToLowerInvariant()
    if ($script:YWAccessCache.ContainsKey($key)) { return $script:YWAccessCache[$key] }

    $acl = $null
    try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop } catch { return $null }

    $allow = [int64]0
    $deny  = [int64]0
    try {
        $sids = Get-YWTokenSids
        $isOwner = $false
        try {
            $ownerSid = Get-YWOwnerSid -Owner $acl.Owner
            if ($ownerSid) { $isOwner = $sids.Contains($ownerSid) }
        }
        catch { }

        $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
        foreach ($r in $rules) {
            # Skip inherit-only ACEs: they apply to children, never to this object.
            try {
                if (($r.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
            }
            catch { }
            $sid = $r.IdentityReference.Value
            $applies = $sids.Contains($sid)
            if (-not $applies -and $isOwner -and ($sid -eq 'S-1-3-4' -or $sid -eq 'S-1-3-0')) { $applies = $true }
            if (-not $applies) { continue }
            $mask = ConvertTo-YWFileMask -Mask ([int64]$r.FileSystemRights)
            if ($r.AccessControlType -eq 'Deny') { $deny = $deny -bor $mask }
            else { $allow = $allow -bor $mask }
        }
    }
    catch { }

    $effective = $allow -band (-bnot $deny)
    $rights = ConvertTo-YWFileRightNames -Mask $effective

    $script:YWAccessCache[$key] = $rights
    return $rights
}

function Get-YWRegistryAccess {
    <#
    .SYNOPSIS
        Effective registry rights of the current token on a key (HKLM:\..., HKCU:\...).
    .DESCRIPTION
        Same allow-minus-deny arithmetic as Get-YWFileSystemAccess, with the
        KEY_* / GENERIC_* registry masks.
    #>
    param([Parameter(Mandatory = $true)][string]$Key)

    $keyId = 'REG|' + $Key.ToLowerInvariant()
    if ($script:YWAccessCache.ContainsKey($keyId)) { return $script:YWAccessCache[$keyId] }

    $acl = $null
    try { $acl = Get-Acl -Path $Key -ErrorAction Stop } catch { return $null }

    $allow = [int64]0
    $deny  = [int64]0
    try {
        $sids = Get-YWTokenSids
        $isOwner = $false
        try {
            $ownerSid = Get-YWOwnerSid -Owner $acl.Owner
            if ($ownerSid) { $isOwner = $sids.Contains($ownerSid) }
        }
        catch { }

        $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
        foreach ($r in $rules) {
            # Skip inherit-only ACEs: they apply to children, never to this object.
            try {
                if (($r.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
            }
            catch { }
            $sid = $r.IdentityReference.Value
            $applies = $sids.Contains($sid)
            if (-not $applies -and $isOwner -and ($sid -eq 'S-1-3-4' -or $sid -eq 'S-1-3-0')) { $applies = $true }
            if (-not $applies) { continue }
            $mask = ConvertTo-YWRegistryMask -Mask ([int64]$r.RegistryRights)
            if ($r.AccessControlType -eq 'Deny') { $deny = $deny -bor $mask }
            else { $allow = $allow -bor $mask }
        }
    }
    catch { }

    $effective = $allow -band (-bnot $deny)
    $rights = ConvertTo-YWRegistryRightNames -Mask $effective

    $script:YWAccessCache[$keyId] = $rights
    return $rights
}

$script:YWWriteRights = @(
    'FullControl', 'Modify', 'Write', 'WriteData', 'CreateFiles', 'CreateDirectories',
    'AppendData', 'WriteAttributes', 'WriteExtendedAttributes'
)
$script:YWControlRights = @(
    'FullControl', 'Modify', 'Write', 'WriteData', 'CreateFiles', 'CreateDirectories',
    'AppendData', 'WriteAttributes', 'WriteExtendedAttributes',
    'WriteDAC', 'ChangePermissions', 'WriteOwner', 'TakeOwnership',
    'Delete', 'DeleteSubdirectoriesAndFiles'
)
$script:YWRegControlRights = @(
    'FullControl', 'WriteKey', 'SetValue', 'CreateSubKey', 'Delete',
    'ChangePermissions', 'TakeOwnership'
)

function Test-YWAccessHas {
    param($Rights, [string[]]$Names)
    if ($null -eq $Rights) { return $false }
    foreach ($n in $Names) {
        if ($Rights.Contains($n)) { return $true }
    }
    return $false
}

function Test-YWPathWritable {
    <#
    .SYNOPSIS
        True when the current user can write/modify the given path.
    #>
    param([Parameter(Mandatory = $true)][string]$Path)
    $a = Get-YWFileSystemAccess -Path $Path
    if ($null -eq $a) { return $false }
    return (Test-YWAccessHas -Rights $a -Names $script:YWWriteRights)
}

function Test-YWPathControllable {
    param([Parameter(Mandatory = $true)][string]$Path)
    $a = Get-YWFileSystemAccess -Path $Path
    if ($null -eq $a) { return $false }
    return (Test-YWAccessHas -Rights $a -Names $script:YWControlRights)
}

function Get-YWAccessSummary {
    <#
    .SYNOPSIS
        Compact textual summary of the rights the current user has on a path.
    #>
    param([string]$Path)
    $a = Get-YWFileSystemAccess -Path $Path
    if ($null -eq $a -or $a.Count -eq 0) { return '' }
    return (($a | Sort-Object) -join ', ')
}

function Test-YWRegistryWritable {
    param([Parameter(Mandatory = $true)][string]$Key)
    $a = Get-YWRegistryAccess -Key $Key
    if ($null -eq $a) { return $false }
    return (Test-YWAccessHas -Rights $a -Names $script:YWRegControlRights)
}

function Resolve-YWPath {
    <#
    .SYNOPSIS
        Expands environment variables and strips quotes from a command line
        snippet so it can be tested on disk.
    #>
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $p = $Path.Trim()
    $p = $p -replace '^"', '' -replace '"$', ''
    $p = [Environment]::ExpandEnvironmentVariables($p)
    if ($p -match '^(\\\\|[A-Za-z]:)') {
        return $p
    }
    if ($p -match '^\\') { return $p }
    return $null
}

function Get-YWFileOwnerName {
    param([string]$Path)
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        return $acl.Owner
    }
    catch { return '' }
}

# ---------------------------------------------------------------------------
# Region: SDDL parsing (services + named pipes)
# ---------------------------------------------------------------------------

function Parse-YWSddlDacl {
    <#
    .SYNOPSIS
        Converts a security descriptor (SDDL) into a list of ACEs with SID and mask.
    #>
    param([Parameter(Mandatory = $true)][string]$Sddl)

    $aces = New-Object System.Collections.ArrayList
    try {
        $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor($Sddl)
        if ($null -eq $sd.DiscretionaryAcl) { return $aces }
        foreach ($ace in $sd.DiscretionaryAcl) {
            if ($null -eq $ace.SecurityIdentifier) { continue }
            # Object specific ACEs (property / extended rights) do not map onto
            # the simple service masks used here, so they are skipped.
            if ($ace -is [System.Security.AccessControl.ObjectAce]) { continue }
            $type = 'Allow'
            if ($ace.AceType -eq [System.Security.AccessControl.AceType]::AccessDenied) { $type = 'Deny' }
            $flags = 0
            try { $flags = [int]$ace.AceFlags } catch { }
            [void]$aces.Add([pscustomobject]@{
                    Sid         = $ace.SecurityIdentifier.Value
                    Mask        = [int64]$ace.AccessMask
                    Type        = $type
                    InheritOnly = (($flags -band 0x08) -ne 0)
                })
        }
    }
    catch { }
    return $aces
}

function Get-YWSddlAccessForCurrentUser {
    <#
    .SYNOPSIS
        Returns the aggregated allow mask granted to the current token by an SDDL DACL.
    #>
    param([Parameter(Mandatory = $true)][string]$Sddl)
    $sids = Get-YWTokenSids
    $aces = Parse-YWSddlDacl -Sddl $Sddl
    $allow = [int64]0
    $deny  = [int64]0
    foreach ($a in $aces) {
        # (IO) inherit-only ACEs grant nothing on the object itself.
        if ($a.InheritOnly) { continue }
        if (-not $sids.Contains($a.Sid)) { continue }
        $mask = ConvertTo-YWServiceMask -Mask $a.Mask
        if ($a.Type -eq 'Deny') { $deny = $deny -bor $mask }
        else { $allow = $allow -bor $mask }
    }
    return ($allow -band (-bnot $deny))
}

function ConvertTo-YWServiceMask {
    <#
    .SYNOPSIS
        Folds the generic bits of a service access mask into SERVICE_* rights.
    #>
    param([int64]$Mask)
    $m = $Mask
    if ($m -band 0x10000000) { $m = $m -bor 0xF01FF }
    if ($m -band 0x80000000) { $m = $m -bor 0x20019 }
    if ($m -band 0x40000000) { $m = $m -bor 0x20006 }
    if ($m -band 0x20000000) { $m = $m -bor 0x20019 }
    return ($m -band [int64]0xF01FF)
}

function Test-YWMaskHasServiceControl {
    <#
    .SYNOPSIS
        True when a service access mask allows config change / DACL / delete.
    #>
    param([int64]$Mask)
    $danger = [int64]0x0002 -bor 0x40000 -bor 0x80000 -bor 0x10000 -bor 0x10000000
    if (($Mask -band $danger) -ne 0) { return $true }
    # SERVICE_ALL_ACCESS (0xF01FF) implies change config / stop
    if (($Mask -band 0xF01FF) -eq 0xF01FF) { return $true }
    return $false
}

function Test-YWMaskHasFileWrite {
    param([int64]$Mask)
    $write = [int64]0x2 -bor 0x4 -bor 0x10 -bor 0x100 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    return (($Mask -band $write) -ne 0)
}

# ---------------------------------------------------------------------------
# Region: native helpers (named pipes, process handle probes)
# ---------------------------------------------------------------------------

function Initialize-YWNative {
    if ('YawpecNative' -as [type]) { return }

    $code = @'
using System;
using System.Runtime.InteropServices;

public static class YawpecNative
{
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetSecurityInfo(IntPtr handle, int ObjectType, uint SecurityInfo,
        out IntPtr ppsidOwner, out IntPtr ppsidGroup, out IntPtr ppDacl, out IntPtr ppSacl,
        out IntPtr ppSecurityDescriptor);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr sd,
        uint revision, uint securityInformation, out IntPtr stringSecurityDescriptor, out uint stringSecurityDescriptorLen);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public static string GetPipeSddl(string pipeName)
    {
        IntPtr h = CreateFileW(@"\\.\pipe\" + pipeName, 0x00020000 /*READ_CONTROL*/, 0x7,
            IntPtr.Zero, 3 /*OPEN_EXISTING*/, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) { return null; }
        try
        {
            IntPtr owner, group, dacl, sacl, sd;
            uint rc = GetSecurityInfo(h, 6 /*SE_KERNEL_OBJECT*/, 4 /*DACL*/, out owner, out group,
                out dacl, out sacl, out sd);
            if (rc != 0 || sd == IntPtr.Zero) { return null; }
            try
            {
                IntPtr str;
                uint len;
                if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 4, out str, out len)) { return null; }
                try { return Marshal.PtrToStringUni(str); }
                finally { LocalFree(str); }
            }
            finally { LocalFree(sd); }
        }
        finally { CloseHandle(h); }
    }

    public static bool CanOpenProcessWithDupHandle(int pid)
    {
        // PROCESS_DUP_HANDLE (0x40) | PROCESS_QUERY_LIMITED_INFORMATION (0x1000)
        IntPtr h = OpenProcess(0x1040, false, pid);
        if (h == IntPtr.Zero) { return false; }
        CloseHandle(h);
        return true;
    }

    public static bool CanOpenProcessQuery(int pid)
    {
        IntPtr h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) { return false; }
        CloseHandle(h);
        return true;
    }
}
'@
    try { Add-Type -TypeDefinition $code -ErrorAction Stop } catch { }
}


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
