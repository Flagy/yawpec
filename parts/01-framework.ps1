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
