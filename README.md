# Yawpec — Yet Another Windows PrivEsc Checker

`Yawpec.ps1` is a **single-file, read-only** Windows local privilege escalation
enumeration script for penetration tests and CTFs (OSCP / OSEP style labs).

It walks through the Windows LPE checklist the way [HackTricks](https://book.hacktricks.xyz/windows-hardening/windows-local-privilege-escalation)
and *PayloadsAllTheThings* describe it, and reports the findings grouped by
status so you can decide what to attack — **without ever exploiting, elevating,
or changing configuration**.

```text
============================================================================================
  Yawpec v1.0.0  -  Yet Another Windows PrivEsc Checker
  Selected checks: 2
  Host: ROBUST   User: WORKGROUP\jeff   2026-12-03 02:56:27
  Read-only enumeration. No exploitation, no elevation, no configuration changes.
============================================================================================
```

---

## Contents

- [Safety statement](#safety-statement)
- [Quick start](#quick-start)
- [Command-line reference](#command-line-reference)
- [Report formats](#report-formats)
- [Check catalog](#check-catalog)
- [Reading the output](#reading-the-output)
- [Repository layout and building](#repository-layout-and-building)
- [Smoke test](#smoke-test)
- [Limitations](#limitations)
- [License](#license)

---

## Safety statement

Yawpec is designed to be **OSCP-safe**:

| | |
|---|---|
| **Reads** | registry (`Get-ItemProperty`, `Get-Acl`), files and file ACLs, WMI/CIM, `whoami`, `net`, `schtasks`, `sc`, `netsh`, `Get-Process`, security policy files, DPAPI blob *metadata* |
| **Never does** | run exploits, spawn shells, change ACLs, write to system locations, install services/drivers, start/stop services, create or modify scheduled tasks, dump credentials, connect to other hosts |
| **Side effects** | only the report file you ask for with `-o`, nothing else |
| **Network** | no outbound connections; all network checks are local reads (interfaces, routes, ARP cache, firewall rules, listening sockets) |

Every collector is wrapped in try/catch: when a data source is unreadable
(non-elevated token, WMI blocked, SCM denied) the check reports what it could
not read instead of failing the run. The tool never needs elevation to work —
elevated gives it more data, not more capability.

---

## Quick start

Copy `Yawpec.ps1` to the target (RDP share, `certutil`, `Invoke-WebRequest`,
`scp` — whatever your lab allows) and run it.

**One-liner, every check, console output:**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Yawpec.ps1
```

**HTML report for your notes:**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Yawpec.ps1 -f HTML -o C:\Temp\yawpec.html
```

**Dot-sourced session (run checks one at a time):**

```powershell
. .\Yawpec.ps1
Invoke-AllChecks                       # same as the one-liner
Invoke-PrivescCheck                    # alias, if you are used to PrivescCheck
Get-YWUnquotedServicePaths             # one check on its own
Get-YWModifiableServices -f HTML -o .\services.html
Get-YWContext -f JSON                  # structured output on stdout
```

**Structured output on stdout (no file written):**

```powershell
.\Yawpec.ps1 -f JSON  > report.json
.\Yawpec.ps1 -f CSV   | ConvertFrom-Csv | Where-Object Status -eq 'Potentially Vulnerable'
```

**Only what you care about:**

```powershell
.\Yawpec.ps1 -Categories 'Services','Windows Credentials' -f JSON -o creds.json
.\Yawpec.ps1 -Check Get-YWUnquotedServicePaths,Get-YWModifiableServices
.\Yawpec.ps1 -Exclude 'Network' -Extended -f HTML -o full.html
.\Yawpec.ps1 -ListChecks
```

Requirements: Windows PowerShell 5.1 or PowerShell 7+, no modules, no admin
rights, no internet access. `-f`/`-o` are short for `-Format`/`-Output`.

---

## Command-line reference

### Top-level parameters

| Parameter | Alias | Description |
|---|---|---|
| `-Check <list>` | | Checks to run: exact function name, substring (`Unquoted`), or a category name. Comma-separated (`-Check A,B,C`); from a dot-sourced session an array works too. Without `-Check` the whole catalog runs. |
| `-Format <name>` | `-f` | `Console` (default), `TXT`, `HTML`, `JSON`, `CSV`. With `-Output` it picks the file format; without `-Output` a non-console format is rendered on stdout, so `-f JSON | Out-File r.json` works. |
| `-Output <path>` | `-o` | Write one report for the whole run to this file instead of streaming. Relative paths resolve against the current directory. |
| `-Categories <list>` | | Restrict the run to these categories. Also applies to an explicit `-Check` selection. |
| `-Exclude <list>` | | Skip these check names and/or categories. Also applies to an explicit `-Check` selection (prints `Skipping <name> (-Exclude).`). |
| `-Extended` | | Enable the slower, wider scans (deep registry sweeps, extra file searches). |
| `-Quiet` | | Suppress per-finding console output; keep the summary/report. |
| `-ListChecks` | | Print the catalog: number, category, name and one-line description of every check. |
| `-Help` | `-h` | Usage summary. |

### Individual checks

Every check is a normal advanced function, so it accepts the reporting
parameters directly:

| Parameter | Description |
|---|---|
| `-f` / `-Format` | `Console`, `TXT`, `HTML`, `JSON`, `CSV`; non-console formats print to stdout when no `-o` is given |
| `-o` / `-Output` | Report file for that check's findings |
| `-Extended` | Same meaning as at top level |
| `-Quiet` | No per-finding console output |

```powershell
Get-YWContext -Format CSV -Output .\context.csv
Get-YWPotatoVectors -f JSON -o .\potato.json
```

`Invoke-AllChecks` accepts `-Format`, `-Output`, `-Extended`, `-Quiet`,
`-Categories`, `-Exclude`, `-ListChecks`; `Invoke-PrivescCheck` is an alias.

### Useful helpers exposed for interactive use

| Helper | Purpose |
|---|---|
| `New-YWResult` | Build a finding object with the standard schema |
| `Get-YWRegistryAccess` / `Test-YWPathWritable` | ACL helpers used by the checks |
| `Test-YWIsAdmin` / `Test-YWIsCurrentUserPrincipal` | Token helpers (the second matches bare user, `DOMAIN\user`, SID or RID suffix and excludes SYSTEM/service accounts) |
| `Get-YWSelectedChecks` | Resolve a category/exclude selection into catalog entries |
| `Show-YWSummary` | Re-print the status/severity summary for a result set |

---

## Report formats

All formats carry the same ten fields per finding:

| Field | Meaning |
|---|---|
| `Timestamp` | When the finding was produced |
| `Host` / `User` | Computer name and `DOMAIN\user` |
| `Category` | Catalog category (see below) |
| `Check` | Collector function name, so you can re-run just that one |
| `Target` | The object the finding is about (path, service, registry key, task…) |
| `Status` | `Vulnerable`, `Potentially Vulnerable`, `Unknown`, `Info`, `Secure` |
| `Severity` | `Critical`, `High`, `Medium`, `Low`, `Info` — impact if the lead is real |
| `Detail` | What was observed, and what to do with it |
| `Extra` | Optional context: ACL entries, command lines, version numbers… |

**HTML** — self-contained dark theme, summary cards, colour-coded status
badges, collapsible detail; easy to attach to a report.

**JSON** — array of flat objects (`ConvertFrom-Json` friendly):

```json
[
  {
    "Timestamp": "2026-12-03 02:56:27",
    "Host": "ROBUST",
    "User": "WORKGROUP\\jeff",
    "Category": "Services",
    "Check": "Get-YWModifiableServices",
    "Target": "C:\\Program Files\\Vendor\\svc.exe",
    "Status": "Potentially Vulnerable",
    "Severity": "Medium",
    "Detail": "Service binary is writable by the current user (Modify).",
    "Extra": "NT AUTHORITY\\Users:Modify"
  }
]
```

**CSV** — the same fields, quoted, for spreadsheets and `diff`-ing two runs.

**TXT** — plain text with a banner, per-finding blocks and a summary, suited to
pasting into notes or a terminal log.

---

## Check catalog

`-ListChecks` prints the authoritative list; the catalog holds **110 checks in 13 categories**.

| # | Category | Checks |
|---:|---|---:|
| 1 | Context | 3 |
| 2 | System Info | 9 |
| 3 | Security Controls | 12 |
| 4 | WSUS | 2 |
| 5 | Users & Groups | 7 |
| 6 | Running Processes | 5 |
| 7 | Services | 8 |
| 8 | Scheduled Tasks | 5 |
| 9 | Applications | 4 |
| 10 | PATH / DLL | 5 |
| 11 | Network | 8 |
| 12 | Windows Credentials | 29 |
| 13 | Misc Escalation | 13 |

Each category is listed below with every check it contains. Category names are
usable anywhere a check name is: `-Categories 'Windows Credentials'`,
`-Exclude Services`, `-Check Network`.

### 1. Context (3 checks)

| Check | What it looks for |
|---|---|
| `Get-YWContext` | Current user, groups, integrity level and elevation state |
| `Get-YWTokenPrivileges` | Assigned token privileges and their escalation impact |
| `Get-YWIntegrityLevels` | Mandatory integrity level and elevation state of the token |

### 2. System Info (9 checks)

| Check | What it looks for |
|---|---|
| `Get-YWSystemInfo` | OS build, hardware and computer role |
| `Get-YWPatchInfo` | Installed hotfixes / patch level |
| `Get-YWExploitSuggestions` | Kernel exploit leads for the detected build (unverified) |
| `Get-YWEnvironment` | Environment variables that leak credentials or paths |
| `Get-YWDrives` | Volumes, filesystems and free space |
| `Get-YWPowerShellHistory` | PSReadline ConsoleHost_history.txt |
| `Get-YWPowerShellTranscripts` | PowerShell transcription logs |
| `Get-YWPowerShellLogging` | PowerShell script block / module logging policy |
| `Get-YWInternetSettings` | WinINET proxy and auto-configuration settings |

### 3. Security Controls (12 checks)

| Check | What it looks for |
|---|---|
| `Get-YWDefenderStatus` | Defender / AV state and exclusions |
| `Get-YWAppLockerPolicy` | AppLocker rules and enforcement |
| `Get-YWUacConfiguration` | UAC policy knobs |
| `Get-YWAuditPolicy` | Audit policy (detection surface) |
| `Get-YWWefConfiguration` | Windows Event Forwarding subscriptions |
| `Get-YWLapsConfiguration` | LAPS presence and readability |
| `Get-YWWdigest` | WDigest UseLogonCredential |
| `Get-YWLsaProtection` | RunAsPPL / LSA protection |
| `Get-YWCredentialGuard` | Credential Guard / Device Guard state |
| `Get-YWCachedLogonsCount` | Cached domain logon credential count |
| `Get-YWAlwaysInstallElevated` | AlwaysInstallElevated MSI policy |
| `Get-YWSysmonAndEdr` | Sysmon driver/configuration and AMSI providers |

### 4. WSUS (2 checks)

| Check | What it looks for |
|---|---|
| `Get-YWWSUSConfiguration` | WSUS server and policy (HTTP update hijack lead) |
| `Get-YWWSUSLocalIndicators` | Local WSUS artefacts and update caches |

### 5. Users & Groups (7 checks)

| Check | What it looks for |
|---|---|
| `Get-YWLocalUsers` | Local accounts, flags and last logon |
| `Get-YWLocalGroups` | Local groups and membership |
| `Get-YWPrivilegedGroupMembership` | Membership of privileged groups |
| `Get-YWLoggedOnUsers` | Interactive / RDP / network sessions |
| `Get-YWHomeFolders` | Other users home directories readable |
| `Get-YWPasswordPolicy` | Local password and lockout policy |
| `Get-YWClipboard` | Clipboard contents of the current session |

### 6. Running Processes (5 checks)

| Check | What it looks for |
|---|---|
| `Get-YWRunningProcesses` | Process inventory with owners |
| `Get-YWModifiableProcessBinaries` | Running binaries in writable locations |
| `Get-YWInsecureGuiApplications` | GUI apps running at higher integrity |
| `Get-YWProcessCommandLineSecrets` | Command lines with credentials |
| `Get-YWAccessibleSystemProcesses` | Privileged processes reachable with our rights |

### 7. Services (8 checks)

| Check | What it looks for |
|---|---|
| `Get-YWModifiableServices` | Service binaries/ACLs writable by this user |
| `Get-YWUnquotedServicePaths` | Unquoted service paths with writable prefixes |
| `Get-YWServicePermissions` | Service security descriptors granting control |
| `Get-YWServiceRegistryPermissions` | Service registry key ACLs |
| `Get-YWServiceRecoveryActions` | Recovery actions pointing at replaceable binaries |
| `Get-YWServiceDllHijacking` | Svchost ServiceDll paths that can be hijacked |
| `Get-YWThirdPartyServiceVectors` | Known third-party service escalation vectors |
| `Get-YWDriverInventory` | Kernel drivers and their paths |

### 8. Scheduled Tasks (5 checks)

| Check | What it looks for |
|---|---|
| `Get-YWScheduledTasks` | Tasks with writable binaries/arguments or privileged context |
| `Get-YWModifiableRegistryAutoruns` | Autorun registry keys writable by this user |
| `Get-YWStartupFolders` | Startup folders writable by this user |
| `Get-YWLogonScripts` | Logon scripts, UserInit and IFEO hijack leads |
| `Get-YWTaskScriptTargets` | Tasks running scripts from writable locations |

### 9. Applications (4 checks)

| Check | What it looks for |
|---|---|
| `Get-YWInstalledApplications` | Installed software inventory |
| `Get-YWVulnerableApplicationVersions` | Known-vulnerable application versions |
| `Get-YWWritableApplicationDirectories` | Application directories writable by this user |
| `Get-YWNodeModulesPath` | Node.js module resolution hijack leads |

### 10. PATH / DLL (5 checks)

| Check | What it looks for |
|---|---|
| `Get-YWPathWritableDirectories` | Writable directories in PATH and app trees |
| `Get-YWComHijacking` | COM hijacking via user-hive CLSID keys |
| `Get-YWAppInitDlls` | AppInit_DLLs entries and their ACLs |
| `Get-YWImageFileExecutionOptions` | IFEO debugger and VerifierDlls hijack leads |
| `Get-YWTapiProviders` | Telephony (tapsrv) provider DLLs |

### 11. Network (8 checks)

| Check | What it looks for |
|---|---|
| `Get-YWNetworkShares` | SMB shares and permissions |
| `Get-YWNetworkInterfaces` | Interfaces, gateways and DNS |
| `Get-YWListeningPorts` | Listening TCP/UDP ports and owners |
| `Get-YWRoutingTable` | Routing table |
| `Get-YWArpTable` | ARP neighbours |
| `Get-YWHostsFile` | Hosts file entries |
| `Get-YWFirewallRules` | Firewall profile state and rules |
| `Get-YWWslConfiguration` | WSL distribution and filesystem access |

### 12. Windows Credentials (29 checks)

| Check | What it looks for |
|---|---|
| `Get-YWWinlogonCredentials` | Autologon credentials |
| `Get-YWUnattendedInstallFiles` | Unattend/Sysprep files with credentials |
| `Get-YWSamSystemBackups` | SAM/SYSTEM/SECURITY hive copies |
| `Get-YWPuttySessions` | PuTTY saved sessions |
| `Get-YWPuttyHostKeys` | PuTTY cached host keys |
| `Get-YWSSHKeys` | SSH private keys and authorized_keys |
| `Get-YWCloudCredentials` | Cloud CLI credential files and env vars |
| `Get-YWMcAfeeSiteList` | McAfee Agent SiteList.xml |
| `Get-YWCachedGppPasswords` | Group Policy Preferences cpassword |
| `Get-YWIisConfiguration` | IIS config files and web root writability |
| `Get-YWOpenVpnConfig` | OpenVPN profiles and keys |
| `Get-YWPasswordFiles` | Files named like credential stores |
| `Get-YWRecycleBin` | Readable recycle bin contents |
| `Get-YWRegistrySecrets` | Registry values that look like credentials |
| `Get-YWBrowserCredentialStores` | Browser login/cookie databases |
| `Get-YWStickyNotes` | Sticky Notes database |
| `Get-YWRecentlyRunCommands` | RunMRU and typed paths |
| `Get-YWSavedRdpConnections` | Saved RDP targets and .rdp files |
| `Get-YWPowerShellCredentialFiles` | Scripts holding PSCredential objects |
| `Get-YWAppCmdConfiguration` | appcmd / IIS administration artifacts |
| `Get-YWSccmScClient` | SCCM client artifacts and logs |
| `Get-YWWifiProfiles` | Wi-Fi PSK recovery via netsh |
| `Get-YWDPAPIArtifacts` | DPAPI master keys and blobs |
| `Get-YWCredentialManager` | Credential Manager entries |
| `Get-YWLogFileSecrets` | Log files with credential strings |
| `Get-YWConfigFileSecrets` | Config files with credential strings |
| `Get-YWFileZillaCredentials` | FileZilla stored credentials |
| `Get-YWSspProviders` | Security Support Providers loaded by lsass |
| `Get-YWAlternateDataStreams` | Alternate data streams in drop folders |

`Get-YWStickyNotes` is the Sticky Notes item of the HackTricks checklist: it
locates `plum.sqlite` / `plum.sqlite-wal` under
`%LOCALAPPDATA%\Packages\Microsoft.MicrosoftStickyNotes_*\LocalState\` in every
reachable profile and reports the ones this user can read — the database behind
Sticky Notes, where users routinely park passwords. Content is never dumped; the
check reports path, size and readability only.

### 13. Misc Escalation (13 checks)

| Check | What it looks for |
|---|---|
| `Get-YWNamedPipes` | Writable named pipes and privileged pipe endpoints |
| `Get-YWLeakedHandlers` | Privileged processes with duplicate-handle access |
| `Get-YWUacBypassArtifacts` | Auto-elevation hijack keys and UAC state |
| `Get-YWPotatoVectors` | Impersonation privileges, spooler and Point and Print |
| `Get-YWKrbRelayUpIndicators` | KrbRelayUp preconditions on domain-joined hosts |
| `Get-YWVeeamIndicators` | Veeam Backup components and directories |
| `Get-YWModifiableRegistryKeys` | Sensitive HKLM keys writable by this user |
| `Get-YWWritableSystemDirectories` | Writable system and Program Files directories |
| `Get-YWPathEnvironmentHijack` | PATH entries writable or creatable by this user |
| `Get-YWRdpConfiguration` | RDP listener configuration and sessions |
| `Get-YWWdacPolicy` | WDAC / code integrity policies |
| `Get-YWRemoteManagementSurfaces` | WinRM, SSH and remote management surfaces |
| `Get-YWDriverSignatureEnforcement` | Test signing, integrity checks and HVCI state |

Checks are read-only by construction; the few that inspect potentially sensitive
files only test **existence and ACLs**, they do not dump content (large or
sensitive files are read up to a bounded header and only patterns are reported).

---

## Reading the output

```text
  ------------------------------------------------------------
   Vulnerable                     0
   Potentially Vulnerable        27
   Unknown                        7
   Info                         273
   Secure                        39
   Total                        346
  ------------------------------------------------------------
  Highest impact leads:
   - [Medium/Potentially Vulnerable] Get-YWBrowserCredentialStores :: ...\Login Data
   - [Medium/Potentially Vulnerable] Get-YWWritableApplicationDirectories :: C:\Web\vendor
```

- **Potentially Vulnerable** — a real lead that needs a human decision
  (e.g. writable service binary, credential store reachable, unquoted path with
  writable prefix).
- **Unknown** — the check could not read its data source (WMI/SCM denied,
  directory unreadable). Not a finding; it tells you to re-run elevated or by
  hand.
- **Info** — context that is expected for this account/host, or a hardened
  state worth recording.
- **Secure** — positive confirmation of a mitigation (Defender on, LAPS
  configured, WDigest disabled…).
- **Vulnerable** — reserved for unambiguous, no-prerequisite escalation paths;
  on hardened lab hosts it is usually 0.

On a stock non-elevated Windows 10/11 host expect a full run to take a couple of
minutes and to produce a few hundred findings, most of them `Info`.

---

## Repository layout and building

`Yawpec.ps1` is generated from ordered fragments so it stays editable by
section, yet ships as **one file you can drop anywhere**.

```text
Yawpec.ps1          generated single-file script (do not edit by hand)
build.py            concatenates parts/ into Yawpec.ps1 and validates the result
parts/
  01-framework.ps1               result objects, ACL helpers, banner, summary
  02-system-security.ps1         Context, System Info, Security Controls, WSUS
  03-users-processes-services.ps1 Users & Groups, Processes, Services, Tasks
  04-apps-network.ps1            Applications, PATH/DLL, Network
  05-credentials.ps1             Windows Credentials
  06-misc-kernel.ps1             Misc Escalation
  06b-extra-checks.ps1           IntegrityLevels, AppInit, IFEO, SSP, TAPI,
                                 Sysmon/EDR, ADS, task scripts, driver signing
  07-report-cli.ps1              catalog, report exporters, CLI, usage
tests/SmokeTest.ps1  end-to-end self-test of the CLI surface
tests/FormatTest.ps1 verifies stdout/file rendering for every report format
```

Build and verify:

```bash
python3 build.py                     # rewrites Yawpec.ps1
python3 build.py --check             # fails if parts and Yawpec.ps1 disagree
```

`build.py` asserts the eight parts are present, that every catalog entry maps to
a defined function with no duplicates, and that the parts stay pure ASCII. The
generated file is written as UTF-8 **with BOM** and CRLF line endings, which is
what `powershell.exe` (5.1) needs no matter how the file was transferred.

---

## Smoke test

Two scripts, both designed to be copied to a lab box and run there.

`tests/SmokeTest.ps1` exercises the whole CLI surface on the host it runs on and
prints `PASS`/`FAIL` per check (`-ListChecks`, `-Categories`/`-Exclude`
filtering, each report format, dot-source compatibility, stderr silence, and a
group of registry/ACL collectors that must never throw). Exit code 0 means
everything passed.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\SmokeTest.ps1

MARK PASS listchecks :: 222 lines, last: 110 checks in 13 categories.
MARK PASS format-HTML :: 13873 bytes
MARK PASS dot-source :: DOTSRC functions=137 admin=False self=True system=False
SMOKE-TEST: all checks passed.
```

`tests/FormatTest.ps1` checks the rendering paths: `-f JSON/CSV/HTML/TXT`
without `-o` must emit a clean, parseable report on stdout, `-o` must still
write a file, and an individual check must honour `-f JSON` when dot-sourced.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\FormatTest.ps1

MARK PASS stdout-JSON :: len=6229 objects=11
MARK PASS stdout-CSV  :: lines=12 header="Timestamp","Host","User",...
FORMAT-TEST: all checks passed.
```

Both accept `-ScriptPath` if the script under test lives elsewhere.

---

## Limitations

- Non-elevated runs cannot read the security event log, service ACLs, other
  users' processes, or `System32\Tasks` definitions; those checks fall back to
  registry/`schtasks` data and say so.
- `Unknown` is a data-access problem, not a vulnerability. Re-run elevated or
  inspect the named object manually.
- Findings are **leads**, not exploits: Yawpec deliberately does not verify
  exploitability, so a `Potentially Vulnerable` entry still needs manual
  confirmation before it goes in a report.
- Windows-only, PowerShell 5.1+; Windows 7/2008 R2 and newer are supported
  targets. Constrained Language Mode limits some checks (they report `Unknown`).

## License

MIT — see [LICENSE](LICENSE).

Yawpec is built for authorised testing only. Use it exclusively on systems you
own or have explicit written permission to assess.
