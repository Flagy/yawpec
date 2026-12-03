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

`-ListChecks` prints the authoritative list. 110 checks in 13 categories:

| Category | Checks | What it covers |
|---|---:|---|
| Context | 3 | whoami, token privileges, integrity level / elevation |
| System Info | 9 | OS build and patch level, kernel exploit leads, environment secrets, drives, PowerShell history/transcripts/logging, WinINET proxy |
| Security Controls | 12 | Defender, AppLocker, UAC, audit policy, WEF, LAPS, WDigest, LSA protection, Credential Guard, cached logons, AlwaysInstallElevated, Sysmon/EDR |
| WSUS | 2 | WSUS server config and local update policy indicators |
| Users & Groups | 7 | local users/groups, privileged group membership, logged-on users, home folder ACLs, password policy, clipboard |
| Running Processes | 5 | process inventory, writable binaries, insecure GUI apps, command-line secrets, accessible system processes |
| Services | 8 | unquoted paths, modifiable binaries, service permissions, registry permissions, recovery actions, ServiceDll hijacking, third-party vectors, driver inventory |
| Scheduled Tasks | 5 | task review, modifiable registry autoruns, startup folders, logon scripts, tasks running scripts from writable paths |
| Applications | 4 | installed apps, vulnerable versions, writable application directories, node_modules in PATH |
| PATH / DLL | 5 | writable PATH directories, COM hijacking, AppInit_DLLs, Image File Execution Options, TAPI providers |
| Network | 8 | shares, interfaces, listening ports, routes, ARP, hosts file, firewall rules, WSL |
| Windows Credentials | 29 | Winlogon/autologon, unattend and sysprep files, SAM/SYSTEM backups, PuTTY sessions and host keys, SSH keys, cloud CLI credentials, McAfee SiteList, cached GPP passwords, IIS config, OpenVPN, password files, recycle bin, registry secrets, browser stores, StickyNotes, recent commands, RDP connections, PowerShell credential files, appcmd, SCCM, WiFi profiles, DPAPI artifacts, Credential Manager, log/config file secrets, FileZilla, SSP providers |
| Misc Escalation | 13 | integrity levels, alternate data streams, named pipes, leaked handles, UAC bypass artifacts, Potato vectors, KrbRelayUp indicators, Veeam, modifiable registry keys, writable system directories, PATH environment hijack, RDP configuration, WDAC policy, remote management surfaces, driver signature enforcement |

Checks are read-only by construction; the few that inspect potentially
sensitive files only test **existence and ACLs**, they do not dump content
(large or sensitive files are read up to a bounded header and only patterns are
reported).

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
