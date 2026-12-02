# Host DFIR Report: Investigation Package Comparison, corp-db01-an

**Report ID:** IR-2026-0910-01-DFIR
**Analyst:** Anna Bamsey
**Date written:** Sep 11, 2026
**Status:** Final

**Host:** CORP-DB01-AN, Windows 11 Pro 10.0.26200 build 26200, Hyper-V virtual machine, timezone UTC
**Packages compared:** 2
**Companion to:** IR-2026-0910-01, MySQL Ransom / Data-Destruction on corp-db01-an

---

## 1. Baseline determination

| Package | Collection time (UTC) | Collection GUID | Role |
|---|---|---|---|
| `pre_breach.zip` | 2026-09-10T00:36:53Z | `50e24b00-b731-4c9b-954e-28eb1f72500c` | **Baseline** |
| `post_breach.zip` | 2026-09-11T13:58:03Z | `e6da22be-8da9-4cb1-bc44-89a0ad7b88e8` | Comparison |

Basis: the `Current Time` column of each package's `Forensics Collection Summary.csv`, which records the execution time of every collection command. The two collections are 37 hours 21 minutes apart. Filenames match the internal metadata, and the `System Boot Time` in `System Information` corroborates the order (baseline booted on 2026-09-09 21:55:35; comparison booted on 2026-09-11 13:52:01).

### Baseline caveat, material to every conclusion below

The baseline is **not a pristine capture**. The host's Security event log inside the baseline package records the deliberate hardening reversal as having already completed before collection:

- `4720` account created, `Administrator`, by `Sakhia`, 2026-09-10 00:11:43
- `4728`/`4732` five group membership additions (`Users`, `Administrators`, `Remote Desktop Users`), all by `Sakhia`, 00:11:43 to 00:30:15
- `4719` audit policy changed, twelve occurrences

The MySQL `'root'@'%'` account was created at 00:33:09, four minutes before collection. The baseline therefore captures the **already weakened** state, not a clean one.

Consequence: comparison alone cannot separate configuration changes made by the operator from changes made by an intruder, because the operator's changes are baked into the baseline. Attribution for those five group changes rests on the `SubjectUserName` field in the baseline Security log, which names `Sakhia` (my own operator account) in every case.

### Confounders in the comparison package

Three conditions inflate the delta and account for nearly all volatile differences:

1. **Reboot.** The host booted at 13:52:01 UTC, six minutes before collection. Processes, network connections and DNS cache are post reboot state.
2. **No interactive session.** `QueryUser.txt` returns "No User exists for *" in the comparison package versus an active `rdp-tcp#0` session for `sakhia` in the baseline.
3. **MDE isolation active.** Confirmed by the `IsolationSession` service and by Windows Filtering Platform entries in the comparison package.

---

## 2. Summary verdict

**Compromise indicators on the host: NO. Confidence: high.**

Across every persistence, execution, account, and configuration artifact in the packages, there is not a single addition attributable to an unknown actor. No new accounts, no new services other than Defender's own isolation service, no new scheduled tasks, no new autorun entries, no new process images, no unexplained binaries, and no trace of any incident IOC in either package.

---

## 3. Notable deltas

| Category | Item | Change | Assessment | Evidence |
|---|---|---|---|---|
| Local users and groups | Membership of Administrators, Guests, Users, Remote Desktop Users | UNCHANGED | Benign. Byte-identical between packages. | `Users and Groups/LocalGroups.txt`, diff empty |
| Local users and groups | `Administrator` created, five group additions | Present in **baseline** | Benign, operator action. `SubjectUserName` is `Sakhia` on every event. | baseline `Security.evtx` IDs 4720, 4728, 4732, 00:11:43 to 00:30:15 |
| Services | `IsolationSession` | ADDED | Benign, expected. Microsoft Defender device isolation service. Corroborates containment was active. | `Services/Services.csv` |
| Services | 22 per user services suffixed `_c7892` | REMOVED | Benign. Per-session user services are available only while a user session is active. No session at post collection. | `Services/Services.csv` |
| Scheduled tasks | None added | ADDED: 0 | Benign. | `Scheduled Tasks/ScheduledTasks.csv` |
| Scheduled tasks | `SetupCleanupTask`, `StartOobeAppsScan_OobeAppReady` | REMOVED | Benign. One-time OOBE tasks that self-delete after running. | `Scheduled Tasks/ScheduledTasks.csv` |
| Autoruns, Run/RunOnce | No new values | ADDED: 0 | Benign. Only `SecurityHealth`, `aux`, `midi` remain in both. | `Autoruns/Autoruns.txt` |
| Autoruns, Run/RunOnce | `OneDrive`, `MicrosoftEdgeAutoLaunch` | REMOVED | Benign. Values live in a per-user hive that was not loaded at post-collection. | `Autoruns/Autoruns.txt`, `HKEY_USERS\...-500\...\Run` |
| Autoruns, WFP filters | 15 filter objects naming 168.63.129.16 on ports 80, 8080, 32526, plus "MDE isolation block all using callouts" | ADDED | Benign, expected. Defender isolation firewall policy. 168.63.129.16 is the Azure platform host. | `Autoruns/Autoruns.txt`, REG_BINARY GUID entries |
| Autoruns, BAM/DAM | Execution records for `MySQLWorkbench.exe`, `mmc.exe`, `powershell.exe`, `cmd.exe`, `explorer.exe` | ADDED | Benign, operator activity. All signed OS or MySQL binaries in standard paths. | `Autoruns/Autoruns.txt`, `\Device\HarddiskVolume4\...` REG_BINARY entries |
| Installed programs | None | UNCHANGED | Benign. Identical sets. | `Installed Programs/InstalledPrograms.csv` |
| Running processes | No new image names | ADDED: 0 | Benign. 36 removals all explained by reboot and absent user session. `mysqld.exe` still running from its standard path. | `Processes/Processes.csv` |
| Network connections | All external sessions gone except two Defender cloud endpoints | CHANGED | Benign, expected under isolation. No attacker sessions in either package. | `Network Connections/ActiveNetConnections.txt` |
| DNS cache | 10 new Microsoft names, 2 baseline names aged out | CHANGED | Benign. All Microsoft telemetry, update, and identity endpoints. No suspicious domains. | `Network Connections/DnsCache.txt` |
| Prefetch | 56 added entries | ADDED | Benign. Windows Update (`TiWorker`, `UsoClient`, `DismHost`), MSRT (`MRT.EXE`, `WINDOWS-KB890830`), Defender live response (`OpenHandleCollector`, `SenseSampleUploader`), and the collection script's own tools (`xcopy`, `robocopy`, `findstr`, `query`, `quser`, `route`, `auditpol`). | `Prefetch Files/Prefetch/` |
| Temp directories | 17 new files in `Sakhia\Temp`, 16 of them `wct*.tmp` | ADDED | Benign. `wct*.tmp` are Windows certificate and CRL scratch files. `mat-debug-12752.log` is the only named addition, consistent with the new Outlook and WebView2 activity also seen in prefetch. | `Temp Directories/Sakhia_TempDirFiles.txt` |
| Temp directories | `Administrator\Temp`, `WDAGUtilityAccount\Temp` | UNCHANGED | Benign. Both empty in both packages. Notable: the enabled `Administrator` account was never used. | `Temp Directories/` |
| SMB sessions | None in either | UNCHANGED | Benign. No lateral movement surface used. | `SMB Session/Summary.txt` |
| ARP cache | One multicast entry aged out | CHANGED | Benign, routine. | `Network Connections/Arp.txt` |
| Security event log | No `1102` in either package | UNCHANGED | **No log clearing.** One `1100` per package, a normal event log service shutdown at reboot. | both `Security.evtx` |
| Security event log | Zero `4720`, `4728`, `4732`, `4719` in the comparison package | UNCHANGED | Benign. No accounts created, no group changes, no audit policy changes in the post window. | comparison `Security.evtx` |
| Security event log | Eleven `4688` process creations, all 13:52:04 to 13:52:12 | ADDED | Benign. `smss`, `csrss`, `wininit`, `winlogon`, `services`, `lsass`, `autochk`. Boot sequence only. | comparison `Security.evtx` |

---

## 4. Strongest compromise indicators

**None found.**

Rather than list nothing, here is what was specifically hunted for and ruled out, with the artifact that rules it out. This is the useful form of a negative result.

| ATT&CK tactic | Technique checked | Result | Ruling artifact |
|---|---|---|---|
| Persistence | T1547.001 Run keys | Not present. Zero added values. | `Autoruns.txt` |
| Persistence | T1053.005 Scheduled task | Not present. Zero added tasks. | `ScheduledTasks.csv` |
| Persistence | T1543.003 Windows service | Only `IsolationSession`, a Defender component. | `Services.csv` |
| Persistence / Priv esc | T1136.001 Local account creation | Zero `4720` after baseline. | comparison `Security.evtx` |
| Privilege escalation | T1098 Account manipulation | Zero `4732`/`4728` after baseline. Group membership byte identical. | `LocalGroups.txt`, `Security.evtx` |
| Defense evasion | T1070.001 Clear Windows event logs | No `1102` in either package. | both `Security.evtx` |
| Defense evasion | T1562.002 Disable Windows event logging | `4719` events confined to the baseline and attributed to `Sakhia`. | baseline `Security.evtx` |
| Execution | T1059 Command and scripting interpreter | Only boot processes in `4688`. No shells spawned by non-system parents. | comparison `Security.evtx` |
| Command and control | T1071 Application layer protocol | No external connections except two Defender cloud endpoints. No suspicious DNS. | `ActiveNetConnections.txt`, `DnsCache.txt` |
| Impact | T1486 / T1485 file encryption or destruction | No new or renamed executables, no ransom note files, no unusual file activity in any collected directory. | `Temp Directories/`, prefetch |

### IOC hunt

Every incident indicator was grepped case-insensitively across all text artifacts of both packages.

| Indicator | Baseline | Comparison |
|---|---|---|
| `45.8.17.120` | 0 | 0 |
| `77.90.185.30` | 0 | 0 |
| `94.26.68.55` | 0 | 0 |
| `RECOVER_YOUR_DATA` | 0 | 0 |
| `mysqldump` | 0 | 0 |
| `mat_server` | 0 | 0 |
| `an_corp.sql` | 0 | 0 |
| `bc1qvc7cf6y9ydaum3a49s6gxudz5ztursqn2wr37r` | 0 | 0 |

Zero hits in both. The absence in the comparison package is the finding. The absence in the baseline is the control that shows the search works against a package of the same structure.

---

## 5. Probable incident type

**From these packages alone: no host compromise occurred.**

The packages do not support a host intrusion of any class. They are silent on whether anything happened at the application layer because an MDE investigation package does not collect application data directories, and `mysqld.exe` is present and running at its standard path in both cases.

What the packages do positively establish, and this is the useful conclusion:

- The host was deliberately configured into a vulnerable state before the baseline, by `Sakhia`, with a full audit trail.
- An externally reachable database service was running throughout.
- Containment was applied and was effective, evidenced by the isolation service and the filtering platform rules.
- Whatever occurred between the two captures left **no operating system footprint whatsoever**.

That combination is the signature of a service-layer compromise that remained within the service. If activity did occur, it occurred within authenticated `mysqld.exe` sessions and never reached the OS, which is exactly the scenario in which a host-focused forensic package returns a clean result while real impact has occurred elsewhere. This comparison should not be read as "nothing happened." It should be read as "nothing happened *to the operating system*," and the question of what happened to the data is outside what these artifacts can answer.

---

## 6. Gaps

**1. The Security event logs do not overlap, and the window of interest falls in the hole.**

| Package | `Security.evtx` coverage (UTC) |
|---|---|
| Baseline | 2026-09-08 15:12:49 to 2026-09-10 00:36:58 |
| Comparison | 2026-09-10 18:46:13 to 2026-09-11 13:58:08 |

There is an **18-hour, 9-minute gap** from 00:36:58 to 18:46:13 on 10 September that is covered by neither log. The comparison collection requested events from 2026-09-04 onward, so the earlier records were no longer in the live log at the time of collection. The comparison log holds 21,676 records dominated by object access auditing (8,017 `4663`, 5,492 `4660`, 2,445 `4670`), which is enough churn to roll a log of this size quickly.

This is the single most significant limitation. Any Windows security event generated during the window of interest is unrecoverable from these packages. Collecting the second package sooner, and before the reboot, would have preserved it.

**2. `Security.txt` is zero bytes in both packages.** This is a collection artifact, not evidence of tampering. The `.evtx` files parsed normally. Worth stating explicitly so nobody reads the empty text file as log destruction.

**3. No pre-weakening baseline exists, and the exercise design is why.** The earliest package already contains the vulnerable configuration. This is not a collection error. Phase 5 of the lab checklist places the investigation package capture after the `Administrator` account, the blank password `Guest` account, the `secpol.msc` changes, and the `'root'@'%'` credential, and only before the firewall disable and the NSG weakening. The baseline was taken exactly where the procedure puts it. The consequence is that host configuration changes made by the operator cannot be separated from intruder changes by diff, and attribution falls back to the `SubjectUserName` field in the Security log. Capturing at the start of Phase 5, rather than near its end, would cost nothing and make the comparison decisive rather than suggestive.

**4. Reboot before the comparison capture destroyed volatile state.** Process list, network connections, DNS cache, and the user session in the comparison package describe a machine six minutes into a fresh boot, not the machine as it was during the window of interest.

**5. Application layer artifacts are out of scope for this package type.** The MySQL data directory and `mysql_general.log` are not collected. Any conclusion about database activity has to come from the audit log pipeline, not from these packages.

**6. No memory image and no browser or credential artifacts.** Neither category is collected by the standard package, so credential access and in-memory-only execution cannot be assessed from this evidence.

**7. `WdSupportLogs/MPSupportFiles.cab` not expanded** in either package. It contains Defender support and scan history details. Worth opening if a scan result or detection history needs to be established.

---

*Analysis performed on the two supplied MDE investigation packages. All data referenced is synthetic lab data.*
