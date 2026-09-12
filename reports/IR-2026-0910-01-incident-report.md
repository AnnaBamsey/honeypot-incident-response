# Incident Report: MySQL Ransom / Data-Destruction on corp-db01-an

**Report ID:** IR-2026-0910-01
**Analyst:** Anna Bamsey
**Date written:** Sep 11, 2026
**Status:** Draft for review

> **Time-zone note.** Three rendering conventions appear in the source data. Defender Advanced Hunting CSV exports render `TimeGenerated` in Eastern Time (UTC-4). The MDE device timeline export renders in UTC. MySQL `RawData` carries a UTC timestamp inline. **This report is anchored to UTC throughout and converted where needed. ** The host's own system clock is set to UTC (`System Information`, both investigation packages).

---

## 1. Executive Summary

An automated ransomware operation compromised an internet-exposed MySQL 8.0.45 instance on `corp-db01-an` using a weak credential (`'root '' @'%'` with the password `root`) reachable from any source on TCP/3306. Two distinct hosts were involved: `77.90.185.30` validated the credential, and `45.8.17.120` returned four minutes later already holding it and executed the attack. Twenty-three base tables across three databases were read in full using `mysqldump` style statements, ransom notes were planted in every schema, and all tables were dropped. Network flow logs independently confirm **3.96 MB leaving the host** during the 93-second destruction window.

Elapsed time from first successful authentication to complete data destruction was **five minutes fifty-two seconds**; the active destruction window was **84 seconds**. This is a double-extortion event (full-table reads immediately preceding destruction) with a demand of **0.016 BTC**. The Windows operating system was never compromised, confirmed by pre- and post-investigation package comparison. Detection was by **manual log review at 17:17:11 UTC**, not by alerting. The Sentinel analytics rule written for this exact condition was not running: a one-day suppression setting, triggered sixteen hours earlier by an alert on the analyst's own local activity, had stopped it from executing (see 6.3).

---

## 2. Incident Details

| Field | Value |
|---|---|
| Detection date/time | **Sep 10 2026, 17:17:11 UTC** (analyst read of the ransom note via `SELECT * FROM an_corp.RECOVER_YOUR_DATA_info`). Earliest malicious activity observed: **Sep 10, 16:16:06** (blank-password auth sweep). |
| Reporter/detection source | Analyst (Anna Bamsey), manual review of `MySQLAudit_CL`. **No alert or incident was generated**: the detection rule was inside a 24 hour suppression window (see 6.3). |
| Classification, type | Ransomware / data-extortion plus destructive attack (DB drop) |
| Classification, severity | **High** (confirmed full-table reads followed by destruction of all three databases) |
| Affected host | `corp-db01-an` (public 20.65.116.95, private 10.3.0.41), Windows 11 Pro 10.0.26200, East US 2 |
| Affected accounts | MySQL `'root'@'%'`. Windows `administrator` was targeted (one failed RDP logon) but **not** compromised. |
| Affected data stores | MySQL DBs: `an_corp` (business), plus `sakila` and `world` sample DBs. All dropped. |
| Affected service | MySQL 8.0.45, TCP/3306, `bind_address` 0.0.0.0 |

**KQL to populate:**

```kql
// Confirm affected host & account context
let MyDevice = "corp-db01-an";
let WindowStart = datetime(2026-09-10T00:00:00Z);
let WindowEnd   = datetime(2026-09-10T18:14:25Z);
let Conns =
    MySQLAudit_CL
    | where TimeGenerated between (WindowStart .. WindowEnd)
    | extend DeviceName = extract(@"/([^/]+)$", 1, _ResourceId)
    | where DeviceName =~ MyDevice
    | extend Clean = replace_string(RawData, "\t", " ")
    | where Clean has "Connect"
    | extend ConnectionId = extract(@"^\S+\s+(\d+)\s+Connect", 1, Clean)
    | where isnotempty(ConnectionId);
let Failed = toscalar(Conns | where Clean has "Access denied" | summarize make_set(ConnectionId));
Conns
| extend Outcome = case(
    Clean has "Access denied", "LogonFailure",
    set_has_element(Failed, ConnectionId), "Ignore",
    "LogonSuccess")
| where Outcome != "Ignore"
| extend Username = extract(@"Connect\s+'?([\w.\-$]+)'?@", 1, Clean)
| extend Username = iff(isempty(Username), extract(@"user '([^']+)'@", 1, Clean), Username)
| extend RemoteIP = extract(@"@'?([\w.\-:]+)'?", 1, Clean)
| summarize Attempts = count(), First = min(TimeGenerated), Last = max(TimeGenerated),
            Connections = make_set(ConnectionId, 20)
    by RemoteIP, Username, Outcome
| order by Outcome asc, Attempts desc
```

> **Why the suppression logic is load-bearing.** MySQL writes **two** log lines per failed authentication, sharing one connection ID, and the first is indistinguishable from a success. Without the `Failed` set correlation above, this query reports `admin` and `sa` from `77.90.185.30` as **successful** logins and inflates the `root` success count from 2 to 4. The same flaw sits in the supplied template rule query. See 6.3.

*[ paste returned logs here ]*

---

## 3. Impact Assessment

- **Confidentiality: Breached.** Twenty three base tables were read in full via `SELECT /*!40001 SQL_NO_CACHE */ * FROM <table>`, the signature `mysqldump` emits for a full-table read. Breakdown: four in `an_corp` (`credentials`, `customers`, `orders`, `payments`), sixteen in `sakila`, three in `world`. The six `sakila` views received `SHOW CREATE TABLE` but no data read, which is expected `mysqldump` behaviour. `an_corp.credentials` held 342 records with plaintext passwords; `an_corp.payments` held 1,000 records with `card_brand`, masked PAN, `card_last4` and expiry.

- **Integrity / Availability: Breached.** Per database: `SET FOREIGN_KEY_CHECKS=0`, sequential `DROP TABLE IF EXISTS`, `SET FOREIGN_KEY_CHECKS=1`. All tables in all three schemas destroyed. A `RECOVER_YOUR_DATA_info` table was created in each. **No backup existed**, so recovery rebuilds empty structure rather than restoring data.

- **Scope:** One host, one MySQL instance. Lateral movement: **none observed**. No SMB sessions in either investigation package, no successful logon from any non-RFC1918 address, no new accounts or services.

- **Business impact:** Total loss of three databases and exposure of synthetic customer PII and payment-card metadata. Ransom demand 0.016 BTC (recovery plus leak protection) or 0.007 BTC (leak protection only), with a stated 30 day disclosure deadline. Volume of data transferred off the host: **3.96 MB, confirmed by flow logs.** See measurement below.

**Measured exfiltration.** Azure virtual network flow logs record a single inbound session to TCP/3306 on 10.3.0.41 spanning **16:20:35 to 16:22:08 UTC**, which matches the destruction sequence to the second:

| Direction | Bytes | |
|---|---|---|
| Out of the VM | **4,157,547** | 3.96 MB |
| Into the VM | 282,799 | 276 KB |
| Ratio | **14.7 : 1 outbound** | |

A session that receives a few hundred KB of SQL and returns nearly four megabytes is a bulk read, not administration. For contrast, the reconnaissance session from `77.90.185.30` at 16:15:42 moved 11,592 bytes out against 11,202 in, near-symmetric and consistent with a single query plus TLS overhead.

The measured volume also matches the expected size of the three databases. `sakila` is roughly 3 to 5 MB uncompressed across its 16 base tables, `an_corp` a few hundred KB at the row counts actually seeded, and `world` around 400 KB. Measured 3.96 MB against an expected 4 to 6 MB range corroborates full extraction from a source independent of the query log.

> **Detection-engineering caveat worth recording.** The `SrcIp` field is **null** on the exfiltration flow. Traffic Analytics did not resolve the source address for that record, so any hunt filtering flow logs by attacker IP excludes the single most important row in the table. The flow was only found by filtering on destination port and destination IP instead. Flow-based exfiltration hunting should not depend on source IP being populated.

**KQL to populate:**

```kql
// Impact summary: full-table reads, ransom notes, destruction
let MyDevice = "corp-db01-an";
MySQLAudit_CL
| where TimeGenerated between (datetime(2026-09-10T16:15:00Z) .. datetime(2026-09-10T16:25:00Z))
| extend DeviceName = extract(@"/([^/]+)$", 1, _ResourceId)
| where DeviceName =~ MyDevice
| extend Clean = replace_string(RawData, "\t", " ")
| extend Action = case(
    Clean contains "SQL_NO_CACHE",        "Full-table read (exfiltration)",
    Clean contains "RECOVER_YOUR_DATA",   "Ransom note artifact",
    Clean contains "DROP TABLE",          "Table destroyed",
    Clean contains "FOREIGN_KEY_CHECKS",  "FK constraints toggled",
    "")
| where isnotempty(Action)
| summarize Statements = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by Action
| order by First asc
```

Expected: 23 full-table reads, 6 ransom-note artifacts, 30 table drops, 6 FK toggles, all inside an 84 second window.

> **Note on operator choice.** `has` and `has_any` match whole terms, so `"DROP TABLE"` (two terms) and `"FOREIGN_KEY_CHECKS"` (splits on underscores) never match with them. `contains` is required here.

**Negative control, host filesystem:**

```kql
// Confirms no artifacts were written to disk
let MyDevice = "corp-db01-an";
DeviceFileEvents
| where TimeGenerated between (datetime(2026-09-10T00:00:00Z) .. datetime(2026-09-10T18:14:25Z))
| where DeviceName =~ MyDevice
| where FileName contains "RECOVER_YOUR_DATA" or FileName endswith ".sql" or FileName contains "pwncrypt"
| project TimeGenerated, FolderPath, FileName, InitiatingProcessAccountName
| order by TimeGenerated asc
```

**This returns zero rows, and that is the finding.** No `.sql` dump file, no ransom-note file, no encrypted artifacts anywhere on the filesystem. The extraction was streamed directly over the database connection, which is why `SELECT @@max_allowed_packet` was the attacker's first action. Screenshot the empty result: absence of host artifacts is what distinguishes this from file-encrypting ransomware, and it is why endpoint detection produced no signal (see 6.4).

*[ paste returned logs here ]*

```kql
// Corrected flow-log query, direction-aware byte accounting
let Attackers = dynamic(["77.90.185.30","45.8.17.120","94.26.68.55"]);
NTANetAnalytics
| where SubType == "FlowLog"
| where FlowStartTime between (datetime(2026-09-10T00:00:00Z) .. datetime(2026-09-10T18:14:25Z))
| where SrcIp in (Attackers) or DestIp in (Attackers)
| extend BytesOutOfVm = iff(FlowDirection == "Inbound", BytesDestToSrc, BytesSrcToDest)
| summarize OutboundBytes = sum(BytesOutOfVm), Flows = count() by tostring(SrcIp), DestPort
| order by OutboundBytes desc
```

*[ paste returned logs here ]*

---

## 4. Indicators of Compromise

| Type | Indicator | Source |
|---|---|---|
| BTC address | `bc1qvc7cf6y9ydaum3a49s6gxudz5ztursqn2wr37r` | Ransom note, read from DB |
| Ransom note marker | Table `RECOVER_YOUR_DATA_info` in every schema | MySQLAudit_CL Queries |
| Ransom note string | `Saved file name: <database>.sql` | MySQLAudit_CL Queries |
| Toolkit fingerprint | `SHOW DATABASES LIKE 'mat_server'` (victim collision check) | MySQLAudit_CL Queries |
| Toolkit fingerprint | `SELECT /*!40001 SQL_NO_CACHE */ * FROM <table>` | MySQLAudit_CL Queries |
| Source IP (credential validation) | `77.90.185.30` | MySQLAudit_CL Auth / DeviceNetworkEvents |
| Source IP (exploitation, destruction) | `45.8.17.120` | MySQLAudit_CL Auth / DeviceNetworkEvents |
| Source IP (RDP probe, failed) | `94.26.68.55` | Device timeline (`LogonFailed`, 07:47:46) |
| Contact email | **None recovered** | Not present in logs |
| Reference URL | **None recovered** | Not present in logs |
| Campaign / DATAID | **None recovered** | Not present in logs |
| Host artifact | **None.** No dropped files, scripts, or executables. | Both investigation packages, `DeviceFileEvents` |

> **Discrepancy flag.** The supplied task IOC sheet lists BTC `bc1qk9kvwhzt60u3eqcjllqlj44h0tj7w7n72apz99`, email `ak+28t2@onionmail.org`, URL `hxxps://2no[.]co/2mysql`, and DATAID `28T2`. **None of these appear anywhere in this incident's telemetry.** They belong to the instructor's sample incident, not this one. This report uses **log-derived values only**. Reconcile before publishing.

> **Caveat, ransom note body.** Only the first line of the note survived ingestion. The DCR splits records on timestamp and the note is multi-line, so everything after `Saved file name: an_corp.sql` was dropped. The demand figures and wallet cited above were read **directly from the database** at 17:17:11 UTC, not recovered from the log.

**KQL to populate:**

```kql
// Toolkit fingerprints and ransom artifacts
let MyDevice = "corp-db01-an";
MySQLAudit_CL
| where TimeGenerated between (datetime(2026-09-10T16:15:00Z) .. datetime(2026-09-10T17:35:00Z))
| extend DeviceName = extract(@"/([^/]+)$", 1, _ResourceId)
| where DeviceName =~ MyDevice
| extend Clean = replace_string(RawData, "\t", " ")
| where Clean contains "RECOVER_YOUR_DATA"
    or Clean contains "mat_server"
    or Clean contains "SQL_NO_CACHE"
    or Clean contains "max_allowed_packet"
| extend Indicator = iff(Clean contains "RECOVER_YOUR_DATA", "Ransom note table",
                     iff(Clean contains "mat_server", "Victim collision check",
                     iff(Clean contains "SQL_NO_CACHE", "mysqldump full-table read",
                         "Transfer-size probe")))
| summarize Occurrences = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by Indicator
| order by First asc
```

Returns four rows. Two carry analytical weight beyond confirming the indicators exist:

- **Transfer-size probe, 2 occurrences at 16:16:08 and 17:32:07 UTC.** These bracket the entire incident. The scanner ran `SELECT @@max_allowed_packet` on first contact, then ran the identical probe again 76 minutes after the databases were already destroyed. This is the evidence for the stateless-rescan finding in 6.2.
- **Victim collision check, exactly 1 occurrence at 16:20:36 UTC,** four seconds after the execution node connected and before any data was touched.

> **Reading the ransom note count.** Seven occurrences are returned, but only six are attacker activity: the `CREATE TABLE` and `INSERT` pairs across `an_corp`, `sakila` and `world`. The seventh, at 17:17:11 UTC, is the analyst's own `SELECT * FROM an_corp.RECOVER_YOUR_DATA_info`, which is the detection moment recorded in section 5.

> **Operator note.** `has_any` matches whole terms, so it will not match `RECOVER_YOUR_DATA` or `mat_server`. `contains` is required. The wallet address also cannot be matched from the log, because the note body was truncated at ingestion (see Caveat above).

[ paste returned logs here ].

![Attack origins, all accepted inbound connections](../figures/panel1-attack-origins-inbound.png)

---

## 5. Timeline (chronological)

All times UTC. Source table cited per row.

| Time (UTC) | Event | Source table |
|---|---|---|
| Sep 10 00:11:43 to 00:30:15 | Five local group membership changes (`Administrator` created, added to Administrators, Guest to Users and Remote Desktop Users). `SubjectUserName` = `Sakhia`. **Operator action, pre-incident.** | Security.evtx (baseline pkg), 4720/4728/4732 |
| Sep 10 00:33:09 | `CREATE USER 'root'@'%' IDENTIFIED BY <secret>` then `GRANT ALL PRIVILEGES ON *.* WITH GRANT OPTION` + `FLUSH PRIVILEGES`. **Operator action.** Remote DB foothold now exists. | MySQLAudit_CL Queries |
| Sep 10 ~00:33 to 01:32 | Host becomes internet-reachable. The permissive rule `DANGER-allow-all-inbound` (priority 1000, any source, any port) sits on the **instructor-owned subnet NSG** `nsg-cyber-range-4` and predates this incident. The NIC NSG `CORP-DB01-AN-nsg` held no custom rules at any point. Exact moment of reachability **not determined from available logs**. | Azure portal, NSG configuration |
| Sep 10 01:32:19 | First external inbound connection accepted, `147.185.132.195` to TCP/135 | DeviceNetworkEvents |
| Sep 10 01:39:22 | First inbound RDP, `64.62.197.212` to TCP/3389 | DeviceNetworkEvents |
| Sep 10 01:46:13 | First inbound to MySQL, `94.231.206.130` and `.133` to TCP/3306. Connect only, no auth attempted. | DeviceNetworkEvents |
| Sep 10 06:21:54, 07:05:05 | Further 3306 probes, `66.132.172.212`, `66.132.195.94`. No auth attempted. | DeviceNetworkEvents |
| Sep 10 07:47:46 | RDP logon attempt as `administrator` from `94.26.68.55`. **Failed.** Not retried. | Device timeline (`LogonFailed`) |
| Sep 10 16:15:42 | Inbound 3306 session accepted from `77.90.185.30` into `mysqld.exe` | DeviceNetworkEvents |
| Sep 10 16:16:06 | `root` blank password, **denied** (conn 10) | MySQLAudit_CL Auth |
| Sep 10 16:16:07 | `admin` blank password denied (conn 11); `sa` blank password denied (conn 12) | MySQLAudit_CL Auth |
| Sep 10 16:16:08 | **First successful authentication**, `root@77.90.185.30` (conn 13) | MySQLAudit_CL Auth |
| Sep 10 16:16:08 | `SELECT @@max_allowed_packet`, sole query, then disconnect | MySQLAudit_CL Queries |
| Sep 10 16:20:35 | Inbound 3306 from `45.8.17.120`; session 14 opens (orchestrator) | DeviceNetworkEvents / MySQLAudit_CL |
| Sep 10 16:20:36 | `SHOW DATABASES LIKE 'mat_server'` then `SHOW DATABASES` | MySQLAudit_CL Queries |
| Sep 10 16:20:38 to 16:20:45 | Session 15: `LOCK TABLES`, `SHOW CREATE TABLE`, four `SQL_NO_CACHE` reads across `an_corp` | MySQLAudit_CL Queries |
| Sep 10 16:20:47 | `CREATE TABLE an_corp.RECOVER_YOUR_DATA_info` | MySQLAudit_CL Queries |
| Sep 10 16:20:50 | Ransom note `INSERT`, then `SET FOREIGN_KEY_CHECKS=0` | MySQLAudit_CL Queries |
| Sep 10 16:20:51 to 16:20:52 | Four `an_corp` tables dropped, `SET FOREIGN_KEY_CHECKS=1` | MySQLAudit_CL Queries |
| Sep 10 16:20:54 to 16:21:35 | Session 16: `sakila` enumerated, sixteen base tables read | MySQLAudit_CL Queries |
| Sep 10 16:21:37 to 16:21:46 | `sakila` note planted, tables dropped | MySQLAudit_CL Queries |
| Sep 10 16:21:48 to 16:21:53 | Session 17: `world` read, three tables | MySQLAudit_CL Queries |
| Sep 10 16:21:58 to 16:22:00 | `world` note planted, tables dropped, `commit`. **Destruction complete.** | MySQLAudit_CL Queries |
| Sep 10 17:03:42 | Connection 19 opens with no username and no source recorded in the log line | MySQLAudit_CL Auth |
| **Sep 10 17:17:11** | **Analyst reads ransom note** (conn 20, localhost). **Detection point.** | MySQLAudit_CL Queries |
| Sep 10 17:32:03 to 17:32:07 | `77.90.185.30` repeats the **identical** four-step sweep: `root` denied, `admin` denied, `sa` denied, `root` success (conn 25), one `SELECT @@max_allowed_packet`. No follow-up. | MySQLAudit_CL Auth / Queries |
| **Sep 10 18:14:25** | **Device isolated** in Microsoft Defender, full isolation | Defender Action center |
| Sep 11 ~13:52 | Isolation released to permit investigation package upload. VM boots at 13:52:01. Full isolation blocks the Defender upload path, so containment had to be broken to collect evidence. | System Information (post package) |
| Sep 11 13:58:03 | Post-compromise investigation package collected | Forensics Collection Summary |
| Sep 11 14:54:50 | **Device re-isolated** | Defender Action center |

**Time from first successful auth to total data loss:** 5 min 52 s
**Active destruction window:** 84 s
**Time from destruction to detection:** 55 min
**Time from detection to containment:** 57 min
**Time from exposure to first successful auth:** approximately 14 h 44 min, using 01:32:19 as the first evidenced moment of reachability

**KQL to populate:**

```kql
// Timeline milestones: auth, recon, exfiltration, ransom note, destruction
let MyDevice = "corp-db01-an";
let WindowStart = datetime(2026-09-10T16:15:00Z);
let WindowEnd   = datetime(2026-09-10T17:35:00Z);
let Rows =
    MySQLAudit_CL
    | where TimeGenerated between (WindowStart .. WindowEnd)
    | extend DeviceName = extract(@"/([^/]+)$", 1, _ResourceId)
    | where DeviceName =~ MyDevice
    | extend Clean = replace_string(RawData, "\t", " ")
    | extend ConnectionId = extract(@"^\S+\s+(\d+)\s+", 1, Clean);
let Failed = toscalar(
    Rows | where Clean contains "Access denied" | summarize make_set(ConnectionId));
Rows
| extend Milestone = case(
    Clean contains "Access denied",                                     "Auth denied",
    Clean contains "Connect" and set_has_element(Failed, ConnectionId),  "",
    Clean contains "Connect root@",                                      "Auth success",
    Clean contains "max_allowed_packet",                                 "Transfer-size probe",
    Clean contains "mat_server",                                         "Victim collision check",
    Clean contains "RECOVER_YOUR_DATA",                                  "Ransom note",
    Clean contains "DROP TABLE",                                         "Table destroyed",
    "")
| where isnotempty(Milestone)
| project TimeGenerated, ConnectionId, Milestone, Clean
| order by Clean asc
```

Returns 53 rows across the 80 minute incident window: 6 auth denials, 6 auth successes, 2 transfer-size probes, 1 collision check, 7 ransom-note statements, 30 table drops. The opening sequence reads connections 10, 11 and 12 denied, then 13 succeeding, which is the blank-password sweep followed by the working credential.

> **Two query-design notes.** The `case()` clause that blanks connections present in the `Failed` set must sit **above** the `Connect root@` test, because `case()` evaluates top down. Without it the first log line of every failed authentication is reported as a success, since MySQL writes two lines per failure sharing one connection ID. Separately, ordering is on `Clean` rather than `TimeGenerated`: the DCR resolves `TimeGenerated` to the second, and the attack fits inside 84 seconds, so sub-second ordering has to come from the UTC timestamp embedded in the log line.

*[ paste returned logs here ]*

---

## 6. Root Cause / Attack Vector

### 6.1 Root cause

A single control failure produced the entire incident:

> A MySQL account `'root'@'%'` with the password `root`, granted `ALL PRIVILEGES ON *.*` with `WITH GRANT OPTION`, reachable from any internet source on TCP/3306.

**No exploit and no malware were involved.** The attacker authenticated with valid credentials against a service published to the internet. Contributing conditions: NSG permitted any source to any port; all Windows Firewall profiles disabled; username matching password; no authentication rate limiting on 3306.

The secondary attack surface, RDP with a blank password `Guest` account, was never exploited despite eighteen accepted inbound RDP sessions during the exposure window. This inverts the expected attack chain. The exercise design anticipates RDP brute force followed by a pivot to the local database, and treats direct exposure of TCP/3306 as insurance in case the database is not reached in time. What the telemetry shows is the reverse. Eighteen hosts established RDP sessions and none attempted a logon that succeeded, while the database was found, read and destroyed in 84 seconds. The automated ecosystem that scans this address space does not appear to spend time on an interactive path when a database service answers on a known port. 

![Windows logon origins, zero successful external logons](../figures/panel2-windows-logon-origins.png)

### 6.2 Two-stage infrastructure

The host that found the credential is not the host that used it. `77.90.185.30` ran a four-step sweep and one confirmation query, then disconnected. `45.8.17.120` connected 4 min 27 s later already holding the working credential and performed no reconnaissance of its own.

The 17:32:07 event clarifies the relationship: `77.90.185.30` repeated the **identical** sequence and again issued only `SELECT @@max_allowed_packet`. This is the same scanner re-running its playbook against a target it had already processed, **not** the operator verifying continued access. The scanning infrastructure is stateless with respect to prior victims, and no execution node followed up the second time. Operationally this means blocking the execution node accomplishes nothing; the scanner hands the target to a different one.

The inclusion of `sa`, a Microsoft SQL Server account name with no meaning in MySQL, indicates a generic database sweeper rather than a MySQL-specific tool.

### 6.3 Detection failure: root cause confirmed

`Final-MySQL-AN` was enabled before exposure and generated no alert during either compromise. The root cause is **alert suppression triggered by the analyst's own benign activity**.

**Confirmed configuration** (Analytics rule wizard, Set rule logic):

| Setting | Value |
|---|---|
| Status | Enabled |
| Run query every | 10 minutes |
| Lookup data from the last | 10 minutes |
| Alert threshold | Is greater than 0 |
| Event grouping | Group all events into a single alert |
| **Stop running query after alert is generated** | **On** |
| **Stop running query for** | **1 Day** |
| Entity mapping | Host to HostName to `DeviceName`; IP to Address to `RemoteIP` |

**Sequence of events.**

1. At **00:19:56 UTC on 10 September**, during the Phase 5 weakening, the rule matched a successful `root` login from `localhost` and generated an alert. `SecurityAlert` confirms this is the first of only two alerts the rule has ever produced.
2. Because event grouping is set to a single alert per run and suppression is On, that one alert stopped the rule from executing for **24 hours**.
3. The compromise began at **16:16:08 UTC**, approximately **16 hours into the suppression window**. The rule was not running.
4. The second compromise on 11 September fell partly in the same shadow. The rule's second alert, at approximately 14:2x UTC on 11 September, is consistent with it resuming once the suppression period elapsed.

**The rule did not fail to detect the attack. It was not executing when the attack occurred.**

Ruled out by evidence, each independently:

- **Ingestion lag.** Average 1m35s, P95 2m48s, maximum 3m41s against a 10 minute lookback. Every record was inside the window.
- **Rule failure or auto-disable.** Sentinel rule health shows **zero failed executions** over the period. The rule ran successfully whenever it ran.
- **Query correctness.** The rule produced alerts on the same query both before and after the incident, so the logic and the KQL are sound.
- **Incident creation.** Other scheduled rules in the same workspace produced alerts carrying populated `IncidentNumber` values in the same period, so the workspace pipeline is functional.
- **Entity mapping.** `EntitiesDroppedDueToMappingIssues` appears in rule health, but it is a warning on successful runs and does not prevent alert or incident creation. Both mapped columns are present in the query projection. The rows that break mapping are connection 19 at 17:03:42 UTC (no source recorded in the log line) and connection 20 at 17:17:11 UTC (`localhost`), neither of which falls in an attack window.

**Why this is the interesting result.** The two findings are connected rather than competing. The same class of benign local activity that produces unmappable `localhost` entities is what generated the suppressing alert. A detection written correctly, enabled on time, and running on an appropriate schedule was silenced sixteen hours in advance by the analyst's own administration of the host it was watching.

**Control comparison.** `Cyber-Defense-Final-CORP-DB01-AN`, in the same workspace on the same 10 minute schedule, produced 11 alerts over the same period. Both rules function. The difference is not capability: one was suppressed at the moment it mattered.

**Remediation.** Suppression on a low-volume, high-value detection is a poor trade. Either disable it and rely on incident grouping to control noise, or scope the rule so that benign local activity cannot match it at all. The corrected rule in section 9 filters to external non-RFC1918 sources, which removes the `localhost` matches that caused both the suppression and the entity mapping warnings.

### 6.4 Second compromise during the isolation release window

Isolation was released at approximately 13:52 UTC on 11 September to permit the pending investigation package to upload. Eradication had not yet run, so `'root'@'%'` with the password `root` was still live and the subnet NSG still permitted all inbound. The host was therefore returned to exactly the state in which it was compromised the previous day.

**Seven external hosts reached the device inside the 62 minute window.** Three connected to TCP/3306 into `mysqld.exe`; four to TCP/3389. First inbound arrived within minutes of the release.

| Time (UTC) | Source | Activity | Source table |
|---|---|---|---|
| 14:15:42 | unattributed | 1 connect line, no source recorded | MySQLAudit_CL |
| 14:24:46 to 14:26:03 | **20.193.228.145** | 150 connect lines. 73 failed `root` attempts plus one `root_dev`, then **2 successful `root` authentications** | MySQLAudit_CL |
| 14:26:05 to 14:26:06 | 20.193.228.145 | `SHOW DATABASES` (9), `SELECT` (2). **No further activity.** | MySQLAudit_CL |
| 14:26:05 | **190.85.50.62** (Colombia) | **Successful `root` authentication**, first and only attempt, no failures. Connected `using TCP/IP`. Executed nothing. | MySQLAudit_CL |
| 14:44:57 to 14:44:59 | **77.90.185.30** | 7 connect lines, `root`, `admin`, `sa`, all denied. Same scanner as the 10 September compromise, third visit | MySQLAudit_CL |
| 14:54:50 | — | **Device re-isolated** | Defender Action center |

**Two hosts authenticated successfully, not one.** `20.193.228.145` brute-forced its way in through 73 failed attempts. `190.85.50.62` succeeded on its first and only attempt, with no failures at all, which means it arrived already holding the credential.

**The handoff is visible to the second.** `20.193.228.145` completed its brute force at 14:26:03 and issued `SHOW DATABASES` at 14:26:05. `190.85.50.62` connected at **14:26:05.17**, inside the same second. The two hosts also used different transports: the Colombian host connected `using TCP/IP` while the 10 September actor used `SSL/TLS`.

This is the same two-stage structure observed on 10 September, where `77.90.185.30` validated the credential and `45.8.17.120` returned 4 minutes 27 seconds later to execute. Here the handoff was faster and the execution never came.

**Impact: reconnaissance only.** The full post-access statement set across both hosts is nine `SHOW DATABASES` and two bare `SELECT` statements, all from `20.193.228.145`. `190.85.50.62` executed nothing at all. There were no `DROP` statements, no `RECOVER_YOUR_DATA` table creation, no `SQL_NO_CACHE` reads, no `CREATE USER` or `GRANT`, and no `INTO OUTFILE`. Nothing was exfiltrated and nothing was destroyed.

**Assessment.** The behaviour matches the stage-one pattern observed on 10 September: brute-force, enumerate, confirm the credential works, hand off. The handoff happened here too, within a second, but the receiving host did nothing before the device was re-isolated 28 minutes later. The outcome was favourable, and it was determined by timing rather than by any control. Had re-isolation come an hour later rather than 28 minutes, the second host had a working credential and an unremediated database in front of it.

Two differences from the 10 September actor are worth noting. `20.193.228.145` attempted `root_dev` alongside `root`, a username absent from the earlier wordlist, and it required 73 failures rather than succeeding on the second attempt. This is a different operation finding the same exposed credential independently, not the original actor returning.

Geographic distribution supports that reading. The 10 September operation ran from Germany and the Netherlands. The 11 September operation ran from India and Colombia. Four countries, two operations, one exposed credential.

> **Root cause of the second compromise.** Containment was released on a host whose root cause had not been remediated. The credential and the network exposure that produced the first compromise were both still live. The evidence shows how little time that costs: first inbound connection within minutes, successful authentication within 33 minutes.

**KQL to populate:**

```kql
// Post-access activity during the isolation release window
let MyDevice = "corp-db01-an";
MySQLAudit_CL
| where TimeGenerated between (datetime(2026-09-11T14:20:00Z) .. datetime(2026-09-11T14:44:00Z))
| extend DeviceName = extract(@"/([^/]+)$", 1, _ResourceId)
| where DeviceName =~ MyDevice
| extend Clean = replace_string(RawData, "\t", " ")
| extend Statement = extract(@"\s\d+\s(Query|Init DB|Prepare|Execute)\s+(.*)$", 2, Clean)
| where isnotempty(Statement)
| summarize Times = count(), First = min(TimeGenerated) by Statement
| order by First asc
```

The 14:44 upper bound excludes the analyst's own Workbench session, which reconnected at 14:44:48 UTC and accounts for 144 of the 146 statements returned by an unbounded query.

*[ paste returned logs here ]*

### 6.5 Explicitly not determined

- **Exact moment of internet reachability. Not determinable from resources under the asset owner's control.** The recorded value of 00:11:18 UTC is when the Phase 5 weakening sequence began, not when the host became reachable. The permissive inbound rule is `DANGER-allow-all-inbound` on the subnet NSG `nsg-cyber-range-4`, which is instructor-owned, shared across the range, and predates this incident. The NIC NSG `CORP-DB01-AN-nsg` shows `Custom security rules: 0 inbound, 0 outbound`, so no rule was ever created or deleted in the student subscription and no corresponding activity-log entry exists. The best available marker is the first observed external inbound connection at **01:32:19 UTC**, which bounds reachability to on or before that time. All time-to-discovery figures are therefore lower bounds.
- **Whether earlier 3306 probes attempted authentication.** Connections at 01:46, 06:21 and 07:05 appear in `DeviceNetworkEvents` with no corresponding `MySQLAudit_CL` auth rows, consistent with banner-grab scanning, but not conclusively determined.
- **Volume of data transferred.** See Caveat in section 3.

**KQL to populate:**

```kql
SecurityAlert
| where TimeGenerated between (datetime(2026-09-10T15:30:00Z) .. datetime(2026-09-10T19:00:00Z))
| where AlertName has "Final-MySQL-AN"
| project AlertTime = TimeGenerated, SystemAlertId, AlertName, Entities
| join kind=leftouter (
    SecurityIncident
    | mv-expand AlertId = AlertIds to typeof(string)
    | project IncidentNumber, IncidentTime = TimeGenerated, AlertId
  ) on $left.SystemAlertId == $right.AlertId
```

A null `IncidentNumber` against a present alert confirms incident configuration as the cause. An empty left side moves the diagnosis back to alert generation.

*[ paste returned logs here ]*

---

## 7. Response Actions

**Taken:**

| Action | Timestamp (UTC) |
|---|---|
| Clean investigation package captured | Sep 10, 00:36:53 |
| Attack identified and scoped via `MySQLAudit_CL` | Sep 10, 17:17:11 |
| Ransom note recovered and read from the database | Sep 10, 17:17:11 |
| Device isolated in Microsoft Defender (full isolation) | Sep 10, 18:14:25 |
| Isolation released to permit investigation package upload | Sep 11, ~13:52 |
| Post-compromise investigation package captured | Sep 11, 13:58:03 |
| Device re-isolated | Sep 11, 14:54:50 |
| Package comparison completed, host compromise ruled out | Sep 11 |
| Log exports captured | Sep 11 |
| Inbound Deny rule `Deny-All-Inbound-Remediation` added to NIC NSG (any source, any port) | Sep 11, ~18:00 (approx 2:00 PM ET) |
| VM deallocated to remove remaining attack surface and halt cost | Sep 11, ~18:05 (approx 2:05 PM ET) |
| VM restarted for eradication attempt | Sep 12, ~14:30 |
| `Allow-Bastion-RDP-Remediation` added (TCP/3389, VirtualNetwork) and Deny repriorified to 120, to regain host access | Sep 12, ~14:55 |
| Host access attempt failed. Bastion RDP rejected by the operating system | Sep 12, ~15:00 |
| `Allow-Bastion-RDP-Remediation` removed. Host returned to full inbound Deny | Sep 12, ~15:10 |

No payment was made and no contact with the attacker was attempted.

### 7.1 Containment was deliberately broken to preserve evidence

Initial isolation was applied at 18:14:25 UTC, 118 minutes after the credential was validated. Standard honeypot practice is to observe an intruder for longer before containing, and the exercise guidance suggests at least 24 hours. That was not appropriate here. All 23 base tables had already been read and dropped, ransom notes were planted in all three schemas, and the destruction completed in 84 seconds. There was no ongoing activity left to observe and no further impact available to the actor, so observation value had already gone to zero.

Full isolation blocks the Defender upload path, so the pending investigation package could not complete while the device was contained. Isolation was released for approximately one hour on 11 September, the package was collected, and the device was re-isolated.

The decision was defensible: endpoint telemetry had already ruled out host compromise, so the value of the before-and-after comparison was high against what appeared to be low residual risk. The risk was not low. Eradication had not run, the `'root'@'%'` credential was still live, and the subnet NSG still permitted all inbound. Seven external hosts reached the device inside that window and one authenticated successfully (section 6.4).

**The lesson is not that the tradeoff was wrong, but that it was evaluated against the wrong baseline.** Containment can be relaxed for evidence collection. It cannot be relaxed while the root cause is still present.

### 7.2 Exposure permanently closed at the network layer

The permissive inbound rule `DANGER-allow-all-inbound` sits on the instructor-owned subnet NSG `nsg-cyber-range-4` and is shared across the range, so it could not be removed without affecting other students' assets. NSG evaluation applies both the subnet and the NIC layer, and the more restrictive result wins.

An explicit inbound Deny covering all sources and all ports was therefore added to the NIC NSG `CORP-DB01-AN-nsg`. This closes the exposure for this host alone, independently of isolation state, and it survived a full deallocation and restart. The host has not been reachable from the internet since 11 September at approximately 18:00 UTC, and was deallocated minutes later, removing the attack surface entirely until it was restarted for the eradication attempt on 12 September.

> Timestamps in the table marked *approx* are the operator's recollection. Exact values are recoverable from the `CORP-DB01-AN-nsg` Activity log and the VM Activity log if precision is required.

### 7.3 Eradication not performed: decommission decision

**Eradication and recovery were not executed. The asset is scheduled for decommission instead.** The reasoning:

1. **The host was compromised twice in two days**, the second time within 33 minutes of becoming reachable again. Confidence in the asset cannot be restored by credential rotation.
2. **There is nothing to recover, and that is itself a finding.** No backup was taken. Creating a full backup of all databases is listed as an optional step during build, and skipping it meant that when the data was destroyed there was no restore point. Recovery would mean re-importing empty schema structure. This is the clearest control failure in the exercise that is not the credential itself: an asset was published to the internet with no recovery path, and the optional framing of the backup step is what made that easy to do.
3. **Exposure is already closed.** The NIC-level Deny removes the attack path regardless of the state of any account on the host.
4. **Host access was lost**, see 7.4, and restoring it would require console-level account repair before any eradication step could begin.

This follows standard practice for a host compromised at multiple points and is consistent with the exercise guidance, which identifies destroy-and-rebuild as the realistic response for an asset in this condition. The full eradication and recovery procedure is retained below as the documented process that would apply to a production host where the asset had to be preserved.

### 7.4 Finding: the weakening step removed the operator's own recovery path

Host access could not be re-established on 12 September. Azure Bastion reached the VM and the operating system rejected the connection, while Defender confirmed the device was Active and not isolated, and the NSG permitted TCP/3389 from `VirtualNetwork`. The network path was open and Windows refused the session.

The cause is a Phase 5 weakening step. To make the honeypot attractive, the `Guest` account was granted remote desktop access by editing **Allow log on through Remote Desktop Services** in `secpol.msc`. That policy is an explicit allow list: once populated, only the listed principals may connect. Adding `Guest` without also listing the administrative account removed the operator's own access, and the effect was invisible until recovery was attempted two days later.

**This is a general lesson worth carrying beyond the exercise.** Deliberate weakening for detection engineering, honeypot work, or red team infrastructure should include an access-preservation check before the change is made, and a verified out-of-band recovery path such as serial console with SAC confirmed working. A weakening that also removes your own way back in converts a reversible change into an irreversible one.

---

### Recommended procedure for a production host

The following was not executed here and is documented as the process that would apply where the asset had to be preserved.

**Containment:**

- Add an explicit inbound Deny at the NIC NSG layer while the device remains isolated, as performed above
- Block `77.90.185.30`, `45.8.17.120`, `20.193.228.145`, `190.85.50.62`, `94.26.68.55` at the perimeter, recognising limited value given the two-stage infrastructure
- Remove MySQL and RDP from public exposure entirely

**Eradication:**

- Export each `RECOVER_YOUR_DATA_info` table to file as evidence before anything drops them
- `DROP USER 'root'@'%'` then `FLUSH PRIVILEGES`
- Set a strong password on `'root'@'localhost'` and any remaining account. **Credential rotation here is containment, not cleanup**: access was still live at 17:32:07 on 10 September, and again on 11 September
- Set `bind_address` to `127.0.0.1`, restart MySQL80
- Re-enable Windows Firewall on all three profiles; delete `Administrator`; disable `Guest`; reverse the `secpol.msc` changes including restoring administrative access to the RDP allow list; `gpupdate /force`
- Rotate the `sakhia` password
- Full Defender antivirus scan, retained as an artifact
- Validate no additional rogue DB users or grants remain: `SELECT user, host FROM mysql.user;`

**Recovery:**

- Rebuild `an_corp` from `db_info_import.sql`; re-import `sakila` and `world` from source. **No backup exists**, so this restores structure only
- Take a backup and verify it restores
- Do **not** pay the ransom; preserve evidence
- Deploy the corrected analytics rule with suppression disabled, and validate end to end that it produces an incident with entities populated

---

## 8. Evidence / Artifacts Referenced

- `mysql_audit_authentication.csv` — 16 auth events, connections 8 to 25, the six external root successes.
- `device_logon_events.csv` — **mislabelled.** Contains the MySQL query log (625 rows, 00:33:09 to 17:32:07 UTC): recon, `SQL_NO_CACHE` reads, `DROP`s, ransom-note `INSERT`s, `CREATE USER`/`GRANT`. Rename to `mysql_audit_query.csv`.
- `logon_events.csv` — **mislabelled.** Contains `DeviceProcessEvents` (58 rows, 16:17 to 17:30 UTC). All `system`/`sakhia`/`local service`. Rename to `process_events.csv`.
- `device_net_events.csv` — `DeviceNetworkEvents`, 4,342 rows. 48 distinct external IPs with accepted inbound during exposure: 18 on 3389, 8 on 3306.
- `device_net_events_attacks.csv` — the three attacker inbound events.
- `file_events.csv` — `DeviceFileEvents`, 15 rows, all Defender collection scripts and analyst Explorer sessions. **No dropped files, no `.sql` artifacts.**
- `registry.csv` — `DeviceRegistryEvents`, 69 rows, all `MsSense.exe` or `winlogon.exe`. **No attacker persistence.**
- `0bb8b9e0..._2026-09-03_2026-09-10.csv` — MDE device timeline, 31,666 rows for this host. Filter on `Computer Name`; the export also contains two other devices. Zero `ScheduledTask`, `ServiceInstalled`, `UserAccountCreated`.
- `pre_breach.zip` / `post_breach.zip` — MDE investigation packages, 2026-09-10T00:36:53Z and 2026-09-11T13:58:03Z. See the Host DFIR report.
- `ntanetanalytics.csv` — 421 rows, outbound only, null `DestIp`, no byte columns, **zero attacker rows. Unusable for exfiltration volume.**
- `export-tvm-security-recommendations.csv` — 71 TVM recommendations, including two that flagged this exposure before the compromise.
- **Not provided:** `DeviceLogonEvents` export; `SecurityAlert` / `SecurityIncident`; NSG activity log.

---

## 9. Lessons Learned / Recommendations (prioritized)

1. **Eradicate before releasing containment.** Isolation was released on 11 September to collect the investigation package while the root cause was still live: `'root'@'%'` with the password `root`, and a subnet NSG permitting all inbound. Seven external hosts reached the device inside 62 minutes and one authenticated successfully. Impact was limited to reconnaissance only because the device was re-isolated 28 minutes later, which is timing rather than control. Where evidence collection requires connectivity, remove the root cause first, or use selective isolation, which preserves the Defender channel without restoring general reachability.

2. **Preserve an access path before deliberately weakening a host.** The Phase 5 change granting `Guest` remote desktop access populated the "Allow log on through Remote Desktop Services" policy, which is an explicit allow list. The administrative account was not added to it, so operator access was removed at the same moment the honeypot was armed, and the effect only surfaced two days later during recovery. Any deliberate weakening for detection engineering or honeypot work should include an access-preservation check and a verified out-of-band recovery path before the change is made.

3. **Do not apply long suppression windows to low-volume, high-value detections.** `Final-MySQL-AN` was silenced for 24 hours by a single alert on benign local activity, and the compromise landed sixteen hours into that window. Suppression exists to control alert fatigue on noisy rules; a rule that fires twice in three days is not noisy. Where noise control is needed, scope the query so benign activity cannot match it, or use incident grouping rather than halting execution.

4. **Remove database ports from direct internet exposure.** Require private endpoint, VPN or bastion with IP allow-listing. This was the entry path on both 10 and 11 September, and it alone would have prevented the entire incident. Forty eight distinct external addresses established accepted inbound connections during the first exposure window, the first within fourteen minutes of the port becoming reachable.

5. **Verify that detections create incidents, not just that they return rows.** A rule confirmed quiet against a clean baseline was never confirmed loud against a positive one. Deploy detections with a controlled test event and verify the full path through to an incident with entities populated. A rule that matches but produces no incident is indistinguishable from no rule at all.

6. **Lock down MySQL privileges.** No `'root'@'%'`, no wildcard-host superusers, accounts scoped to known application hosts. Alert on `CREATE USER`, `GRANT ALL`, and `DROP DATABASE`. Rotate credentials as a containment action.

7. **Treat application-layer logging as a primary control.** Endpoint detection had zero visibility because nothing observable happened at the endpoint layer. Defender operated correctly and had nothing to report. Without the MySQL general log shipped via the DCR, this attack would have been discovered only when someone noticed missing data.

8. **Deploy real-time detection for mass DDL and bulk reads.** Sequential `DROP TABLE`, `CREATE TABLE` matching ransom-note naming, and `SQL_NO_CACHE` bulk reads are the exfiltration and impact signatures. A rule on successful DB authentication from a non-RFC1918 address would have fired at 16:16:08, four minutes twenty seven seconds before destruction began.

9. **Verify offline, tested backups with restore drills.** The one optional step in the exercise was the only one that would have changed the outcome. Recovery is now a rebuild of empty structure.

10. **Collect the post-incident forensic package early, and before any reboot.** The two investigation packages' Security event logs do not overlap: coverage runs Sep 08 15:12 to Sep 10 00:36, then Sep 10 18:46 to Sep 11 13:58. The entire compromise and the isolation itself fall in an **18 hour 9 minute gap** that no log covers, because the records had rolled out of the live log by collection time.

11. **Act on standing exposure findings.** Defender TVM already flagged "Reduce unnecessary inbound internet exposure on internet-facing devices" and "Update Oracle Mysql" for this host before the compromise. The signal existed and was not acted on.

---

*All data referenced is synthetic. No real personal or financial information was involved.*
