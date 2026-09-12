# Helper Queries: CORP-DB01-AN

Corrected from the Cyber Defense Final helper sheet. Device name, timestamps and
window bounds set to this incident. Four substantive query fixes are marked and
explained at the bottom.

**Device:** `corp-db01-an`
**Incident:** CDF-2026-0910-DB01
**All times UTC.** Advanced Hunting renders results in Eastern Time, so set the
display to UTC before screenshotting or the results will not match the report.

## Window anchors

| Anchor | UTC |
|---|---|
| `'root'@'%'` created, host effectively vulnerable | 2026-09-10T00:33:09Z |
| First compromise, credential validated | 2026-09-10T16:16:08Z |
| Isolated | 2026-09-10T18:14:25Z |
| Isolation released | 2026-09-11T13:52:00Z |
| Re-isolated | 2026-09-11T14:54:50Z |

---

## 1. MySQL authentication, successes and failures separated

```kql
let MyDevice = "corp-db01-an";
let WindowStart = datetime(2026-09-10T00:33:09Z);
let WindowEnd   = datetime(2026-09-11T15:00:00Z);
let FailedConnections =
    MySQLAudit_CL
    | where TimeGenerated between (WindowStart .. WindowEnd)   // FIX 1
    | extend RawData = replace_string(RawData, "\t", " ")
    | extend DeviceName = extract(@"/([^/]+)$", 1, _ResourceId)  // FIX 2
    | where DeviceName =~ MyDevice
    | where RawData contains "Access denied"                     // FIX 3
    | extend ConnectionId = extract(@"^\S+\s+(\d+)\s+Connect", 1, RawData)
    | distinct ConnectionId;
MySQLAudit_CL
| where TimeGenerated between (WindowStart .. WindowEnd)
| extend RawData = replace_string(RawData, "\t", " ")
| extend DeviceName = extract(@"/([^/]+)$", 1, _ResourceId)
| where DeviceName =~ MyDevice
| where RawData has "Connect"
| extend ConnectionId = extract(@"^\S+\s+(\d+)\s+Connect", 1, RawData)
| extend ActionType = case(
    RawData contains "Access denied", "LogonFailure",
    ConnectionId in (FailedConnections), "Ignore",
    "LogonSuccess")
| where ActionType != "Ignore"
| extend Username  = replace_string(extract(@"(\S+)@", 1, RawData), "'", "")
| extend IpAddress = replace_string(extract(@"@'?([^'\s]+)", 1, RawData), "'", "")
| project TimeGenerated, DeviceName, Username, IpAddress, ActionType, ConnectionId, RawData
| order by TimeGenerated asc
```

## 2. Queries executed, full window

```kql
let MyDevice = "corp-db01-an";
let WindowStart = datetime(2026-09-10T00:33:09Z);
let WindowEnd   = datetime(2026-09-11T15:00:00Z);
MySQLAudit_CL
| where TimeGenerated between (WindowStart .. WindowEnd)
| extend RawData = replace_string(RawData, "\t", " ")
| extend DeviceName = extract(@"/([^/]+)$", 1, _ResourceId)
| where DeviceName =~ MyDevice
| where RawData has "Query"
| extend ActionType = "Query"
| extend Query = trim(@"\s+", tostring(split(RawData, "Query")[1]))
| project TimeGenerated, DeviceName, ActionType, Query, RawData
| order by TimeGenerated asc
```

## 3. Destruction window only, 84 seconds

```kql
let MyDevice = "corp-db01-an";
MySQLAudit_CL
| where TimeGenerated between (datetime(2026-09-10T16:15:00Z) .. datetime(2026-09-10T17:35:00Z))
| extend RawData = replace_string(RawData, "\t", " ")
| extend DeviceName = extract(@"/([^/]+)$", 1, _ResourceId)
| where DeviceName =~ MyDevice
| where RawData has "Query"
| extend Query = trim(@"\s+", tostring(split(RawData, "Query")[1]))
| project TimeGenerated, Query
| order by TimeGenerated asc
```

## 4. Second compromise, isolation release window

```kql
let MyDevice = "corp-db01-an";
MySQLAudit_CL
| where TimeGenerated between (datetime(2026-09-11T13:52:00Z) .. datetime(2026-09-11T14:54:50Z))
| extend RawData = replace_string(RawData, "\t", " ")
| extend DeviceName = extract(@"/([^/]+)$", 1, _ResourceId)
| where DeviceName =~ MyDevice
| where RawData has_any ("Connect", "Query")
| extend IpAddress = replace_string(extract(@"@'?([^'\s]+)", 1, RawData), "'", "")
| project TimeGenerated, IpAddress, RawData
| order by TimeGenerated asc
```

## 5. Windows logons against the VM

```kql
let MyDevice = "corp-db01-an";
DeviceLogonEvents
| where TimeGenerated between (datetime(2026-09-10T00:33:09Z) .. datetime(2026-09-11T15:00:00Z))
| where DeviceName startswith MyDevice                          // FIX 4
| where RemoteIPType == "Public"
| project TimeGenerated, RemoteIP, AccountName, DeviceName, ActionType, LogonType
| order by TimeGenerated asc
```

Drop `| where AccountName in~ ("administrator", "guest")` from the original. It
hides every other account that was tried, and the useful finding here is that
nothing succeeded at all, not just that those two failed.

## 6. IOC hunt across MySQL audit data

```kql
let MyDevice = "corp-db01-an";
MySQLAudit_CL
| where TimeGenerated between (datetime(2026-09-10T16:15:00Z) .. datetime(2026-09-10T17:35:00Z))
| extend RawData = replace_string(RawData, "\t", " ")
| extend DeviceName = extract(@"/([^/]+)$", 1, _ResourceId)
| where DeviceName =~ MyDevice
| where RawData contains "RECOVER_YOUR_DATA"
    or RawData contains "mat_server"
    or RawData contains "SQL_NO_CACHE"
    or RawData contains "max_allowed_packet"
| extend Indicator = case(
    RawData contains "RECOVER_YOUR_DATA", "Ransom note table",
    RawData contains "mat_server",        "Victim collision check",
    RawData contains "SQL_NO_CACHE",      "mysqldump full-table read",
                                          "Transfer-size probe")
| summarize Occurrences = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by Indicator
| order by First asc
```

---

## What changed and why

**FIX 1. `FailedConnections` had no time bound.** This is the important one. The
original subquery scans the whole table for that device across all history. Your
own finding is that MySQL connection IDs reset on service restart, so an ID from
a different day collides with an ID in your window and a genuine successful logon
gets silently classified `Ignore`. Bounding the subquery to the same window as
the outer query removes the collision. Without this fix the query under-reports
successes, which is the opposite of the error the helper was written to prevent.

**FIX 2. `split(_ResourceId, "/")[-1]` replaced with `extract`.** KQL does not
index dynamic arrays from the end the way Python does, so a negative index is not
a reliable way to take the last path segment. The `extract` form is what already
worked in your incident report, so it is the known-good version in your
workspace. Same change applied to the username and IP parsing, which used the
same pattern.

**FIX 3. `has` replaced with `contains` for `"Access denied"`.** Your own working
note says `has` matches whole terms and `contains` is needed for phrases and
underscore-separated strings. `"Access denied"` is a phrase and every indicator
in query 6 is underscore separated, so all of those use `contains`. Getting this
wrong returns zero rows and looks like a clean result.

**FIX 4. Device name matching.** The helper sheet warns that MDE truncates device
names, which is why the sample alternates between `corp-na01-fe123da` and
`corp-na01-fe123`. `corp-db01-an` is short enough that it is unlikely to be
truncated, and `DeviceName =~ "corp-db01-an"` already worked in your Sentinel
workbook. `startswith` on the `DeviceLogonEvents` query is defensive only. If it
returns nothing, run `DeviceLogonEvents | distinct DeviceName` and match what is
actually there.

**Also changed:** every open-ended `TimeGenerated > ...` became a bounded
`between`. Open-ended ranges will now pull in everything after the incident,
including your own eradication attempts on 11 and 12 September, which is how
analyst activity ends up miscounted as attacker activity. Sort order flipped to
ascending so results read in the same direction as your timeline.
