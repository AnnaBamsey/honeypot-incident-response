# Honeypot Incident Response: MySQL Ransom Attack

In this project, I exposed a Windows 11 VM running MySQL to the internet as a honeypot in Azure, monitored it with Microsoft Sentinel and Defender for Endpoint, and then ran a full incident response when an automated ransomware operation compromised the database.

**What happened:** an attacker logged in with a weak MySQL root credential, read all 23 tables across 3 databases, planted ransom notes demanding 0.016 BTC, and dropped every table. It took **5 minutes 52 seconds** from first login to complete data destruction, and the destruction itself took **84 seconds**.

**What I found:** the Windows host itself was **not** compromised. I confirmed this by comparing investigation packages from before and after the attack. I also found why no alert fired: my Sentinel rule for this exact attack was paused by a 24 hour suppression setting triggered by my own earlier test activity.

<hr>

## Technology Utilized

- **Microsoft Sentinel**: log analytics, KQL hunting, analytics rules, workbook
- **Microsoft Defender for Endpoint**: device isolation, investigation packages, device timeline
- **Azure**: Windows 11 VM, Network Security Groups, Bastion, data collection rule for MySQL logs
- **MySQL 8.0**: audit and general logs as the main evidence source

<hr>

## Key Results

| Item | Result |
|---|---|
| Attack type | Ransomware / double extortion (data read, then destroyed) |
| Entry point | MySQL root account with password `root`, open on TCP/3306 |
| Data affected | 23 tables across 3 databases, all dropped |
| Data leaving the host | 3.96 MB, confirmed by network flow logs |
| Time to destruction | 5 min 52 sec from first login |
| External hosts that connected | 48 in the first exposure window |
| Host (Windows) compromise | None, confirmed with high confidence |
| How it was detected | Manual log review, not an alert |

<hr>

## Attack Origins

Every external host that reached the honeypot, mapped from my Sentinel workbook. The second map shows the most interesting finding: RDP was open to the internet with a blank password Guest account, 18 external hosts connected, and there were **zero successful logons**. The attacker walked past an open door and went through the database instead.

![Attack origins, inbound connections](figures/panel1-attack-origins-inbound.png)

![Windows logon attempt origins](figures/panel2-windows-logon-origins.png)

<hr>

## Response Steps

1. Spotted the attack through manual review of the MySQL audit logs and read the ransom note left in the database.
2. Isolated the device in Defender for Endpoint.
3. Released isolation briefly to collect a post attack investigation package, then isolated it again.
4. Compared the before and after packages and ruled out any compromise of the Windows host.
5. Added an inbound Deny rule on the VM's network security group to close the exposure for good.
6. Deallocated the VM to remove the remaining attack surface.

No payment was made and there was no contact with the attacker.

<hr>

## Top Lessons Learned

1. **Fix the root cause before releasing containment.** While isolation was released, 7 external hosts reached the VM and two logged in successfully.
2. **Don't put long suppression windows on rare, high value detections.** That single setting is why no alert fired.
3. **Never expose database ports directly to the internet.** This alone would have prevented the whole incident.
4. **Test detections all the way to an incident**, not just whether the query returns rows.
5. **Application logs matter.** Defender saw nothing because nothing happened at the endpoint level. The MySQL logs told the whole story.

The full list of 11 recommendations is in the incident report.

<hr>

## Project Files

| File | What it is |
|---|---|
| [Incident Report](reports/IR-2026-0910-01-incident-report.md) | Full incident report: timeline, IOCs, impact, root cause, response and lessons learned |
| [Host Forensics Report](reports/DFIR-2026-0910-01-host-forensics.md) | Before and after investigation package comparison |
| [KQL Queries](queries/helper-queries-corp-db01-an.md) | The hunting queries I used in Sentinel |
| [Sentinel Workbook](geomap-workbook-corp-db01-an-v2-PUBLISH.json) | Attack origins geomap workbook (importable JSON) |

<hr>

*All data in this lab is synthetic. No real personal or financial information was involved.*
