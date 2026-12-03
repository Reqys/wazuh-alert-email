# Wazuh alert emails for a SOC team

An **n8n workflow** that turns Wazuh alerts into emails a SOC team can act on at first glance:

- **Explains the alert.** Every email says what that kind of alert means, what usually causes it and what to check first, from a written catalog of the common Wazuh rules (316 rule IDs, about 55 kinds of alert, English and Turkish).
- **One email per incident, not per alert.** Everything from one source IP becomes one email, whatever the rules and systems. Alerts without a source IP are grouped by rule: the same rule on 40 servers is one email that lists the servers.
- **No floods.** After a group was emailed, more alerts of that group are held for 30 minutes and then sent as one update. If the level goes up in the meantime, the email goes out at once.
- **"Open in Wazuh" button.** Opens exactly those alerts in the dashboard's Threat Hunting view, with the query and time range filled in.
- **The right fields for each kind of alert.** File and changed attributes for file integrity, CVE, package and severity for vulnerabilities, event ID and account for Windows, the check for SCA, engines and link for VirusTotal, and so on.
- **Unknown rules still arrive.** A rule that is not in the catalog gets the facts and the raw log.
- **Nothing to install on the Wazuh manager.** The workflow reads new alerts from the Wazuh indexer every minute. If n8n or the mail server is down, it continues where it stopped.

Tested with **Wazuh 4.14** and **n8n 3.4**.

```
every minute ──▶ read new alerts (Wazuh indexer) ──▶ group ──▶ IP history ──▶ build emails ──▶ send ──▶ save position
```

## What an email contains

Subject: `[Level 12] 203.0.113.50 -> 2 systems: Multiple authentication failures followed by a success. (6 alerts, 3 rules)`
or, for a single alert, `[Level 12] web01: Multiple authentication failures followed by a success.`

1. A title in plain words, the level, and how many alerts, systems and rules are inside
2. The **Open in Wazuh** button
3. The facts of the most important alert (highest level, then newest): system, rule, time, source IP, user, MITRE ATT&CK, plus the fields that belong to that kind of alert
4. For a source IP, its history: `315 alerts on 4 system(s) (...); 315 in the last 24 hours; first seen 03/12, 11:51; successful logins: 8`
5. **What this alert means**: what it is, usual causes, what to check
6. **In this email**: the rules, the systems and the affected items (files, CVEs, users...) with counts, and one line of explanation for each other kind of rule in the group
7. The raw log, one per rule

## The alert catalog

`workflow/src/catalog.js` holds the descriptions. An alert gets the first entry that lists its rule ID; if none does, the first entry that shares one of its rule groups. All rule IDs were checked against the default Wazuh 4.14 ruleset.

| Area | Kinds of alert |
|---|---|
| Logins (SSH, PAM, FTP, mail, web) | success after many failures, brute force, unknown user, failed login, scans and probes, system account login, successful login |
| Privileges and accounts (Linux) | failed sudo/su, sudo/su used, attack followed by a new user, user and group changes, packages installed or removed, crontab changed |
| File integrity | file changed, file added or deleted, Windows registry changed |
| System | rootcheck anomalies, listening ports changed, disk full, agent disconnected or stopped, agent queue full, logs cleared, active response, generic syslog errors (rule 1002), promiscuous mode, out of memory, shutdown, kernel modules, failed services |
| Web | attack answered with 200, SQL injection / XSS / known exploits, scans, 4xx and 5xx errors |
| Windows | multiple logon failures and lockouts, logon failures, possible pass-the-hash, logons and RDP, Administrators group changed, account and group changes, audit policy and time changes, new services and scheduled tasks, service from the Windows root path, application and system errors, Defender, lsass access |
| Vulnerabilities and hardening | CVEs (23503–23506), solved CVEs, SCA / CIS checks |
| Malware | VirusTotal, ClamAV, Symantec, status messages |
| Network and others | Suricata, firewall drops, auditd, Docker, Postfix, MySQL, USB, arpwatch |
| Fallbacks by rule group | authentication, file integrity, web attacks, malware, accounts, Sysmon and PowerShell, sudo, availability, recon |

To add your own rules (100000+), copy an entry, put your rule IDs in `rules` and write the text, then run `python workflow/build.py`.

## Settings

Everything is in the workflow's first Code node, **Settings (edit me)**:

| Setting | Meaning |
|---|---|
| `from`, `to`, `cc` | Sender and the SOC team's addresses |
| `language` | `en` or `tr` |
| `min_level` | Wazuh `rule.level` (0–15) from which an alert is emailed (default 10) |
| `include_rules` | Rule IDs that are always emailed, whatever their level, e.g. `['5902']` for new users |
| `exclude_rules` | Rule IDs that are never emailed, e.g. `['1002']` |
| `repeat_minutes` | How long more alerts of an emailed group are held before the update email (default 30) |
| `max_emails_per_run` | More groups than this in one run go into one summary email (default 10) |
| `max_alerts_per_run` | How many alerts one run reads, highest level first (default 1000) |
| `dashboard_url` | Your Wazuh dashboard, e.g. `https://wazuh.yourcompany.com`. Empty = no button |
| `indexer.url`, `indexer.verify_tls` | Wazuh indexer URL; `verify_tls: false` for a default install's self-signed certificate |
| `indexer.lag_seconds` | Alerts need a few seconds to reach the indexer; each run reads up to now minus this (default 45) |
| `indexer.max_catchup_minutes` | After an outage, how far back the next run goes (default 60) |
| `indexer.history`, `indexer.lookback_days` | The source IP history line (default on, 7 days) |

## How it works

1. **Every minute** the workflow starts.
2. **Build alert query** reads the position of the last run from the workflow's static data and asks for the alerts since then with `rule.level >= min_level` (or in `include_rules`), highest level first.
3. **Read new alerts** runs the query on `wazuh-alerts-*`. If the indexer does not answer, nothing is sent and the next run reads the same time range again.
4. **Group alerts** puts alerts together (by source IP, otherwise by rule) and decides per group: email now, or hold because that group was emailed less than `repeat_minutes` ago. Held alerts are counted (rules, systems, affected items) and sent as one update when the time is up.
5. **Look up IP history** asks the indexer, in one query, what each source IP did in the last 7 days. If it fails, the emails go out without that line.
6. **Build emails** finds the catalog entry, builds the HTML and the dashboard link.
7. **Send email** sends them over SMTP.
8. **Save state** stores the new position and which groups were emailed. It only runs after every email was sent, so a failed run is repeated by the next one (you may get an email twice, you will not miss one).

Every run is in n8n under **Executions**; the output of *Save state* says how many alerts were read, emailed and held.

### Things to know

- An email arrives one to two minutes after the alert (the one-minute schedule plus `lag_seconds`).
- Grouping is by source IP or by rule. One incident that shows up as different rules without a common source IP still produces one email per rule.
- A group is held even if the new alerts are on other systems than the first email named; they are in the update at the latest 30 minutes later. Lower `repeat_minutes` if that is too long.
- If Wazuh and n8n are both down for longer than `max_catchup_minutes`, the alerts before that are skipped and the next run says so.
- The catalog explains the kind of alert, not your environment. It cannot know that an IP is your own scanner; use `exclude_rules` or tune the rule in Wazuh for that.
- Runs are saved in n8n once a minute. Set execution pruning (`EXECUTIONS_DATA_MAX_AGE`) to what you want to keep, and add an n8n error workflow so someone hears about failed runs.

## Setup

### 1. Import the workflow

In n8n (self-hosted, 1.x or newer): **Workflows → Import from file** → `workflow/wazuh-alert-email.json`. Then:

1. Open **Read new alerts (Wazuh indexer)** and create a *Basic Auth* credential for a read-only indexer user: in the Wazuh dashboard, *Indexer management → Security*, a role with cluster permission `cluster_composite_ops_ro` and index permission `read` on `wazuh-alerts-*`, mapped to a new internal user. Select the same credential in **Look up IP history (Wazuh indexer)**.
2. Open **Send email** and create an *SMTP* credential for your mail server.
3. Edit **Settings (edit me)**: `from`, `to`, `indexer.url`, `dashboard_url`.
4. **Publish** (activate) the workflow.

n8n must be able to reach the indexer on port 9200. Nothing changes on the Wazuh manager.

## Testing

Unit tests for the Code nodes (query, grouping, holding and updates, flood limit, emails in both languages, the dashboard link, the catalog), plain Node.js 18+, no n8n needed:

```bash
node tests/run-tests.js
```

The Code nodes live in `workflow/src/*.js`. After editing them, rebuild the workflow file with `python workflow/build.py`.

## Try it locally with Docker

The `lab/` folder adds n8n, [Mailpit](https://mailpit.axllent.org/) (catches the emails, so nothing is really sent) and a Wazuh agent called `web01` to the official [wazuh-docker](https://github.com/wazuh/wazuh-docker) single-node stack. It fires a fake SSH attack and writes sample alerts (file integrity on three servers, two CVEs, Windows logon failures, a VirusTotal hit, a custom rule) into the indexer.

First start Wazuh:

```bash
git clone -b v4.14.11 https://github.com/wazuh/wazuh-docker.git && cd wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```

Then, on Windows with Docker Desktop:

```powershell
cd lab
powershell -ExecutionPolicy Bypass -File setup.ps1          # options: -Language tr  -DashboardUrl https://localhost:8443
```

About two minutes later the emails are at http://localhost:8025.

- n8n: http://localhost:5678 (`admin@lab.example.com` / `Lab-only-pass-123`), runs under *Executions*
- Another attacker: `docker exec wazuh-alert-lab-web01-1 sh /simulate-attack.sh 198.51.100.23`
- The same rule on 40 servers: `powershell -File send-sample-alerts.ps1 -Flood 40`
- The samples again: `powershell -File send-sample-alerts.ps1` (held for 30 minutes, then one update email per group)

Remove the lab with `docker compose down -v` in `lab/`. Lab passwords are for the lab only.
