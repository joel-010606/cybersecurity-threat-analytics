# Cybersecurity Threat Analytics Dashboard

A small Security Operations Center (SOC) style analytics platform built with Python. It collects authentication logs,
authorised lab network traffic and public threat-intelligence feeds, stores them in a SQL database, detects suspicious
activity with configurable rules (each alert carries **evidence** and a **confidence level**), and presents the results
in an interactive Streamlit dashboard and a Power BI-ready dataset.

> **Authorised use only.** Monitor only systems and networks you own or have explicit permission to analyse.
> This is an academic project, not a production security product.

## Screenshots

### Real data (lab laptop: Wi-Fi capture, Windows logins, CISA feed)
![Overview](docs/screenshots/real_01_overview.png)
*Overview with real events.*

![Threat monitoring](docs/screenshots/real_02_threat_monitoring.png)
*Alert list with evidence, confidence and triage status.*

![IP intelligence](docs/screenshots/real_03_ip_intelligence.png)
*Source IP risk scoring. A single rule only reaches "Watchlist".*

![Login analytics](docs/screenshots/real_04_login_analytics.png)
*Failed versus successful logins from Windows Security events.*

![Network analytics](docs/screenshots/real_05_network_analytics.png)
*Protocol mix and traffic from a Wireshark capture.*

![Vulnerability analytics](docs/screenshots/real_06_vulnerability_analytics.png)
*CISA Known Exploited Vulnerabilities and NVD CVEs with CVSS scores.*

![Reports](docs/screenshots/real_07_reports.png)
*Filtered event export to CSV.*

### Simulated test data (detection-rule demonstration)
![Simulated overview](docs/screenshots/sim_01_overview.png)
*Simulated test data, not real activity. Every rule firing.*

![Simulated threat monitoring](docs/screenshots/sim_02_threat_monitoring.png)
*Simulated alerts with severity, confidence and evidence.*

![Simulated IP intelligence](docs/screenshots/sim_03_ip_intelligence.png)
*Simulated attackers classified as Suspicious (two or more rules agree).*

### Power BI report
![Power BI - real events](docs/screenshots/powerbi_01_real_events.png)
*Origin slicer on historical: real events and logins.*

![Power BI - vulnerabilities](docs/screenshots/powerbi_02_vulnerabilities.png)
*Origin slicer on live: CISA known-exploited vulnerabilities.*

![Power BI - simulated](docs/screenshots/powerbi_03_simulated.png)
*Origin slicer on simulated: suspicious IPs and alert severity.*

### Pipeline and tests
![Pipeline run](docs/screenshots/pipeline_run.png)
*Collector status and detection results from one pipeline run.*

![Test results](docs/screenshots/test_results.png)
*Automated tests passing.*

> Screenshots named `sim_` or marked simulated use generated test data, not real activity.
> Personal identifiers (host name, account name, home network addresses) are redacted.

## Features

- **Collection:** Linux sshd logs, Windows logon events, Zeek `conn.log`, Wireshark CSV, AbuseIPDB, AlienVault OTX,
  CISA KEV and the NVD CVE API.
- **Processing:** timestamp normalisation (UTC), IP validation, duplicate removal, structured tables.
- **Detection:** 8 configurable rules with severity levels (Critical, High, Medium, Low, Informational),
  evidence text and confidence. No single indicator marks an IP as malicious.
- **Analytics:** totals, failed/successful logins, unique and suspicious IPs, severity distribution,
  most frequent alerts, events by hour/day/week, top hosts, trends.
- **Dashboard:** 7 pages, dark SOC theme, search and filters, auto-refresh, collector status, alert triage.
- **Reporting:** CSV export of filtered events, text summary, six flat CSV views for Power BI.

## Architecture

```
Data sources -> collectors/ -> processing/ (clean, validate, dedupe) -> database/ (SQLite)
             -> detection/ (rules + correlation) -> analytics/ -> Streamlit (app.py) / Power BI
```

## Data origin is always labelled

Every row carries a `data_origin` tag, and the dashboard sidebar filters by it:

| Tag | Meaning |
|---|---|
| 🟢 **live** | Read from the sources configured in `.env`, or fetched from the internet feeds |
| 🟡 **historical** | Real files you imported with `--origin historical` (for example a Wireshark export) |
| 🧪 **simulated** | Generated test data. A warning banner appears whenever it is included |

Nothing is simulated unless you click *Load SIMULATED test data* or run `--simulate`.

## Requirements

| Tool | Purpose |
|---|---|
| Python 3.10 or newer | Runs everything (tested with pandas 2 and pandas 3) |
| VS Code (Python extension) | Editing and running |
| Git and a GitHub account | Version control |
| Wireshark (optional) | Capture lab network traffic |
| Power BI Desktop (optional, Windows) | Build the Power BI report |
| Free API keys (optional) | AbuseIPDB, AlienVault OTX, NVD |

Python libraries (installed by one command): pandas, numpy, requests, python-dotenv, streamlit, plotly, tzdata, pytest.

## Install (Windows PowerShell, from the project folder)

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```

On Linux or macOS use `source .venv/bin/activate` and `cp .env.example .env`.
If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.

## Quick start

```powershell
python -m pytest                      # all tests should pass
python pipeline.py --simulate         # load SIMULATED test data (once per database)
streamlit run app.py                  # dashboard at http://localhost:8501
```

## Using real data

```powershell
python pipeline.py --once                    # sources configured in .env, plus internet feeds
python pipeline.py --once --no-feeds         # skip internet feeds
python pipeline.py --loop --interval 300     # keep collecting every 5 minutes (second terminal)

# import files you already have
python pipeline.py --once --no-feeds --origin historical --import-wireshark data\capture.csv
python pipeline.py --once --no-feeds --origin historical --import-windows win_auth.csv
python pipeline.py --once --no-feeds --origin historical --import-auth auth.log --import-zeek conn.log
```

### Data sources

| Source | How to enable |
|---|---|
| Linux sshd logs | `AUTH_LOG_PATH=/var/log/auth.log` (needs read permission) |
| Windows logons | Export events 4624/4625 to CSV (below) and set `WINDOWS_EVENTS_CSV` or use `--import-windows` |
| Zeek | `ZEEK_CONN_LOG=path/to/conn.log` (TSV or JSON) |
| Wireshark | See below |
| AbuseIPDB, OTX, NVD | Free keys in `.env`: `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, optional `NVD_API_KEY` |
| CISA KEV | Public, no key |

**Wireshark export:** capture on your own network, then **View > Time Display Format > UTC Date and Time of Day**,
filter with `ip or ipv6`, and use **File > Export Packet Dissections > As CSV** (All packets, Displayed).
The time format step is required; relative seconds are rejected.

**Windows login export** (PowerShell as Administrator):

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625} -MaxEvents 5000 | ForEach-Object {
  $x=[xml]$_.ToXml(); $d=@{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' }
  [pscustomobject]@{TimeCreated=$_.TimeCreated.ToUniversalTime().ToString('o'); EventId=$_.Id
    Computer=$_.MachineName; User=$d['TargetUserName']; IpAddress=$d['IpAddress']} } |
  Export-Csv win_auth.csv -NoTypeInformation
```

Local Windows sign-ins have no network source, so they appear as `127.0.0.1`.

API politeness: lookups are capped per run (`config.py`), cached for 24 hours, retried with back-off and stop cleanly
on HTTP 429. Only public IPs that appear in your own events are sent to reputation services; usernames and log text
are never sent.

## Detection rules (thresholds are editable in `config.py`)

| Rule | Fires when | Severity |
|---|---|---|
| `brute_force` | 10 or more failures from one IP within 5 minutes | Medium, High (30+) |
| `success_after_failures` | A success after 5 or more failures from the same IP within 15 minutes | High, Critical (10+) |
| `password_spray` | 8 or more distinct usernames from one IP within 10 minutes | High |
| `port_scan` | 25 or more distinct host:port targets within 2 minutes | Medium, High (100+) |
| `ti_match` | IP listed in AbuseIPDB or OTX above `min_score` | Low to High by score |
| `off_hours_login` | Successful login during quiet hours | Informational, Low |
| `traffic_anomaly` | Hourly volume is a robust-z outlier (6 or more) and at least 10 MB | Medium |
| `critical_cve` | Recent CISA KEV entry or CVSS 9.0 or higher | Medium to Critical |

Each alert stores **evidence text**, a **confidence** (0-100, shown as Low/Medium/High) and a triage **status**
(Open, Investigating, Resolved, False Positive). An IP is classified **Suspicious** only when two or more independent
rule types agree; a single indicator yields **Watchlist**. Confidence is a transparent heuristic, not a probability,
and feed listings or CVE entries are context, not proof of compromise.

## Database

| Table | Purpose |
|---|---|
| `security_events` | Unified event stream (primary table) |
| `authentication_logs`, `network_events` | Detail tables linked by `event_id` |
| `threat_intelligence` | IP reputation results |
| `suspicious_ips` | Per-IP risk score, confidence and evidence |
| `vulnerability_records` | CVEs from CISA KEV and NVD |
| `security_alerts` | Detections with severity, confidence, status |
| `collector_runs` | Last status of each data source |

Six `vw_*` views feed Power BI. Indexes cover time, source IP, host and severity. A unique `dedupe_hash` makes
re-importing the same file safe.

## Power BI

See [`docs/powerbi_guide.md`](docs/powerbi_guide.md) for the connection, data model, DAX measures, visual layout and
refresh options. Each pipeline run refreshes the CSV views in `data/powerbi/`.

## Project layout

```
cybersecurity-threat-analytics/
  app.py              Streamlit dashboard entry
  pipeline.py         collection, cleaning, detection runner
  config.py           settings and rule thresholds
  collectors/         one module per data source
  processing/         cleaning and ingestion
  detection/          engine and one file per rule (rules/)
  analytics/          metrics and queries
  database/           schema and data access
  dashboards/         one module per dashboard page
  reports/            CSV export, summary, Power BI export
  tests/              automated tests
  docs/               guides and screenshots
```

## Security and privacy

- API keys live only in `.env` (git-ignored) and are never logged.
- Incoming data is validated; invalid IPs and timestamps are dropped.
- Personal data is limited to what the logs already contain (account names, IP addresses).
- Real captures and exports (`capture.csv`, `win_auth.csv`, `auth.log`, `*.db`) are git-ignored.

## Troubleshooting

| Problem | Fix |
|---|---|
| `requirements.txt` not found | Your terminal is in the wrong folder. `cd` into the project folder first. |
| Vulnerability page is empty | Tick 🟢 **live** in *Data origin*. CISA data is tagged live. |
| Wireshark import rejects the file | Set the time format to *UTC Date and Time of Day* and export again. |
| Counts look doubled | Each *Load SIMULATED test data* click adds a new batch. Delete `data\security.db*` to start clean. |
| Want clean demo screenshots | `$env:DB_PATH="data\demo.db"` then `python pipeline.py --simulate` and `streamlit run app.py`. |
| NVD shows `ConnectionError` | NVD is often slow. Raise `HTTP_TIMEOUT` in `config.py` and retry later. |
| No alerts on real data | Normal browsing does not look like an attack. Rules only fire above their thresholds. |

## Known limitations

- Near-real-time through periodic collection, not a true live stream.
- SQLite only; PostgreSQL would need small DDL changes (`AUTOINCREMENT`, `datetime('now')`).
- Log files are re-read in full each run; very large files will be slow.
- Detection is rule-based and needs threshold tuning for each environment.
- Dashboard auto-refresh re-reads the database; new data arrives through the collection button or `pipeline.py --loop`.