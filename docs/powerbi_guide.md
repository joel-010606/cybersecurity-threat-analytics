# Power BI dashboard - build & refresh guide

> A `.pbix` file is a binary produced by Power BI Desktop (Windows). It cannot be generated from Python,
> so this guide gives the exact data connection, model, DAX and visual layout to build it in ~30 minutes.

## 1. Prepare data
```bash
python pipeline.py --simulate        # or --once for real data
```
Every pipeline run refreshes six flat CSV views in `data/powerbi/`:
`vw_events, vw_alerts, vw_failed_logins, vw_network, vw_suspicious_ips, vw_vulnerabilities`.
The same six are SQL views inside `data/security.db`.

## 2. Connect (pick one)
**A. CSV folder (simplest, recommended):** Home -> Get data -> Folder -> select `data/powerbi/` -> Combine & Transform
(or load each CSV via Text/CSV). Set `event_time`, `created_at`, `*_event_time` to *Date/Time*.

**B. SQLite via ODBC (live from the database):** install the *SQLite3 ODBC Driver* (64-bit), create a System DSN
named `ThreatDB` pointing at `data\security.db`, then Get data -> ODBC -> `ThreatDB` -> select the six `vw_*` views.

## 3. Model
Create a `DimDate` table: `DimDate = CALENDAR(MIN(vw_events[event_date]), MAX(vw_events[event_date]))`.
Relate `DimDate[Date]` -> `vw_events[event_date]`, `vw_alerts[first_event_date]` (add a date column),
`vw_failed_logins[event_date]`, `vw_network[event_date]` (all many-to-one, single direction).
Relate `vw_suspicious_ips[ip]` -> `vw_alerts[src_ip]` (one-to-many).

## 4. DAX measures
```DAX
Total Events      = COUNTROWS(vw_events)
Critical Alerts   = CALCULATE(COUNTROWS(vw_alerts), vw_alerts[severity]="Critical",
                              NOT vw_alerts[status] IN {"Resolved","False Positive"})
Failed Logins     = CALCULATE(COUNTROWS(vw_failed_logins), vw_failed_logins[status]="failure")
Successful Logins = CALCULATE(COUNTROWS(vw_failed_logins), vw_failed_logins[status]="success")
Failure Rate      = DIVIDE([Failed Logins], [Failed Logins] + [Successful Logins])
Suspicious IPs    = CALCULATE(COUNTROWS(vw_suspicious_ips), vw_suspicious_ips[classification]="Suspicious")
Traffic MB        = DIVIDE(SUM(vw_network[bytes_total]), 1048576)
Known Exploited   = CALCULATE(COUNTROWS(vw_vulnerabilities), vw_vulnerabilities[known_exploited]=1)
```

## 5. Report page layout
| Visual | Fields |
|---|---|
| KPI cards (5) | Total Events, Critical Alerts, Suspicious IPs, Failed Logins, Failure Rate |
| Donut/bar - threat severity | Axis `vw_alerts[severity]`, Values count of `alert_id`; set colours Critical red -> Informational grey |
| Line - security events timeline | Axis `event_date`/`event_hour`, Values `Total Events`, Legend `category` |
| Clustered column - failed login analysis | Axis `event_hour`, Values `Failed Logins`, `Successful Logins` |
| Bar - top suspicious IPs | Axis `vw_suspicious_ips[ip]`, Values `risk_score` (Top N = 10) |
| Line/area - network activity | Axis `event_date`, Values `Traffic MB`, Legend `protocol` |
| Column - vulnerability severity | Axis `vw_vulnerabilities[severity]`, Values count of `cve_id`; card `Known Exploited` |
| Slicers | `data_origin`, `severity`, `host`, `status`, date range (DimDate) |

**Always include a `data_origin` slicer** and keep `simulated` unselected for real reporting.

## 6. Refreshing
* **Power BI Desktop:** Home -> Refresh (re-reads the CSVs/ODBC). Run `python pipeline.py --loop --interval 300` so the files stay current.
* **Automatic refresh in Power BI Service:** publish the report, then configure *Scheduled refresh*. Because the data lives on
  your machine you must install the **On-premises data gateway (personal mode is enough)**, keep the PC on and the pipeline running,
  and add the data source credentials. Pro licences allow up to 8 refreshes/day (Premium/PPU 48).
  Power BI is a scheduled-refresh tool, not a true real-time stream - use the Streamlit app for sub-minute monitoring.
