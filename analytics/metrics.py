"""Analytics engine: every function takes the selected data origins and returns a DataFrame/dict."""
import pandas as pd

from database import db


def _w(origins, extra=""):
    ph = ",".join("?" * len(origins)) or "''"
    return f"data_origin IN ({ph})" + (f" AND {extra}" if extra else ""), list(origins)


def _q(sql_tpl, origins, table_extra=""):
    w, p = _w(origins, table_extra)
    return db.read_sql(sql_tpl.format(w=w), p)


def _scalar(sql, p):
    return db.read_sql(sql, p).iat[0, 0]


def kpis(origins) -> dict:
    w, p = _w(origins)
    wf, pf = _w(origins, "status='failure'")
    wo, po = _w(origins, "status='success'")
    wc, pc = _w(origins, "severity='Critical' AND status NOT IN ('Resolved','False Positive')")
    ws, ps = _w(origins, "classification='Suspicious'")
    return {
        "total_events": int(_scalar(f"SELECT COUNT(*) FROM security_events WHERE {w}", p)),
        "failed_logins": int(_scalar(f"SELECT COUNT(*) FROM authentication_logs WHERE {wf}", pf)),
        "successful_logins": int(_scalar(f"SELECT COUNT(*) FROM authentication_logs WHERE {wo}", po)),
        "unique_src_ips": int(_scalar(f"SELECT COUNT(DISTINCT src_ip) FROM security_events WHERE src_ip IS NOT NULL AND {w}", p)),
        "suspicious_ips": int(_scalar(f"SELECT COUNT(*) FROM suspicious_ips WHERE {ws}", ps)),
        "critical_alerts": int(_scalar(f"SELECT COUNT(*) FROM security_alerts WHERE {wc}", pc)),
        "open_alerts": int(_scalar(f"SELECT COUNT(*) FROM security_alerts WHERE status IN ('Open','Investigating') AND {w}", p)),
        "last_event": _scalar(f"SELECT MAX(event_time) FROM security_events WHERE {w}", p),
    }


def severity_distribution(origins):
    return _q("SELECT severity, COUNT(*) AS alerts FROM security_alerts WHERE {w} GROUP BY severity", origins)


def top_alert_rules(origins, n=10):
    return _q("SELECT rule_name, COUNT(*) AS alerts FROM security_alerts WHERE {w} "
              f"GROUP BY rule_name ORDER BY alerts DESC LIMIT {int(n)}", origins)


def events_by_period(origins, period="hour"):
    expr = {"hour": "strftime('%Y-%m-%d %H:00', event_time)", "day": "date(event_time)",
            "week": "strftime('%Y-W%W', event_time)"}[period]
    return _q(f"SELECT {expr} AS period, category, COUNT(*) AS events FROM security_events "
              "WHERE {w} GROUP BY period, category ORDER BY period", origins)


def top_hosts(origins, n=10):
    return _q("SELECT host, COUNT(*) AS events, SUM(event_type='login_failed') AS failed_logins "
              f"FROM security_events WHERE host IS NOT NULL AND {{w}} GROUP BY host ORDER BY events DESC LIMIT {int(n)}", origins)


def alert_trend(origins):
    return _q("SELECT date(COALESCE(last_event_time, created_at)) AS day, severity, COUNT(*) AS alerts "
              "FROM security_alerts WHERE {w} GROUP BY day, severity ORDER BY day", origins)


def alerts(origins):
    return _q("SELECT alert_id, severity, rule_name, src_ip, host, confidence, confidence_label, status, "
              "first_event_time, last_event_time, data_origin, evidence FROM security_alerts WHERE {w} "
              "ORDER BY CASE severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 "
              "WHEN 'Low' THEN 4 ELSE 5 END, last_event_time DESC", origins)


def suspicious_ips(origins):
    return _q("SELECT * FROM suspicious_ips WHERE {w} ORDER BY risk_score DESC", origins)


def ip_detail(ip):
    return {"ti": db.read_sql("SELECT source, score, reports, country, details, fetched_at, data_origin "
                              "FROM threat_intelligence WHERE indicator=?", [ip]),
            "alerts": db.read_sql("SELECT severity, rule_name, confidence_label, status, evidence "
                                  "FROM security_alerts WHERE src_ip=?", [ip])}


def login_trend(origins):
    return _q("SELECT strftime('%Y-%m-%d %H:00', event_time) AS period, status, COUNT(*) AS attempts "
              "FROM authentication_logs WHERE {w} GROUP BY period, status ORDER BY period", origins)


def top_failed_ips(origins, n=15):
    return _q("SELECT src_ip, COUNT(*) AS failures, COUNT(DISTINCT username) AS users_targeted, "
              "MIN(event_time) AS first_seen, MAX(event_time) AS last_seen FROM authentication_logs "
              f"WHERE status='failure' AND src_ip IS NOT NULL AND {{w}} GROUP BY src_ip ORDER BY failures DESC LIMIT {int(n)}", origins)


def top_targeted_users(origins, n=10):
    return _q("SELECT username, COUNT(*) AS failures FROM authentication_logs WHERE status='failure' "
              f"AND {{w}} GROUP BY username ORDER BY failures DESC LIMIT {int(n)}", origins)


def protocol_distribution(origins):
    return _q("SELECT protocol, COUNT(*) AS connections, SUM(bytes_total) AS bytes FROM network_events "
              "WHERE {w} GROUP BY protocol ORDER BY connections DESC", origins)


def traffic_volume(origins):
    return _q("SELECT strftime('%Y-%m-%d %H:00', event_time) AS period, SUM(bytes_total)/1048576.0 AS mb, "
              "COUNT(*) AS connections FROM network_events WHERE {w} GROUP BY period ORDER BY period", origins)


def top_talkers(origins, n=10):
    return _q("SELECT src_ip, COUNT(*) AS connections, COUNT(DISTINCT dst_ip||':'||dst_port) AS distinct_targets, "
              f"SUM(bytes_total)/1048576.0 AS mb FROM network_events WHERE {{w}} GROUP BY src_ip ORDER BY mb DESC LIMIT {int(n)}", origins)


def top_dst_ports(origins, n=10):
    return _q("SELECT dst_port, COUNT(*) AS connections FROM network_events WHERE dst_port IS NOT NULL "
              f"AND {{w}} GROUP BY dst_port ORDER BY connections DESC LIMIT {int(n)}", origins)


def vulnerabilities(origins):
    return _q("SELECT cve_id, cvss_score, severity, known_exploited, vendor, product, "
              "COALESCE(published, date_added) AS reference_date, description, source, data_origin "
              "FROM vulnerability_records WHERE {w} ORDER BY known_exploited DESC, cvss_score DESC", origins)


def critical_vuln_trend(origins):
    return _q("SELECT date(COALESCE(published, date_added)) AS day, COUNT(*) AS critical_cves "
              "FROM vulnerability_records WHERE cvss_score>=9 AND {w} GROUP BY day ORDER BY day", origins)


def filtered_events(origins, start=None, end=None, severities=None, categories=None, search="", limit=50000):
    w, p = _w(origins)
    sql, params = f"SELECT * FROM security_events WHERE {w}", p
    if start:
        sql += " AND event_time >= ?"; params.append(f"{start} 00:00:00")
    if end:
        sql += " AND event_time <= ?"; params.append(f"{end} 23:59:59")
    if severities:
        sql += f" AND severity IN ({','.join('?' * len(severities))})"; params += list(severities)
    if categories:
        sql += f" AND category IN ({','.join('?' * len(categories))})"; params += list(categories)
    if search:
        sql += " AND (src_ip LIKE ? OR dst_ip LIKE ? OR host LIKE ? OR username LIKE ? OR message LIKE ?)"
        params += [f"%{search}%"] * 5
    return db.read_sql(sql + f" ORDER BY event_time DESC LIMIT {int(limit)}", params)


def feed_status():
    return db.read_sql("""SELECT collector, status, rows_ingested, message, run_time FROM collector_runs
        WHERE run_id IN (SELECT MAX(run_id) FROM collector_runs GROUP BY collector) ORDER BY collector""")
