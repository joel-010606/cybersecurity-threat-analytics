import pipeline
from database import db


def _alerts():
    return db.read_sql("SELECT * FROM security_alerts")


def test_schema_has_all_tables(tmpdb):
    t = set(db.read_sql("SELECT name FROM sqlite_master WHERE type='table'")["name"])
    assert {"security_events", "authentication_logs", "network_events", "threat_intelligence",
            "suspicious_ips", "vulnerability_records", "security_alerts"} <= t


def test_simulated_end_to_end(tmpdb):
    out = pipeline.load_simulated(seed=1)
    a = _alerts()
    assert out["alerts"] == len(a) > 0
    rules = set(a["rule_id"])
    assert {"brute_force", "success_after_failures", "password_spray", "port_scan", "ti_match",
            "traffic_anomaly", "critical_cve"} <= rules
    assert (db.read_sql("SELECT data_origin FROM security_events")["data_origin"] == "simulated").all()
    crit = a[a["rule_id"] == "success_after_failures"].iloc[0]
    assert crit["severity"] == "Critical" and crit["src_ip"] == "198.51.100.23"
    assert (a["evidence"].str.len() > 20).all() and a["confidence"].between(0, 100).all()


def test_single_indicator_is_not_suspicious(tmpdb):
    pipeline.load_simulated(seed=1)
    s = db.read_sql("SELECT * FROM suspicious_ips").set_index("ip")
    assert s.loc["203.0.113.99", "classification"] == "Watchlist"      # port scan only
    assert s.loc["203.0.113.45", "classification"] == "Suspicious"     # brute force + TI match
    assert s.loc["203.0.113.45", "rules_triggered"].count(",") >= 1


def test_rerun_is_idempotent_and_keeps_status(tmpdb):
    pipeline.load_simulated(seed=1)
    n_ev = len(db.read_sql("SELECT 1 FROM security_events"))
    n_al = len(_alerts())
    aid = int(_alerts().iloc[0]["alert_id"])
    db.update_alert_status(aid, "Resolved")
    from detection import engine
    engine.run()
    assert len(_alerts()) == n_al and len(db.read_sql("SELECT 1 FROM security_events")) == n_ev
    assert db.read_sql("SELECT status FROM security_alerts WHERE alert_id=?", [aid]).iat[0, 0] == "Resolved"


def test_analytics_and_export(tmpdb):
    pipeline.load_simulated(seed=1)
    from analytics import metrics
    from reports import export
    k = metrics.kpis(["simulated"])
    assert k["failed_logins"] > 100 and k["suspicious_ips"] >= 3
    assert metrics.kpis(["live"])["total_events"] == 0                 # origin filter works
    assert not export.events_csv(metrics.filtered_events(["simulated"])).startswith(b"\n")
    assert "Security Analytics Summary" in export.summary_markdown(["simulated"])
