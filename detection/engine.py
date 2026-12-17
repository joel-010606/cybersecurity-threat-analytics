"""Runs all enabled rules, stores alerts (with evidence + confidence) and builds suspicious_ips.
No single indicator marks an IP 'Suspicious': that needs >= 2 independent rule types."""
import hashlib
import logging

import pandas as pd

import config
from database import db
from detection.base import Context, confidence_label
from detection.rules import (brute_force, critical_cve, off_hours_login, password_spray, port_scan,
                             success_after_failures, ti_match, traffic_anomaly)

log = logging.getLogger(__name__)
RULES = [brute_force, success_after_failures, password_spray, port_scan, ti_match,
         off_hours_login, traffic_anomaly, critical_cve]
WEIGHT = {"Critical": 40, "High": 25, "Medium": 12, "Low": 5, "Informational": 1}


def _load(table, time_col="event_time"):
    df = db.read_sql(f"SELECT * FROM {table}")
    if time_col in df:
        df[time_col] = pd.to_datetime(df[time_col], utc=True)
    for c in ("src_port", "dst_port"):
        if c in df:
            df[c] = pd.to_numeric(df[c], errors="coerce").astype("Int64")
    return df


def load_context() -> Context:
    return Context(_load("authentication_logs"), _load("network_events"),
                   db.read_sql("SELECT * FROM threat_intelligence"),
                   db.read_sql("SELECT * FROM vulnerability_records"),
                   pd.Timestamp.now(tz="UTC"))


def _build_suspicious(ctx: Context, alerts) -> pd.DataFrame:
    by_ip = {}
    for a in alerts:
        if a.src_ip and a.severity != "Informational":      # informational alerts stay alerts, not IP profiles
            by_ip.setdefault(a.src_ip, []).append(a)
    rows = []
    for ip, al in by_ip.items():
        rules = {}
        for a in al:
            rules[a.rule_id] = max(rules.get(a.rule_id, 0), WEIGHT[a.severity])
        risk = min(100, sum(rules.values()))
        suspicious = len(rules) >= 2 and risk >= 25
        conf = max(a.confidence for a in al)
        if suspicious:
            conf = min(98, conf + 8 * (len(rules) - 1))
        f = ctx.auth[(ctx.auth["src_ip"] == ip) & (ctx.auth["status"] == "failure")]
        n = ctx.net[ctx.net["src_ip"] == ip]
        ti = ctx.ti[ctx.ti["indicator"] == ip]
        times = [t for a in al for t in (a.first_event_time, a.last_event_time) if t]
        rows.append({
            "ip": ip, "classification": "Suspicious" if suspicious else "Watchlist",
            "risk_score": risk, "confidence": conf,
            "first_seen": min(times) if times else None, "last_seen": max(times) if times else None,
            "failed_logins": len(f), "distinct_users": f["username"].nunique(),
            "targets_probed": (n["dst_ip"] + ":" + n["dst_port"].astype(str)).nunique() if len(n) else 0,
            "ti_score": int(ti["score"].max()) if len(ti) else None,
            "rules_triggered": ", ".join(sorted(rules)),
            "evidence": " | ".join(a.evidence for a in al)[:1500],
            "data_origin": pd.Series([a.data_origin for a in al]).mode().iat[0],
            "updated_at": pd.Timestamp.now(tz="UTC").strftime("%Y-%m-%d %H:%M:%S"),
        })
    return pd.DataFrame(rows)


def run(cfg: dict | None = None) -> dict:
    cfg = cfg or config.RULES
    ctx = load_context()
    alerts = []
    for mod in RULES:
        rc = cfg.get(mod.RULE_ID, {})
        if not rc.get("enabled", True):
            continue
        try:
            found = mod.detect(ctx, rc)
            log.info("rule %s -> %d alert(s)", mod.RULE_ID, len(found))
            alerts += found
        except Exception:
            log.exception("rule %s failed", mod.RULE_ID)
    now = pd.Timestamp.now(tz="UTC").strftime("%Y-%m-%d %H:%M:%S")
    rows = []
    for a in alerts:
        key = a.dedupe_key or f"{a.src_ip}|{a.host}|{(a.first_event_time or '')[:10]}"
        rows.append({"created_at": now, "rule_id": a.rule_id, "rule_name": a.rule_name,
                     "severity": a.severity, "confidence": a.confidence,
                     "confidence_label": confidence_label(a.confidence), "src_ip": a.src_ip,
                     "host": a.host, "evidence": a.evidence, "first_event_time": a.first_event_time,
                     "last_event_time": a.last_event_time, "data_origin": a.data_origin,
                     "dedupe_hash": hashlib.sha256(f"{a.rule_id}|{key}".encode()).hexdigest()})
    db.upsert_alerts(rows)
    sus = _build_suspicious(ctx, alerts)
    db.replace_suspicious_ips(sus)
    return {"alerts": len(rows), "suspicious_ips": int((sus["classification"] == "Suspicious").sum()) if len(sus) else 0}
