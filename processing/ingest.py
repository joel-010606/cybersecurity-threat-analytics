"""Turn cleaned frames into rows in security_events + detail tables."""
import pandas as pd

from database import db


def ingest_auth(clean: pd.DataFrame, source: str, origin: str) -> int:
    if clean.empty:
        return 0
    ev = pd.DataFrame({
        "event_time": clean["event_time"], "source": source, "category": "authentication",
        "event_type": clean["status"].map({"success": "login_success", "failure": "login_failed"}),
        "severity": "Informational", "host": clean["host"], "src_ip": clean["src_ip"],
        "dst_ip": None, "username": clean["username"],
        "message": clean["method"] + " login " + clean["status"],
        "data_origin": origin, "dedupe_hash": clean["dedupe_hash"],
    })
    n = db.insert_ignore("security_events", ev)
    db.insert_ignore("authentication_logs", clean.assign(data_origin=origin))
    db.link_events()
    return n


def ingest_network(clean: pd.DataFrame, source: str, origin: str) -> int:
    if clean.empty:
        return 0
    ev = pd.DataFrame({
        "event_time": clean["event_time"], "source": source, "category": "network",
        "event_type": "network_connection", "severity": "Informational",
        "host": clean["host"], "src_ip": clean["src_ip"], "dst_ip": clean["dst_ip"],
        "username": None,
        "message": clean["protocol"] + " " + clean["src_ip"] + " -> " + clean["dst_ip"]
                   + ":" + clean["dst_port"].astype(object).fillna("").astype(str),
        "data_origin": origin, "dedupe_hash": clean["dedupe_hash"],
    })
    n = db.insert_ignore("security_events", ev)
    db.insert_ignore("network_events", clean.assign(data_origin=origin))
    db.link_events()
    return n
