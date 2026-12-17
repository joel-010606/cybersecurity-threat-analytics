"""Collection -> cleaning -> SQL -> detection. Run once, or loop for continuous (near-real-time) updates.

  python pipeline.py --once
  python pipeline.py --loop --interval 300
  python pipeline.py --simulate                       # SIMULATED test data (tagged 'simulated')
  python pipeline.py --import-auth old_auth.log --origin historical
"""
import argparse
import logging
import time

import pandas as pd

import config
from collectors import abuseipdb, auth_log, cisa_kev, network_logs, nvd, otx, simulated
from database import db
from detection import engine
from processing import cleaner, ingest
from processing.cleaner import is_internal
from reports import powerbi_export

log = logging.getLogger("pipeline")


def _step(name, fn):
    """Run one collector; record success/failure so the dashboard can show connection status."""
    try:
        rows, msg = fn()
        status = msg.split(":")[0] if msg.startswith(("skipped", "stopped", "error")) else "ok"
        db.log_run(name, status, rows, msg)
        log.info("%s: %s (%d rows)", name, msg, rows)
        return {"collector": name, "status": status, "rows": rows, "message": msg}
    except Exception as e:                                       # never let one source kill the run
        log.exception("%s failed", name)
        db.log_run(name, "error", 0, f"{type(e).__name__}: {e}")
        return {"collector": name, "status": "error", "rows": 0, "message": f"{type(e).__name__}: {e}"}


def _file_step(path, reader, cleaner_fn, ingester, source, origin):
    def run():
        if not path:
            return 0, "skipped: path not configured"
        from pathlib import Path
        if not Path(path).exists():
            return 0, f"skipped: file not found ({path})"
        n = ingester(cleaner_fn(reader(path)), source, origin)
        return n, f"ingested {n} new rows"
    return run


def _candidate_ips() -> list[str]:
    df = db.read_sql("""SELECT src_ip, COUNT(*) n FROM security_events
                        WHERE src_ip IS NOT NULL AND data_origin!='simulated' GROUP BY src_ip ORDER BY n DESC LIMIT 200""")
    cached = db.read_sql(
        "SELECT indicator FROM threat_intelligence WHERE fetched_at >= datetime('now', ?)",
        (f"-{config.TI_CACHE_HOURS} hours",))["indicator"].tolist()
    return [ip for ip in df["src_ip"] if not is_internal(ip) and ip not in cached]


def run_once(auth=None, windows=None, zeek=None, wireshark=None, origin="live", skip_feeds=False) -> list[dict]:
    db.init_db()
    res = []
    res.append(_step("auth_log", _file_step(auth or config.AUTH_LOG_PATH, auth_log.read_linux_auth_log,
                                            cleaner.clean_auth, ingest.ingest_auth, "auth_log", origin)))
    res.append(_step("windows_events", _file_step(windows or config.WINDOWS_EVENTS_CSV, auth_log.read_windows_csv,
                                                  cleaner.clean_auth, ingest.ingest_auth, "windows_security", origin)))
    res.append(_step("zeek_conn", _file_step(zeek or config.ZEEK_CONN_LOG, network_logs.read_zeek_conn,
                                             cleaner.clean_network, ingest.ingest_network, "zeek", origin)))
    res.append(_step("wireshark_csv", _file_step(wireshark or config.WIRESHARK_CSV, network_logs.read_wireshark_csv,
                                                 cleaner.clean_network, ingest.ingest_network, "wireshark", origin)))
    if not skip_feeds:
        res.append(_step("cisa_kev", lambda: (lambda d: (db.upsert_vulns(d), f"{len(d)} KEV entries"))(cisa_kev.fetch())))
        res.append(_step("nvd_cve", lambda: (lambda d: (db.upsert_vulns(d), f"{len(d)} CVEs"))(nvd.fetch())))
        ips = _candidate_ips()
        for name, mod in (("abuseipdb", abuseipdb), ("alienvault_otx", otx)):
            res.append(_step(name, lambda m=mod: (lambda r: (db.upsert_ti(r[0]), r[1]))(m.check_ips(ips))
                             if ips else (0, "skipped: no new external IPs to check")))
    res.append(_step("detection", lambda: (lambda r: (r["alerts"], f"{r['alerts']} alerts, "
                                                      f"{r['suspicious_ips']} suspicious IPs"))(engine.run())))
    res.append(_step("powerbi_export", lambda: (len(powerbi_export.export_all()), "CSV views refreshed")))
    return res


def load_simulated(seed=42) -> dict:
    """Load SIMULATED test data through the same cleaning/ingest/detection path as real data."""
    db.init_db()
    d = simulated.generate(seed)
    ingest.ingest_auth(cleaner.clean_auth(d["auth"]), "simulated", "simulated")
    ingest.ingest_network(cleaner.clean_network(d["net"]), "simulated", "simulated")
    db.upsert_ti(d["ti"])
    db.upsert_vulns(d["vulns"])
    out = engine.run()
    powerbi_export.export_all()
    return out


if __name__ == "__main__":
    config.setup_logging()
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--loop", action="store_true")
    ap.add_argument("--interval", type=int, default=config.REFRESH_INTERVAL_SECONDS)
    ap.add_argument("--simulate", action="store_true", help="load SIMULATED test data")
    ap.add_argument("--no-feeds", action="store_true", help="skip internet threat-intel feeds")
    ap.add_argument("--origin", choices=["live", "historical"], default="live")
    ap.add_argument("--import-auth"); ap.add_argument("--import-windows")
    ap.add_argument("--import-zeek"); ap.add_argument("--import-wireshark")
    a = ap.parse_args()
    if a.simulate:
        print("SIMULATED data loaded:", load_simulated())
    elif a.loop:
        while True:
            for r in run_once(skip_feeds=a.no_feeds):
                print(f"{r['collector']:<16}{r['status']:<8}{r['rows']:>7}  {r['message']}")
            time.sleep(a.interval)
    else:
        for r in run_once(a.import_auth, a.import_windows, a.import_zeek, a.import_wireshark,
                          a.origin, a.no_feeds):
            print(f"{r['collector']:<16}{r['status']:<8}{r['rows']:>7}  {r['message']}")
