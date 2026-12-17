"""SQLite access layer: schema, inserts, upserts, queries."""
import sqlite3
from contextlib import contextmanager

import pandas as pd

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS security_events (
    event_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    event_time   TEXT NOT NULL,                -- UTC 'YYYY-MM-DD HH:MM:SS'
    source       TEXT NOT NULL,
    category     TEXT NOT NULL,                -- authentication | network
    event_type   TEXT NOT NULL,
    severity     TEXT NOT NULL DEFAULT 'Informational',
    host TEXT, src_ip TEXT, dst_ip TEXT, username TEXT, message TEXT,
    data_origin  TEXT NOT NULL DEFAULT 'live'
                 CHECK (data_origin IN ('live','historical','simulated')),
    dedupe_hash  TEXT NOT NULL UNIQUE,
    ingested_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS ix_se_time ON security_events(event_time);
CREATE INDEX IF NOT EXISTS ix_se_src  ON security_events(src_ip);
CREATE INDEX IF NOT EXISTS ix_se_host ON security_events(host);
CREATE INDEX IF NOT EXISTS ix_se_cat  ON security_events(category, event_type);

CREATE TABLE IF NOT EXISTS authentication_logs (
    auth_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id    INTEGER REFERENCES security_events(event_id),
    event_time  TEXT NOT NULL,
    host TEXT, username TEXT, src_ip TEXT,
    status      TEXT NOT NULL CHECK (status IN ('success','failure')),
    method TEXT,
    data_origin TEXT NOT NULL DEFAULT 'live',
    dedupe_hash TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS ix_auth_time ON authentication_logs(event_time);
CREATE INDEX IF NOT EXISTS ix_auth_ip   ON authentication_logs(src_ip, status);

CREATE TABLE IF NOT EXISTS network_events (
    net_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id    INTEGER REFERENCES security_events(event_id),
    event_time  TEXT NOT NULL,
    src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER,
    protocol TEXT, service TEXT, bytes_total INTEGER DEFAULT 0,
    duration REAL, conn_state TEXT, host TEXT,
    data_origin TEXT NOT NULL DEFAULT 'live',
    dedupe_hash TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS ix_net_time ON network_events(event_time);
CREATE INDEX IF NOT EXISTS ix_net_src  ON network_events(src_ip);

CREATE TABLE IF NOT EXISTS threat_intelligence (
    ti_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator      TEXT NOT NULL,
    indicator_type TEXT NOT NULL DEFAULT 'ip',
    source         TEXT NOT NULL,
    score          INTEGER,        -- 0-100; AbuseIPDB confidence, or derived from OTX pulses
    reports        INTEGER,
    country TEXT, details TEXT,
    fetched_at     TEXT NOT NULL,
    data_origin    TEXT NOT NULL DEFAULT 'live',
    UNIQUE (indicator, source)
);
CREATE INDEX IF NOT EXISTS ix_ti_ind ON threat_intelligence(indicator);

CREATE TABLE IF NOT EXISTS suspicious_ips (
    ip TEXT PRIMARY KEY,
    classification TEXT NOT NULL,      -- Suspicious | Watchlist
    risk_score INTEGER, confidence INTEGER,
    first_seen TEXT, last_seen TEXT,
    failed_logins INTEGER, distinct_users INTEGER, targets_probed INTEGER,
    ti_score INTEGER, rules_triggered TEXT, evidence TEXT,
    data_origin TEXT NOT NULL DEFAULT 'live',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vulnerability_records (
    cve_id TEXT PRIMARY KEY,
    source TEXT, description TEXT, cvss_score REAL, severity TEXT,
    published TEXT, date_added TEXT, known_exploited INTEGER NOT NULL DEFAULT 0,
    vendor TEXT, product TEXT, fetched_at TEXT,
    data_origin TEXT NOT NULL DEFAULT 'live'
);
CREATE INDEX IF NOT EXISTS ix_vuln_cvss ON vulnerability_records(cvss_score);

CREATE TABLE IF NOT EXISTS security_alerts (
    alert_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    rule_id TEXT NOT NULL, rule_name TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('Critical','High','Medium','Low','Informational')),
    confidence INTEGER NOT NULL, confidence_label TEXT NOT NULL,
    src_ip TEXT, host TEXT, evidence TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Open',
    first_event_time TEXT, last_event_time TEXT,
    data_origin TEXT NOT NULL DEFAULT 'live',
    dedupe_hash TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS ix_alert_sev ON security_alerts(severity, status);
CREATE INDEX IF NOT EXISTS ix_alert_ip  ON security_alerts(src_ip);

CREATE TABLE IF NOT EXISTS collector_runs (
    run_id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_time TEXT NOT NULL DEFAULT (datetime('now')),
    collector TEXT NOT NULL, status TEXT NOT NULL,
    rows_ingested INTEGER DEFAULT 0, message TEXT
);

-- Views consumed by Power BI (stable, flat, BI-friendly)
CREATE VIEW IF NOT EXISTS vw_events AS
  SELECT event_id, event_time, date(event_time) AS event_date,
         CAST(strftime('%H', event_time) AS INTEGER) AS event_hour,
         source, category, event_type, severity, host, src_ip, dst_ip, username, data_origin
  FROM security_events;
CREATE VIEW IF NOT EXISTS vw_alerts AS
  SELECT alert_id, created_at, first_event_time, last_event_time, rule_id, rule_name,
         severity, confidence, confidence_label, src_ip, host, status, evidence, data_origin
  FROM security_alerts;
CREATE VIEW IF NOT EXISTS vw_failed_logins AS
  SELECT date(event_time) AS event_date,
         CAST(strftime('%H', event_time) AS INTEGER) AS event_hour,
         host, username, src_ip, status, data_origin
  FROM authentication_logs;
CREATE VIEW IF NOT EXISTS vw_network AS
  SELECT event_time, date(event_time) AS event_date,
         CAST(strftime('%H', event_time) AS INTEGER) AS event_hour,
         src_ip, dst_ip, dst_port, protocol, service, bytes_total, conn_state, data_origin
  FROM network_events;
CREATE VIEW IF NOT EXISTS vw_suspicious_ips AS SELECT * FROM suspicious_ips;
CREATE VIEW IF NOT EXISTS vw_vulnerabilities AS
  SELECT cve_id, cvss_score, severity, known_exploited, vendor, product,
         COALESCE(published, date_added) AS reference_date, description, data_origin
  FROM vulnerability_records;
"""

POWERBI_VIEWS = ["vw_events", "vw_alerts", "vw_failed_logins", "vw_network",
                 "vw_suspicious_ips", "vw_vulnerabilities"]


@contextmanager
def connect():
    conn = sqlite3.connect(config.DB_PATH, timeout=30)
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with connect() as c:
        c.executescript(SCHEMA)


def read_sql(sql: str, params=()) -> pd.DataFrame:
    with connect() as c:
        return pd.read_sql_query(sql, c, params=list(params))


def _clean(df: pd.DataFrame, cols):
    sub = df[cols].astype(object)
    return list(sub.where(sub.notna(), None).itertuples(index=False, name=None))


def insert_ignore(table: str, df: pd.DataFrame) -> int:
    """INSERT OR IGNORE rows (dedupe via UNIQUE dedupe_hash). Returns rows inserted."""
    if df is None or df.empty:
        return 0
    with connect() as c:
        valid = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
        cols = [x for x in df.columns if x in valid]
        before = c.total_changes
        c.executemany(
            f"INSERT OR IGNORE INTO {table} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
            _clean(df, cols),
        )
        return c.total_changes - before


def link_events() -> None:
    """Fill the event_id foreign key on detail tables."""
    with connect() as c:
        for t in ("authentication_logs", "network_events"):
            c.execute(
                f"UPDATE {t} SET event_id=(SELECT event_id FROM security_events s "
                f"WHERE s.dedupe_hash={t}.dedupe_hash) WHERE event_id IS NULL"
            )


def upsert_alerts(rows: list[dict]) -> None:
    if not rows:
        return
    sql = """INSERT INTO security_alerts
      (created_at, rule_id, rule_name, severity, confidence, confidence_label, src_ip, host,
       evidence, first_event_time, last_event_time, data_origin, dedupe_hash)
      VALUES (:created_at,:rule_id,:rule_name,:severity,:confidence,:confidence_label,:src_ip,:host,
       :evidence,:first_event_time,:last_event_time,:data_origin,:dedupe_hash)
      ON CONFLICT(dedupe_hash) DO UPDATE SET severity=excluded.severity,
       confidence=excluded.confidence, confidence_label=excluded.confidence_label,
       evidence=excluded.evidence, last_event_time=excluded.last_event_time"""
    with connect() as c:
        c.executemany(sql, rows)


def update_alert_status(alert_id: int, status: str) -> None:
    with connect() as c:
        c.execute("UPDATE security_alerts SET status=? WHERE alert_id=?", (status, int(alert_id)))


def upsert_vulns(df: pd.DataFrame) -> int:
    if df is None or df.empty:
        return 0
    cols = ["cve_id", "source", "description", "cvss_score", "severity", "published",
            "date_added", "known_exploited", "vendor", "product", "fetched_at", "data_origin"]
    for c_ in cols:
        if c_ not in df:
            df[c_] = None
    sql = f"""INSERT INTO vulnerability_records ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})
      ON CONFLICT(cve_id) DO UPDATE SET
       description=COALESCE(excluded.description, description),
       cvss_score=COALESCE(excluded.cvss_score, cvss_score),
       severity=COALESCE(excluded.severity, severity),
       published=COALESCE(excluded.published, published),
       date_added=COALESCE(excluded.date_added, date_added),
       known_exploited=MAX(known_exploited, excluded.known_exploited),
       vendor=COALESCE(excluded.vendor, vendor), product=COALESCE(excluded.product, product),
       fetched_at=excluded.fetched_at"""
    with connect() as c:
        c.executemany(sql, _clean(df, cols))
    return len(df)


def upsert_ti(df: pd.DataFrame) -> int:
    if df is None or df.empty:
        return 0
    cols = ["indicator", "indicator_type", "source", "score", "reports", "country",
            "details", "fetched_at", "data_origin"]
    sql = f"""INSERT INTO threat_intelligence ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})
      ON CONFLICT(indicator, source) DO UPDATE SET score=excluded.score, reports=excluded.reports,
       country=excluded.country, details=excluded.details, fetched_at=excluded.fetched_at"""
    with connect() as c:
        c.executemany(sql, _clean(df, cols))
    return len(df)


def replace_suspicious_ips(df: pd.DataFrame) -> None:
    with connect() as c:
        c.execute("DELETE FROM suspicious_ips")
    insert_ignore("suspicious_ips", df)


def log_run(collector: str, status: str, rows: int = 0, message: str = "") -> None:
    with connect() as c:
        c.execute("INSERT INTO collector_runs(collector,status,rows_ingested,message) VALUES (?,?,?,?)",
                  (collector, status, rows, message[:500]))


def available_origins() -> list[str]:
    df = read_sql("SELECT DISTINCT data_origin FROM security_events")
    return df["data_origin"].tolist()
