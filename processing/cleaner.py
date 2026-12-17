"""Cleaning and normalisation: raw collector output -> validated, structured frames."""
import hashlib
import ipaddress
import logging

import pandas as pd

log = logging.getLogger(__name__)

_INTERNAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "fc00::/7", "::1/128", "fe80::/10")]
TS_FMT = "%Y-%m-%d %H:%M:%S"
FAILED_STATES = {"S0", "REJ", "RSTO", "RSTOS0", "RSTRH", "SH", "SHR"}


def normalize_ip(value) -> str | None:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    s = str(value).strip().strip("[]")
    if s.startswith("::ffff:"):
        s = s[7:]
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def is_internal(ip) -> bool:
    """RFC1918 / loopback / link-local. (Documentation ranges count as external.)"""
    try:
        addr = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return any(addr in n for n in _INTERNAL)


def _hash_rows(df: pd.DataFrame, cols: list[str]) -> pd.Series:
    """Stable hash; an occurrence counter keeps genuinely repeated identical events."""
    key = df[cols].astype(object).fillna("").astype(str).agg("|".join, axis=1)
    occ = key.groupby(key).cumcount().astype(str)
    return (key + "|" + occ).map(lambda s: hashlib.sha256(s.encode()).hexdigest())

def _normalize_time(series: pd.Series) -> pd.Series:
    return pd.to_datetime(series, utc=True, errors="coerce")


def clean_auth(raw: pd.DataFrame) -> pd.DataFrame:
    cols = ["event_time", "host", "username", "src_ip", "status", "method"]
    if raw is None or raw.empty:
        return pd.DataFrame(columns=cols + ["dedupe_hash"])
    df = raw.copy()
    for c in cols:
        if c not in df:
            df[c] = None
    n0 = len(df)
    df["event_time"] = _normalize_time(df["event_time"])
    df["status"] = df["status"].astype(str).str.lower().str.strip()
    df = df[df["event_time"].notna() & df["status"].isin(["success", "failure"])].copy()
    if df.empty:
        return pd.DataFrame(columns=cols + ["dedupe_hash"])
    df["src_ip"] = df["src_ip"].map(normalize_ip)
    df["username"] = df["username"].astype(object).fillna("unknown").astype(str).str.strip().str.lower().replace("", "unknown")
    df["host"] = df["host"].astype(object).fillna("unknown").astype(str).str.strip().replace("", "unknown")
    df["method"] = df["method"].astype(object).fillna("unknown").astype(str).str.lower()
    df = df.sort_values("event_time").reset_index(drop=True)
    df["event_time"] = df["event_time"].dt.strftime(TS_FMT)
    df["dedupe_hash"] = _hash_rows(df, ["event_time", "host", "username", "src_ip", "status", "method"])
    log.info("clean_auth: %d raw -> %d valid rows", n0, len(df))
    return df[cols + ["dedupe_hash"]]


def clean_network(raw: pd.DataFrame) -> pd.DataFrame:
    cols = ["event_time", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
            "service", "bytes_total", "duration", "conn_state", "host"]
    if raw is None or raw.empty:
        return pd.DataFrame(columns=cols + ["dedupe_hash"])
    df = raw.copy()
    for c in cols:
        if c not in df:
            df[c] = None
    n0 = len(df)
    df["event_time"] = _normalize_time(df["event_time"])
    df["src_ip"] = df["src_ip"].map(normalize_ip)
    df["dst_ip"] = df["dst_ip"].map(normalize_ip)
    df = df[df["event_time"].notna() & df["src_ip"].notna() & df["dst_ip"].notna()].copy()
    if df.empty:
        return pd.DataFrame(columns=cols + ["dedupe_hash"])
    for c in ("src_port", "dst_port"):
        df[c] = pd.to_numeric(df[c], errors="coerce").astype("Int64")
    df["bytes_total"] = pd.to_numeric(df["bytes_total"], errors="coerce").fillna(0).astype("int64")
    df["duration"] = pd.to_numeric(df["duration"], errors="coerce")
    df["protocol"] = df["protocol"].astype(object).fillna("unknown").astype(str).str.upper()
    df["service"] = df["service"].astype(object).fillna("unknown").astype(str).str.lower()
    df["conn_state"] = df["conn_state"].astype(object).fillna("unknown").astype(str)
    df["host"] = [d if is_internal(d) else (s if is_internal(s) else "external")
                  for s, d in zip(df["src_ip"], df["dst_ip"])]
    df = df.sort_values("event_time").reset_index(drop=True)
    df["event_time"] = df["event_time"].dt.strftime(TS_FMT)
    df["dedupe_hash"] = _hash_rows(df, ["event_time", "src_ip", "src_port", "dst_ip", "dst_port",
                                        "protocol", "bytes_total"])
    log.info("clean_network: %d raw -> %d valid rows", n0, len(df))
    return df[cols + ["dedupe_hash"]]
