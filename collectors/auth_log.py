"""System authentication logs: Linux sshd (auth.log / secure) and Windows Security CSV export."""
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import pandas as pd

import config

log = logging.getLogger(__name__)

LINE = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d+\s+[\d:]{8})\s+(?P<host>\S+)\s+"
                  r"sshd(?:\[\d+\])?:\s+(?P<msg>.*)$")
FAILED = re.compile(r"Failed (?P<method>[\w-]+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
ACCEPTED = re.compile(r"Accepted (?P<method>[\w-]+) for (?P<user>\S+) from (?P<ip>\S+)")


def _parse_ts(ts: str) -> datetime | None:
    try:
        if ts[:4].isdigit():                                   # ISO8601 with offset
            return datetime.fromisoformat(ts).astimezone(timezone.utc)
        now = datetime.now(timezone.utc)
        dt = datetime.strptime(f"{now.year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S")
        dt = dt.replace(tzinfo=ZoneInfo(config.LOG_TIMEZONE)).astimezone(timezone.utc)
        if dt > now.replace(microsecond=0) and (dt - now).days >= 1:   # log from last year
            dt = dt.replace(year=dt.year - 1)
        return dt
    except (ValueError, KeyError):
        return None


def parse_auth_text(lines) -> pd.DataFrame:
    rows = []
    for line in lines:
        m = LINE.match(line.strip())
        if not m:
            continue
        msg = m["msg"]
        hit, status = FAILED.search(msg), "failure"
        if not hit:
            hit, status = ACCEPTED.search(msg), "success"
        if not hit:
            continue
        ts = _parse_ts(m["ts"])
        if ts is None:
            continue
        rows.append({"event_time": ts, "host": m["host"], "username": hit["user"],
                     "src_ip": hit["ip"], "status": status, "method": hit["method"]})
    return pd.DataFrame(rows)


def read_linux_auth_log(path) -> pd.DataFrame:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"auth log not found: {p}")
    with p.open("r", errors="replace") as f:
        return parse_auth_text(f)


def read_windows_csv(path) -> pd.DataFrame:
    """CSV exported from Security log events 4624 (success) / 4625 (failure).
    Required columns: TimeCreated (UTC ISO), EventId, Computer, User, IpAddress."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Windows events CSV not found: {p}")
    df = pd.read_csv(p)
    missing = {"TimeCreated", "EventId", "Computer", "User", "IpAddress"} - set(df.columns)
    if missing:
        raise ValueError(f"Windows CSV missing columns: {sorted(missing)}")
    df = df[df["EventId"].isin([4624, 4625])]
    return pd.DataFrame({
        "event_time": df["TimeCreated"], "host": df["Computer"], "username": df["User"],
        "src_ip": df["IpAddress"].replace({"-": None}),
        "status": df["EventId"].map({4624: "success", 4625: "failure"}),
        "method": "windows_logon"})
