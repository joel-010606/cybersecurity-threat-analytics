"""Central configuration. Secrets are read ONLY from environment variables / .env."""
import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

DATA_DIR = BASE_DIR / "data"
LOG_DIR = BASE_DIR / "logs"
POWERBI_DIR = DATA_DIR / "powerbi"
for _d in (DATA_DIR, LOG_DIR, POWERBI_DIR):
    _d.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.getenv("DB_PATH", DATA_DIR / "security.db"))

# --- API keys (never hard-code, never log) ---------------------------------
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
OTX_API_KEY = os.getenv("OTX_API_KEY", "")
NVD_API_KEY = os.getenv("NVD_API_KEY", "")

# --- Local, authorised sources ---------------------------------------------
AUTH_LOG_PATH = os.getenv("AUTH_LOG_PATH", "/var/log/auth.log")
WINDOWS_EVENTS_CSV = os.getenv("WINDOWS_EVENTS_CSV", "")
ZEEK_CONN_LOG = os.getenv("ZEEK_CONN_LOG", "")
WIRESHARK_CSV = os.getenv("WIRESHARK_CSV", "")

LOG_TIMEZONE = os.getenv("LOG_TIMEZONE", "UTC")
BUSINESS_TZ = os.getenv("BUSINESS_TZ", "UTC")
REFRESH_INTERVAL_SECONDS = int(os.getenv("REFRESH_INTERVAL_SECONDS", "300"))

# --- HTTP / API politeness --------------------------------------------------
HTTP_TIMEOUT = 20
MAX_ABUSEIPDB_LOOKUPS_PER_RUN = 25   # free tier = 1000 checks/day
MAX_OTX_LOOKUPS_PER_RUN = 25
TI_CACHE_HOURS = 24                  # do not re-query an IP inside this window
NVD_LOOKBACK_DAYS = 7
NVD_MAX_PAGES = 5

# --- Detection rules (edit thresholds here) --------------------------------
RULES = {
    "brute_force": {"enabled": True, "window_minutes": 5, "threshold": 10, "high_threshold": 30},
    "success_after_failures": {"enabled": True, "window_minutes": 15, "threshold": 5},
    "password_spray": {"enabled": True, "window_minutes": 10, "distinct_users": 8},
    "port_scan": {"enabled": True, "window_minutes": 2, "threshold": 25, "high_threshold": 100},
    "ti_match": {"enabled": True, "min_score": 25},
    "off_hours_login": {"enabled": True, "start_hour": 0, "end_hour": 5,
                        "ignore_users": ["svc_backup", "system"]},
    "traffic_anomaly": {"enabled": True, "min_bins": 20, "z_threshold": 6.0,
                        "min_bytes": 10_000_000},
    "critical_cve": {"enabled": True, "lookback_days": 30, "min_cvss": 9.0},
}

SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]
ALERT_STATUSES = ["Open", "Investigating", "Resolved", "False Positive"]


def setup_logging() -> None:
    root = logging.getLogger()
    if root.handlers:
        return
    root.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    fh = RotatingFileHandler(LOG_DIR / "app.log", maxBytes=2_000_000, backupCount=3)
    fh.setFormatter(fmt)
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    root.addHandler(fh)
    root.addHandler(sh)
