"""AbuseIPDB v2 /check. Key from ABUSEIPDB_API_KEY. Free tier: 1000 checks/day."""
import logging
from datetime import datetime, timezone

import pandas as pd

import config
from collectors.http_client import FeedError, RateLimitError, get_json

log = logging.getLogger(__name__)
URL = "https://api.abuseipdb.com/api/v2/check"


def check_ips(ips: list[str]) -> tuple[pd.DataFrame, str]:
    if not config.ABUSEIPDB_API_KEY:
        return pd.DataFrame(), "skipped: ABUSEIPDB_API_KEY not set"
    rows, note = [], "ok"
    for ip in ips[: config.MAX_ABUSEIPDB_LOOKUPS_PER_RUN]:
        try:
            d = get_json(URL, headers={"Key": config.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                         params={"ipAddress": ip, "maxAgeInDays": 90}).get("data", {})
        except RateLimitError:
            note = "stopped: AbuseIPDB rate limit reached"
            break
        except FeedError as e:
            note = f"error: {e}"
            break
        rows.append({"indicator": ip, "indicator_type": "ip", "source": "AbuseIPDB",
                     "score": d.get("abuseConfidenceScore"), "reports": d.get("totalReports"),
                     "country": d.get("countryCode"),
                     "details": f"isp={d.get('isp')}; last_reported={d.get('lastReportedAt')}",
                     "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                     "data_origin": "live"})
    return pd.DataFrame(rows), note
