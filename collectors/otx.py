"""AlienVault OTX indicator lookup. Key from OTX_API_KEY.
OTX has no 0-100 score: we derive score = min(100, pulses * 10) as a transparent heuristic."""
import ipaddress
import logging
from datetime import datetime, timezone

import pandas as pd

import config
from collectors.http_client import FeedError, RateLimitError, get_json

log = logging.getLogger(__name__)
URL = "https://otx.alienvault.com/api/v1/indicators/{kind}/{ip}/general"


def check_ips(ips: list[str]) -> tuple[pd.DataFrame, str]:
    if not config.OTX_API_KEY:
        return pd.DataFrame(), "skipped: OTX_API_KEY not set"
    rows, note = [], "ok"
    for ip in ips[: config.MAX_OTX_LOOKUPS_PER_RUN]:
        kind = "IPv6" if ipaddress.ip_address(ip).version == 6 else "IPv4"
        try:
            d = get_json(URL.format(kind=kind, ip=ip), headers={"X-OTX-API-KEY": config.OTX_API_KEY})
        except RateLimitError:
            note = "stopped: OTX rate limit reached"
            break
        except FeedError as e:
            note = f"error: {e}"
            break
        pulses = int((d.get("pulse_info") or {}).get("count", 0))
        rows.append({"indicator": ip, "indicator_type": "ip", "source": "AlienVault OTX",
                     "score": min(100, pulses * 10), "reports": pulses,
                     "country": d.get("country_code"), "details": f"pulses={pulses}",
                     "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                     "data_origin": "live"})
    return pd.DataFrame(rows), note
