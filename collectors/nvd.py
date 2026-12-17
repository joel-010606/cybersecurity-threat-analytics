"""NVD CVE API 2.0 - recently modified CVEs. Optional NVD_API_KEY raises the rate limit.
Public limit: 5 requests / 30 s (50 with key) -> we sleep between pages."""
import logging
import time
from datetime import datetime, timedelta, timezone

import pandas as pd

import config
from collectors.http_client import get_json

log = logging.getLogger(__name__)
URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _cvss(metrics: dict):
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            m = metrics[key][0]
            d = m["cvssData"]
            return d.get("baseScore"), (d.get("baseSeverity") or m.get("baseSeverity") or "").title() or None
    return None, None


def fetch(days: int | None = None) -> pd.DataFrame:
    days = days or config.NVD_LOOKBACK_DAYS
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=min(days, 120))     # NVD max window = 120 days
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    headers = {"apiKey": config.NVD_API_KEY} if config.NVD_API_KEY else None
    pause = 0.8 if config.NVD_API_KEY else 6.5
    rows, idx = [], 0
    for _ in range(config.NVD_MAX_PAGES):
        d = get_json(URL, headers=headers, params={
            "lastModStartDate": start.strftime(fmt), "lastModEndDate": end.strftime(fmt),
            "resultsPerPage": 200, "startIndex": idx})
        for item in d.get("vulnerabilities", []):
            c = item["cve"]
            score, sev = _cvss(c.get("metrics", {}))
            desc = next((x["value"] for x in c.get("descriptions", []) if x["lang"] == "en"), None)
            rows.append({"cve_id": c["id"], "source": "NVD", "description": desc,
                         "cvss_score": score, "severity": sev,
                         "published": (c.get("published") or "")[:19].replace("T", " ") or None,
                         "known_exploited": 0,
                         "fetched_at": end.strftime("%Y-%m-%d %H:%M:%S"), "data_origin": "live"})
        idx += d.get("resultsPerPage", 0)
        if idx >= d.get("totalResults", 0) or not d.get("resultsPerPage"):
            break
        time.sleep(pause)
    return pd.DataFrame(rows)
