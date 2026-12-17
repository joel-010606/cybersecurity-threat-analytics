"""CISA Known Exploited Vulnerabilities catalogue (public JSON, no key)."""
from datetime import datetime, timezone

import pandas as pd

from collectors.http_client import get_json

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def fetch() -> pd.DataFrame:
    data = get_json(URL)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    rows = [{"cve_id": v["cveID"], "source": "CISA KEV", "description": v.get("shortDescription"),
             "vendor": v.get("vendorProject"), "product": v.get("product"),
             "date_added": v.get("dateAdded"), "known_exploited": 1,
             "fetched_at": now, "data_origin": "live"} for v in data.get("vulnerabilities", [])]
    return pd.DataFrame(rows)
