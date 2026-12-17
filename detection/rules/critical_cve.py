"""R8 - Recently added/published critical or actively exploited CVEs (from CISA KEV / NVD)."""
import pandas as pd

from detection.base import Alert

RULE_ID, NAME = "critical_cve", "Critical / known-exploited vulnerability"


def detect(ctx, cfg):
    v = ctx.vulns
    if v.empty:
        return []
    ref = pd.to_datetime(v["date_added"].fillna(v["published"]), utc=True, errors="coerce")
    v = v[ref >= ctx.now - pd.Timedelta(days=cfg["lookback_days"])]
    out = []
    for r in v.itertuples():
        kev, cvss = bool(r.known_exploited), r.cvss_score if pd.notna(r.cvss_score) else None
        high_cvss = cvss is not None and cvss >= cfg["min_cvss"]
        if not (kev or high_cvss):
            continue
        sev = "Critical" if kev and high_cvss else "High" if kev else "Medium"
        out.append(Alert(
            RULE_ID, NAME, sev, 90 if kev else 60,
            f"{r.cve_id} ({r.vendor or 'n/a'} {r.product or ''}): CVSS {cvss if cvss is not None else 'n/a'}"
            f"{', listed in CISA KEV (exploitation observed in the wild)' if kev else ''}. "
            "Feed presence does not mean your assets are affected - check your inventory.",
            None, "N/A (feed)", None, None, r.data_origin, dedupe_key=r.cve_id))
    return out
