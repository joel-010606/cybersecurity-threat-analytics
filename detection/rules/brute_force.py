"""R1 - Repeated failed logins from one source within a short window."""
import pandas as pd

from detection.base import Alert, fmt, origin_of, sliding_peak, to_ns

RULE_ID, NAME = "brute_force", "Repeated failed logins (brute force)"


def detect(ctx, cfg):
    f = ctx.auth[(ctx.auth["status"] == "failure") & ctx.auth["src_ip"].notna()]
    out = []
    for ip, g in f.groupby("src_ip"):
        g = g.sort_values("event_time")
        n, lo, hi = sliding_peak(to_ns(g["event_time"]), cfg["window_minutes"] * 60)
        if n < cfg["threshold"]:
            continue
        w = g.iloc[lo:hi + 1]
        sev = "High" if n >= cfg["high_threshold"] else "Medium"
        out.append(Alert(
            RULE_ID, NAME, sev, min(95, 40 + 2 * n),
            f"{n} failed logins from {ip} within {cfg['window_minutes']} min "
            f"(threshold {cfg['threshold']}); {w['username'].nunique()} distinct usernames "
            f"({', '.join(sorted(w['username'].unique())[:5])}); hosts: {', '.join(sorted(w['host'].unique()))}.",
            ip, w["host"].mode().iat[0], fmt(w["event_time"].iat[0]), fmt(w["event_time"].iat[-1]),
            origin_of(w)))
    return out
