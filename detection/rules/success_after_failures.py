"""R2 - A successful login preceded by many failures from the same source (possible compromise)."""
import numpy as np
import pandas as pd

from detection.base import Alert, fmt, origin_of, to_ns

RULE_ID, NAME = "success_after_failures", "Successful login after repeated failures"


def detect(ctx, cfg):
    a = ctx.auth[ctx.auth["src_ip"].notna()]
    out, w = [], np.timedelta64(int(cfg["window_minutes"] * 60), "s")
    for ip, g in a.groupby("src_ip"):
        g = g.sort_values("event_time")
        fails, succ = g[g["status"] == "failure"], g[g["status"] == "success"]
        if fails.empty or succ.empty:
            continue
        ft, st = to_ns(fails["event_time"]), to_ns(succ["event_time"])
        n = np.searchsorted(ft, st, "right") - np.searchsorted(ft, st - w, "left")
        j = int(n.argmax())
        if n[j] < cfg["threshold"]:
            continue
        s = succ.iloc[j]
        prior = fails[(fails["event_time"] <= s["event_time"]) &
                      (fails["event_time"] >= s["event_time"] - pd.Timedelta(w))]
        same_user = s["username"] in set(prior["username"])
        conf = min(95, 70 + int(n[j]) + (10 if same_user else 0))
        sev = "Critical" if n[j] >= 2 * cfg["threshold"] else "High"
        out.append(Alert(
            RULE_ID, NAME, sev, conf,
            f"{int(n[j])} failures from {ip} in the {cfg['window_minutes']} min before a successful login "
            f"as '{s['username']}' on {s['host']}"
            f"{' (same account that was being guessed)' if same_user else ''}. "
            "Verify with the account owner before treating as a compromise.",
            ip, s["host"], fmt(prior["event_time"].min()), fmt(s["event_time"]), origin_of(prior)))
    return out
