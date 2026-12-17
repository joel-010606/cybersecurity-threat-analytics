"""R5 - Source/destination address present in a threat-intelligence feed."""
import pandas as pd

from detection.base import Alert, fmt, origin_of
from processing.cleaner import is_internal

RULE_ID, NAME = "ti_match", "Address listed in threat intelligence"


def detect(ctx, cfg):
    ti = ctx.ti[ctx.ti["score"].fillna(0) >= cfg["min_score"]]
    if ti.empty:
        return []
    a = ctx.auth[["event_time", "src_ip", "host", "data_origin"]].assign(dst_ip=None)
    n = ctx.net[["event_time", "src_ip", "dst_ip", "host", "data_origin"]]
    ev = pd.concat([a, n], ignore_index=True)
    out = []
    for ind, rows in ti.groupby("indicator"):
        if is_internal(ind):
            continue
        inbound, outbound = ev[ev["src_ip"] == ind], ev[ev["dst_ip"] == ind]
        hit = pd.concat([inbound, outbound])
        if hit.empty:
            continue
        best = rows.sort_values("score", ascending=False).iloc[0]
        s = int(best["score"])
        feeds = "; ".join(f"{r.source}: score {int(r.score)}, {int(r.reports or 0)} reports"
                          for r in rows.itertuples())
        out.append(Alert(
            RULE_ID, NAME, "High" if s >= 80 else "Medium" if s >= 50 else "Low", min(90, 30 + s // 2),
            f"{ind} is listed ({feeds}). Seen {len(inbound)}x as a source and {len(outbound)}x as a "
            "destination in your data. A feed listing is context, not proof of malicious activity.",
            ind, hit["host"].mode().iat[0], fmt(hit["event_time"].min()), fmt(hit["event_time"].max()),
            origin_of(hit)))
    return out
