"""R4 - One source probing many distinct host:port targets in a short window."""
from detection.base import Alert, fmt, origin_of
from processing.cleaner import FAILED_STATES

RULE_ID, NAME = "port_scan", "Potential port scan"


def detect(ctx, cfg):
    n = ctx.net
    if n.empty:
        return []
    n = n.assign(target=n["dst_ip"] + ":" + n["dst_port"].astype(str),
                 bucket=n["event_time"].dt.floor(f"{cfg['window_minutes']}min"))
    out = []
    for ip, g in n.groupby("src_ip"):
        per = g.groupby("bucket")["target"].nunique()
        if per.max() < cfg["threshold"]:
            continue
        w = g[g["bucket"] == per.idxmax()]
        targets, hosts = int(per.max()), w["dst_ip"].nunique()
        known = w["conn_state"].ne("unknown")
        ratio = w.loc[known, "conn_state"].isin(FAILED_STATES).mean() if known.any() else None
        conf = 50 + (30 if ratio is not None and ratio >= 0.7 else 0) + (10 if targets >= 2 * cfg["threshold"] else 0)
        kind = "vertical (many ports, one host)" if hosts == 1 else f"horizontal sweep across {hosts} hosts"
        out.append(Alert(
            RULE_ID, NAME, "High" if targets >= cfg["high_threshold"] else "Medium", conf,
            f"{ip} contacted {targets} distinct host:port targets in {cfg['window_minutes']} min - {kind}. "
            + (f"{ratio:.0%} of connections were unanswered/rejected." if ratio is not None
               else "Connection-state data unavailable (confidence reduced)."),
            ip, w["host"].mode().iat[0], fmt(w["event_time"].min()), fmt(w["event_time"].max()), origin_of(w)))
    return out
