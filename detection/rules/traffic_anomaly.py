"""R7 - Hourly traffic volume per source that is a statistical outlier (robust z-score)."""
from detection.base import Alert, fmt, origin_of

RULE_ID, NAME = "traffic_anomaly", "Unusual traffic volume"


def detect(ctx, cfg):
    n = ctx.net
    if n.empty:
        return []
    n = n.assign(hour=n["event_time"].dt.floor("1h"))
    bins = n.groupby(["src_ip", "hour"])["bytes_total"].sum().reset_index()
    if len(bins) < cfg["min_bins"]:
        return []                      # not enough baseline to say anything honest
    med = bins["bytes_total"].median()
    mad = (bins["bytes_total"] - med).abs().median()
    if mad == 0:
        return []
    bins["z"] = 0.6745 * (bins["bytes_total"] - med) / mad
    out = []
    for r in bins[(bins["z"] >= cfg["z_threshold"]) & (bins["bytes_total"] >= cfg["min_bytes"])].itertuples():
        w = n[(n["src_ip"] == r.src_ip) & (n["hour"] == r.hour)]
        out.append(Alert(
            RULE_ID, NAME, "Medium", min(70, 40 + int(r.z) // 10),
            f"{r.src_ip} sent/received {r.bytes_total / 1e6:.0f} MB in one hour (robust z={r.z:.0f}; "
            f"typical hour = {med / 1e3:.1f} KB). Top destination: {w['dst_ip'].mode().iat[0]}. "
            "Could be a backup or update - confirm.",
            r.src_ip, w["host"].mode().iat[0], fmt(w["event_time"].min()), fmt(w["event_time"].max()),
            origin_of(w), dedupe_key=f"{r.src_ip}|{r.hour}"))
    return out
