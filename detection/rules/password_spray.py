"""R3 - One source trying many different usernames in a window (password spraying)."""
from detection.base import Alert, fmt, origin_of

RULE_ID, NAME = "password_spray", "Password spraying (many usernames, one source)"


def detect(ctx, cfg):
    f = ctx.auth[(ctx.auth["status"] == "failure") & ctx.auth["src_ip"].notna()].copy()
    if f.empty:
        return []
    f["bucket"] = f["event_time"].dt.floor(f"{cfg['window_minutes']}min")
    out = []
    for ip, g in f.groupby("src_ip"):
        per = g.groupby("bucket")["username"].nunique()
        if per.max() < cfg["distinct_users"]:
            continue
        w = g[g["bucket"] == per.idxmax()]
        n = int(per.max())
        out.append(Alert(
            RULE_ID, NAME, "High", min(90, 55 + 2 * n),
            f"{ip} failed against {n} distinct usernames in a {cfg['window_minutes']}-min window "
            f"({len(w)} attempts, ~{len(w) / n:.1f} per account) - low attempts per account is typical of spraying.",
            ip, w["host"].mode().iat[0], fmt(w["event_time"].min()), fmt(w["event_time"].max()), origin_of(w)))
    return out
