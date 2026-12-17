"""R6 - Successful interactive login during configured quiet hours (context signal only)."""
import config
from detection.base import Alert, fmt
from processing.cleaner import is_internal

RULE_ID, NAME = "off_hours_login", "Off-hours successful login"


def detect(ctx, cfg):
    s = ctx.auth[ctx.auth["status"] == "success"].copy()
    if s.empty:
        return []
    local = s["event_time"].dt.tz_convert(config.BUSINESS_TZ)
    s = s[(local.dt.hour >= cfg["start_hour"]) & (local.dt.hour < cfg["end_hour"]) &
          ~s["username"].isin(cfg["ignore_users"])]
    out = []
    for (user, day), g in s.groupby(["username", s["event_time"].dt.date]):
        ip = g["src_ip"].iat[0]
        external = bool(ip) and ip is not None and not is_internal(ip)
        out.append(Alert(
            RULE_ID, NAME, "Low" if external else "Informational", 40 if external else 25,
            f"'{user}' logged in {len(g)}x between {cfg['start_hour']:02d}:00-{cfg['end_hour']:02d}:00 "
            f"({config.BUSINESS_TZ}) from {ip or 'unknown'} "
            f"({'external' if external else 'internal'} address). Weak signal on its own.",
            ip, g["host"].iat[0], fmt(g["event_time"].min()), fmt(g["event_time"].max()),
            g["data_origin"].iat[0], dedupe_key=f"{user}|{day}"))
    return out
