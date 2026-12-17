"""CSV export and plain-language analytical summary."""
import pandas as pd

from analytics import metrics


def events_csv(df: pd.DataFrame) -> bytes:
    return df.to_csv(index=False).encode("utf-8")


def summary_markdown(origins) -> str:
    k = metrics.kpis(origins)
    sev = metrics.severity_distribution(origins)
    rules = metrics.top_alert_rules(origins, 5)
    ips = metrics.suspicious_ips(origins).head(5)
    hours = metrics.events_by_period(origins, "hour")
    peak = hours.groupby("period")["events"].sum().sort_values(ascending=False).head(1)
    lines = [f"# Security Analytics Summary", f"Data origins included: {', '.join(origins) or 'none'}", "",
             f"- Total events: **{k['total_events']}** (latest: {k['last_event']})",
             f"- Failed / successful logins: **{k['failed_logins']} / {k['successful_logins']}**",
             f"- Unique source IPs: **{k['unique_src_ips']}**; suspicious IPs: **{k['suspicious_ips']}**",
             f"- Open critical alerts: **{k['critical_alerts']}**; open/investigating alerts: **{k['open_alerts']}**"]
    if len(peak):
        lines.append(f"- Busiest hour: {peak.index[0]} ({int(peak.iat[0])} events)")
    if len(sev):
        lines += ["", "## Alerts by severity"] + [f"- {r.severity}: {r.alerts}" for r in sev.itertuples()]
    if len(rules):
        lines += ["", "## Most frequent alerts"] + [f"- {r.rule_name}: {r.alerts}" for r in rules.itertuples()]
    if len(ips):
        lines += ["", "## Highest-risk source IPs"] + [
            f"- {r.ip} - {r.classification}, risk {r.risk_score}, confidence {r.confidence}% ({r.rules_triggered})"
            for r in ips.itertuples()]
    lines += ["", "_Alerts are rule-based indicators with stated confidence, not verdicts. "
              "Rows tagged 'simulated' are test data and not real activity._"]
    return "\n".join(lines)
