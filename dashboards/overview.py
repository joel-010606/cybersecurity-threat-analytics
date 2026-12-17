import plotly.express as px
import streamlit as st

from analytics import metrics
from dashboards.common import SEV_COLORS, SEV_ORDER, chart, empty


def render(origins):
    k = metrics.kpis(origins)
    c = st.columns(4)
    c[0].metric("Total events", f"{k['total_events']:,}")
    c[1].metric("Critical alerts (open)", k["critical_alerts"])
    c[2].metric("Suspicious IPs", k["suspicious_ips"])
    c[3].metric("Failed logins", f"{k['failed_logins']:,}")
    c = st.columns(4)
    c[0].metric("Successful logins", f"{k['successful_logins']:,}")
    c[1].metric("Unique source IPs", k["unique_src_ips"])
    c[2].metric("Open / investigating alerts", k["open_alerts"])
    c[3].metric("Latest event (UTC)", k["last_event"] or "-")
    left, right = st.columns(2)
    with left:
        sev = metrics.severity_distribution(origins)
        if not empty(sev):
            chart(px.bar(sev, x="severity", y="alerts", color="severity", color_discrete_map=SEV_COLORS,
                         category_orders={"severity": SEV_ORDER}, title="Alerts by severity"), "ov_sev")
    with right:
        r = metrics.top_alert_rules(origins)
        if not empty(r):
            chart(px.bar(r, x="alerts", y="rule_name", orientation="h", title="Most frequently triggered alerts")
                  .update_yaxes(autorange="reversed"), "ov_rules")
    left, right = st.columns(2)
    with left:
        ev = metrics.events_by_period(origins, "hour")
        if not empty(ev):
            chart(px.area(ev, x="period", y="events", color="category", title="Events per hour"), "ov_hour")
    with right:
        h = metrics.top_hosts(origins)
        if not empty(h):
            chart(px.bar(h, x="events", y="host", orientation="h", title="Top affected hosts")
                  .update_yaxes(autorange="reversed"), "ov_hosts")
    tr = metrics.alert_trend(origins)
    if len(tr):
        chart(px.bar(tr, x="day", y="alerts", color="severity", color_discrete_map=SEV_COLORS,
                     title="Threat trend (alerts per day)"), "ov_trend")
