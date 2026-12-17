import plotly.express as px
import streamlit as st

from analytics import metrics
from dashboards.common import chart, empty


def render(origins):
    ips = metrics.suspicious_ips(origins)
    if empty(ips, "No IPs have triggered any rule yet."):
        return
    st.caption("'Suspicious' needs 2+ independent rule types to agree. A single indicator only reaches 'Watchlist'.")
    show = ips.drop(columns=["evidence", "updated_at"])
    st.dataframe(show, width="stretch", hide_index=True)
    chart(px.bar(ips.head(15), x="risk_score", y="ip", color="classification", orientation="h",
                 title="Risk score by source IP").update_yaxes(autorange="reversed"), "ip_risk")
    ip = st.selectbox("Investigate IP", ips["ip"])
    d = metrics.ip_detail(ip)
    st.markdown("**Threat intelligence matches**")
    if d["ti"].empty:
        st.info("No reputation data stored for this IP (feeds not configured, address is internal, or not yet checked).")
    else:
        st.dataframe(d["ti"], hide_index=True, width="stretch")
    st.markdown("**Alerts and evidence**")
    st.dataframe(d["alerts"], hide_index=True, width="stretch")
