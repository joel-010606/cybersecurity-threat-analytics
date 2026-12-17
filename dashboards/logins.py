import plotly.express as px
import streamlit as st

from analytics import metrics
from dashboards.common import chart, empty


def render(origins):
    t = metrics.login_trend(origins)
    if empty(t):
        return
    k = metrics.kpis(origins)
    total = k["failed_logins"] + k["successful_logins"]
    c = st.columns(3)
    c[0].metric("Failed", k["failed_logins"])
    c[1].metric("Successful", k["successful_logins"])
    c[2].metric("Failure rate", f"{(k['failed_logins'] / total * 100 if total else 0):.1f}%")
    chart(px.bar(t, x="period", y="attempts", color="status", barmode="stack",
                 color_discrete_map={"failure": "#ff4b4b", "success": "#2ecc71"},
                 title="Login activity per hour"), "lg_trend")
    l, r = st.columns(2)
    with l:
        ip = metrics.top_failed_ips(origins)
        st.markdown("**Repeated authentication failures by source**")
        st.dataframe(ip, hide_index=True, width="stretch")
    with r:
        u = metrics.top_targeted_users(origins)
        if not empty(u):
            chart(px.bar(u, x="failures", y="username", orientation="h", title="Most targeted accounts")
                  .update_yaxes(autorange="reversed"), "lg_users")
