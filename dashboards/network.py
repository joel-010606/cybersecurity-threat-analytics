import plotly.express as px
import streamlit as st

from analytics import metrics
from dashboards.common import chart, empty


def render(origins):
    p = metrics.protocol_distribution(origins)
    if empty(p, "No network data. Configure ZEEK_CONN_LOG / WIRESHARK_CSV or load simulated data."):
        return
    l, r = st.columns(2)
    with l:
        chart(px.pie(p, names="protocol", values="connections", title="Protocol distribution", hole=0.45), "nw_proto")
    with r:
        d = metrics.top_dst_ports(origins)
        chart(px.bar(d.astype({"dst_port": str}), x="dst_port", y="connections", title="Top destination ports"), "nw_ports")
    v = metrics.traffic_volume(origins)
    chart(px.line(v, x="period", y="mb", title="Traffic volume (MB per hour)"), "nw_vol")
    st.markdown("**Top talkers** - a high `distinct_targets` value with few bytes is a scan-like pattern")
    st.dataframe(metrics.top_talkers(origins), hide_index=True, width="stretch")
    a = metrics.alerts(origins)
    a = a[a["rule_name"].str.contains("scan|traffic", case=False)]
    st.markdown("**Unusual connection patterns flagged by rules**")
    if a.empty:
        st.success("No scan or volume anomalies flagged.")
    else:
        st.dataframe(a[["severity", "rule_name", "src_ip", "host", "confidence", "status", "evidence"]],
                     hide_index=True, width="stretch")
