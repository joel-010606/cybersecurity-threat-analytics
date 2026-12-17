import plotly.express as px
import streamlit as st

from analytics import metrics
from dashboards.common import chart, empty


def render(origins):
    v = metrics.vulnerabilities(origins)
    if empty(v, "No CVE data yet. Run a collection (CISA KEV / NVD need internet access) or load simulated data."):
        return
    c = st.columns(3)
    c[0].metric("CVEs stored", len(v))
    c[1].metric("Known exploited (CISA KEV)", int(v["known_exploited"].sum()))
    c[2].metric("CVSS >= 9.0", int((v["cvss_score"] >= 9).sum()))
    l, r = st.columns(2)
    with l:
        s = v.dropna(subset=["cvss_score"])
        if len(s):
            chart(px.histogram(s, x="cvss_score", nbins=10, title="CVSS score distribution"), "vn_hist")
    with r:
        t = metrics.critical_vuln_trend(origins)
        if len(t):
            chart(px.bar(t, x="day", y="critical_cves", title="Critical CVEs over time (CVSS >= 9)"), "vn_trend")
    q = st.text_input("Search CVE / vendor / product")
    if q:
        v = v[v.astype(str).apply(lambda c: c.str.contains(q, case=False, na=False)).any(axis=1)]
    st.dataframe(v, hide_index=True, width="stretch")
