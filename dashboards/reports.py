from datetime import date, timedelta

import streamlit as st
import plotly.express as px

import config
from analytics import metrics
from dashboards.common import SEV_ORDER, chart, empty
from reports import export


def render(origins):
    st.subheader("Export filtered security events")
    c = st.columns(4)
    start = c[0].date_input("From", date.today() - timedelta(days=7))
    end = c[1].date_input("To", date.today())
    cats = c[2].multiselect("Category", ["authentication", "network"])
    sev = c[3].multiselect("Severity", SEV_ORDER)
    q = st.text_input("Search events (IP, host, user, message)")
    df = metrics.filtered_events(origins, start, end, sev, cats, q)
    st.caption(f"{len(df):,} matching events (max 50,000 per export)")
    st.dataframe(df.head(500), hide_index=True, width="stretch")
    st.download_button("⬇ Download events CSV", export.events_csv(df), "security_events.csv", "text/csv",
                       disabled=df.empty)
    st.divider()
    st.subheader("Analytical summary")
    md = export.summary_markdown(origins)
    st.markdown(md)
    st.download_button("⬇ Download summary (.md)", md, "security_summary.md", "text/markdown")
    st.divider()
    st.subheader("Historical trends")
    p = st.radio("Granularity", ["hour", "day", "week"], index=1, horizontal=True)
    t = metrics.events_by_period(origins, p)
    if not empty(t):
        chart(px.line(t, x="period", y="events", color="category", markers=True,
                      title=f"Events per {p}"), "rp_trend")
