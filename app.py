"""Cybersecurity Threat Analytics Dashboard  -  run with:  streamlit run app.py"""
from datetime import datetime, timezone

import streamlit as st

import config
import pipeline
from analytics import metrics
from dashboards import ip_intel, logins, network, overview, reports, threats, vulns
from dashboards.common import ORIGIN_ICON
from database import db

config.setup_logging()
st.set_page_config(page_title="Threat Analytics", page_icon="🛡️", layout="wide")
db.init_db()

PAGES = {"🏠 Overview": overview, "🚨 Threat Monitoring": threats, "🌐 IP Intelligence": ip_intel,
         "🔑 Login Analytics": logins, "📡 Network Analytics": network, "🐞 Vulnerability Analytics": vulns,
         "📄 Reports": reports}

with st.sidebar:
    st.title("🛡️ Threat Analytics")
    page = st.radio("Navigate", list(PAGES), label_visibility="collapsed")
    st.divider()
    present = db.available_origins()
    origins = st.multiselect("Data origin", list(ORIGIN_ICON), default=present or ["live"],
                             format_func=ORIGIN_ICON.get)
    refresh = st.select_slider("Auto-refresh (s)", [0, 10, 30, 60, 300], value=30,
                               help="0 = off. Refresh re-reads the database; use the button or "
                                    "`python pipeline.py --loop` to collect new data.")
    if st.button("▶ Run collection now", width="stretch"):
        with st.spinner("Collecting, cleaning, detecting..."):
            st.session_state["run"] = pipeline.run_once()
    if st.button("🧪 Load SIMULATED test data", width="stretch"):
        with st.spinner("Generating simulated events..."):
            st.session_state["sim"] = pipeline.load_simulated()
        st.rerun()
    st.markdown("**Collector status**")
    fs = metrics.feed_status()
    if fs.empty:
        st.caption("No collection run yet.")
    for r in fs.itertuples():
        icon = {"ok": "🟢", "error": "🔴"}.get(r.status, "🟡")
        st.caption(f"{icon} {r.collector}: {r.status} - {r.message} ({r.run_time} UTC)")


def _body():
    st.caption(f"Last refresh: {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S} UTC · "
               f"origins: {', '.join(origins) or 'none selected'}")
    if "simulated" in origins:
        st.warning("🧪 Simulated test data is included. It is NOT real activity - deselect it for real monitoring.")
    PAGES[page].render(origins)


st.fragment(run_every=refresh or None)(_body)()
