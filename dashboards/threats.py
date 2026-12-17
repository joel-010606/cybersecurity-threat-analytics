import streamlit as st

import config
from analytics import metrics
from database import db
from dashboards.common import SEV_ORDER, empty, sev_badge


def render(origins):
    df = metrics.alerts(origins)
    if empty(df, "No alerts yet."):
        return
    c = st.columns([2, 2, 3])
    sev = c[0].multiselect("Severity", SEV_ORDER, default=SEV_ORDER)
    stat = c[1].multiselect("Status", config.ALERT_STATUSES, default=["Open", "Investigating"])
    q = c[2].text_input("Search (IP, host, rule, evidence)")
    f = df[df["severity"].isin(sev) & df["status"].isin(stat)]
    if q:
        mask = f.astype(str).apply(lambda col: col.str.contains(q, case=False, na=False)).any(axis=1)
        f = f[mask]
    st.caption(f"{len(f)} of {len(df)} alerts")
    st.dataframe(f.drop(columns=["evidence"]), width="stretch", hide_index=True, height=300)
    st.subheader("Alert detail and triage")
    if f.empty:
        return
    pick = st.selectbox("Alert", f["alert_id"],
                        format_func=lambda i: f"#{i} - {f.set_index('alert_id').loc[i, 'rule_name']}")
    a = f.set_index("alert_id").loc[pick]
    st.markdown(f"**{sev_badge(a['severity'])}** · confidence **{a['confidence']}% ({a['confidence_label']})** "
                f"· source `{a['src_ip']}` · host `{a['host']}` · origin `{a['data_origin']}`")
    st.write(a["evidence"])
    new = st.selectbox("Set status", config.ALERT_STATUSES, index=config.ALERT_STATUSES.index(a["status"]))
    if st.button("Update status") and new != a["status"]:
        db.update_alert_status(pick, new)
        st.success("Status updated - visible on next refresh.")
