import plotly.express as px
import streamlit as st

SEV_COLORS = {"Critical": "#ff4b4b", "High": "#ff8c42", "Medium": "#ffd23f",
              "Low": "#4cc9f0", "Informational": "#8d99ae"}
SEV_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]
ORIGIN_ICON = {"live": "🟢 live", "historical": "🟡 historical", "simulated": "🧪 simulated"}


def style(fig, height=320):
    fig.update_layout(template="plotly_dark", height=height, margin=dict(l=10, r=10, t=40, b=10),
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")
    return fig


def chart(fig, key=None):
    st.plotly_chart(style(fig), width="stretch", key=key)


def empty(df, msg="No data for the selected origins yet. Run a collection or load simulated test data."):
    if df is None or len(df) == 0:
        st.info(msg)
        return True
    return False


def sev_badge(sev):
    return {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵", "Informational": "⚪"}.get(sev, "") + f" {sev}"
