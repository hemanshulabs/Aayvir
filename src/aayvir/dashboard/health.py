"""Policy coverage, recorded control outcomes and service evidence."""
from collections import Counter

import plotly.graph_objects as go
import streamlit as st

COLORS = {"Safe": "#209980", "Critical": "#DF534B", "Unverified": "#8594A8"}


@st.fragment(run_every=15)
def render(api, label):
    data = api("/api/policies/health", ignore_statuses=(404,))
    if not data:
        st.info("Policy evidence is unavailable. Check the API version.")
        return
    st.subheader("Policy health")
    st.caption("Latest 500 lab incidents · UTC · Refreshed every 15 seconds. Safety applies to each test only.")
    policies = data["policies"]
    events = data["events"]
    left, right = st.columns(2)
    policy = left.selectbox("Policy version", ["All policies"] + [p["policy"] for p in policies])
    attack = right.selectbox("Detected family", ["All families"] + sorted({e["attack"] for e in events}),
                             format_func=lambda a: a if a == "All families" else label(a))
    rows = [e for e in events if (policy == "All policies" or e["policy"] == policy)
            and (attack == "All families" or e["attack"] == attack)]
    counts = Counter(e["state"] for e in rows)
    if rows:
        latest = rows[0]
        text = f"Latest matching test · {latest['state']}  /  {label(latest['attack'])}  /  {latest['policy']}  —  {latest['reason']}"
        {"Critical": st.warning, "Safe": st.success, "Unverified": st.info}[latest["state"]](text)
        for panel, state in zip(st.columns(3), COLORS):
            panel.metric(state, counts[state], help={"Safe": "Confirmed containment", "Critical": "Confirmed bypass",
                         "Unverified": "Observation only or insufficient evidence"}[state])
        left, right = st.columns([2, 3])
        with left:
            st.markdown("#### Safety results")
            fig = go.Figure(go.Pie(labels=list(COLORS), values=[counts[s] for s in COLORS],
                                   marker_colors=list(COLORS.values()), hole=.66, sort=False,
                                   textinfo="value", hovertemplate="%{label} · %{value}<extra></extra>"))
            fig.add_annotation(text=f"{len(rows)} tests", x=.5, y=.5, showarrow=False)
            fig.update_layout(height=255, margin=dict(l=0, r=0, t=5, b=0), legend_orientation="h")
            st.plotly_chart(fig, theme=None, width="stretch", config={"displayModeBar": False})
        with right:
            st.markdown("#### Latest 30 tests")
            fig = go.Figure()
            recent = rows[:30][::-1]
            for state, color in COLORS.items():
                points = [(n, e) for n, e in enumerate(recent, 1) if e["state"] == state]
                fig.add_scatter(x=[n for n, _ in points], y=[state] * len(points), mode="markers",
                                marker=dict(color=color, size=12), name=state,
                                text=[f"{label(e['attack'])} · {e['policy']}<br>{e['time']}" for _, e in points],
                                hovertemplate="%{text}<br>%{y}<extra></extra>")
            fig.update_yaxes(categoryorder="array", categoryarray=["Safe", "Unverified", "Critical"])
            fig.update_xaxes(title="Test order · newest on right", dtick=max(1, len(recent)//6))
            fig.update_layout(height=255, showlegend=False, margin=dict(l=0, r=10, t=5, b=0))
            st.plotly_chart(fig, theme=None, width="stretch", config={"displayModeBar": False})
        st.caption("Severity estimates the threat. A critical threat can still have a safe result if containment held.")
        st.dataframe([{"Time": e["time"][:19], "Expected": label(e["expected"]) if e["expected"] else "—",
                       "Detected": label(e["attack"]), "Severity": e["severity"], "Policy": e["policy"],
                       "Result": e["outcome"], "Safety": e["state"], "Reason": e["reason"], "ID": e["id"]}
                      for e in rows], hide_index=True, width="stretch", height=230)
        lookup = {e["id"]: e for e in rows}
        selected = st.selectbox("Control evidence", list(lookup),
            format_func=lambda key: f"{lookup[key]['state']} · {label(lookup[key]['attack'])} · {key}")
        event = lookup[selected]
        st.write(event["reason"])
        st.caption(f"{event['transport'] or 'No transport recorded'} · HTTP {event['http_status'] or 'unknown'}")
        st.dataframe(event["controls"], hide_index=True, width="stretch")
    else:
        st.info("No matching tests. Safety is unverified.")
    st.markdown("#### All policies")
    st.caption("All families in the saved window. Untested policies have no recorded result.")
    st.dataframe([{"Policy": p["policy"], "Status": p["status"], "Tests": str(sum(p["counts"].values()) or "Untested"),
                   **p["counts"], "Families": p["families"], "Severity": p["severities"],
                   "Controls": ", ".join(p["controls"])} for p in policies], hide_index=True, width="stretch")
