"""Evaluator-facing dashboard with visible safety indicators and emergency controls."""

import pandas as pd
import streamlit as st

from aayvir.core.safety import emergency_stop_manager

st.set_page_config(page_title="AAYVIR Defence Lab", page_icon="🛡️", layout="wide")

# Visible Global Safety Status Banner
status = emergency_stop_manager.get_status()
is_stopped = status["engaged"]

if is_stopped:
    st.error(
        f"🚨 **GLOBAL EMERGENCY STOP ENGAGED** · All scenarios and lab publishing are HALTED.\n\n"
        f"**Reason:** {status['last_reason']} | **Operator:** {status['last_operator']} | "
        f"**Time:** {status['last_transition']}"
    )
else:
    st.success(
        "🛡️ **SYSTEM OPERATIONAL** · Simulation mode active (Loopback targets allow-listed only)."
    )

st.title("AAYVIR - Adaptive AI Defence Lab")
st.caption("Simulation mode · Isolated virtual lab · Safe control execution")

col1, col2, col3, col4 = st.columns(4)
col1.metric("Safety Status", "HALTED" if is_stopped else "OPERATIONAL")
col2.metric("Active Models Planned", "8")
col3.metric("Allowed Targets", "Loopback (127.0.0.1)")
col4.metric("Audit Trail Events", str(status["total_audit_records"]))

st.divider()

# Safety Controls Section
st.subheader("⚡ Global Emergency Controls")

c_left, c_right = st.columns(2)

with c_left:
    st.markdown("### Engage Emergency Stop")
    stop_reason = st.text_input("Stop Reason", value="Manual operator intervention", key="stop_reason")
    stop_operator = st.text_input("Operator Name", value="dashboard_analyst", key="stop_operator")
    if st.button("🛑 ENGAGE EMERGENCY STOP", type="primary", use_container_width=True, disabled=is_stopped):
        emergency_stop_manager.engage(reason=stop_reason, operator=stop_operator)
        st.rerun()

with c_right:
    st.markdown("### Resume System Operations")
    resume_reason = st.text_input("Resumption Reason", value="Verified safe condition restored", key="res_reason")
    resume_operator = st.text_input("Authorizing Operator", value="lead_safety_officer", key="res_operator")
    if st.button("✅ DISENGAGE STOP & RESUME", type="secondary", use_container_width=True, disabled=not is_stopped):
        emergency_stop_manager.disengage(reason=resume_reason, operator=resume_operator)
        st.rerun()

st.divider()

# Audit Log Table
st.subheader("📋 Safety Audit Log (Stop / Resume History)")
audit_entries = emergency_stop_manager.get_audit_log(limit=20)
if audit_entries:
    table_data = [
        {
            "Audit ID": e.entry_id,
            "Timestamp": e.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "Action": e.action,
            "Operator": e.operator,
            "Reason": e.reason,
        }
        for e in audit_entries
    ]
    st.dataframe(pd.DataFrame(table_data), use_container_width=True)
else:
    st.info("No safety transitions recorded yet.")
