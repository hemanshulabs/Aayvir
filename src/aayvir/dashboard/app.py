"""Initial evaluator-facing dashboard shell."""

import streamlit as st

st.set_page_config(page_title="AAYVIR", page_icon="🛡️", layout="wide")
st.title("AAYVIR - Adaptive AI Defence Lab")
st.caption("Simulation mode · isolated lab only")
st.info("Foundation scaffold is ready. Connect incident storage and runtime workflows in the next phase.")
left, right = st.columns(2)
left.metric("Model families planned", "8")
right.metric("External lab controls", "Disabled")
