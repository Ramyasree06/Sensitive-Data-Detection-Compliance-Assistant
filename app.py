"""
app.py
------
Streamlit UI for the Sensitive Data Detection & Compliance Assistant.

Run with:  streamlit run app.py
"""

import streamlit as st
import pandas as pd

from file_readers import load_document
from detectors import detect_sensitive_data, summarize_counts
from risk import classify_document_risk
from qa import generate_compliance_summary, answer_question

st.set_page_config(page_title="Sensitive Data & Compliance Assistant", layout="wide")

st.title("🔒 Sensitive Data Detection & Compliance Assistant")
st.caption(
    "Upload a PDF / TXT / CSV document to detect sensitive information, "
    "classify risk, get a compliance summary, and ask questions."
)

# ---------------------------------------------------------------------
# Session state
# ---------------------------------------------------------------------
if "doc_text" not in st.session_state:
    st.session_state.doc_text = None
if "findings" not in st.session_state:
    st.session_state.findings = None
if "doc_name" not in st.session_state:
    st.session_state.doc_name = None
if "chat_history" not in st.session_state:
    st.session_state.chat_history = []

# ---------------------------------------------------------------------
# Sidebar - upload
# ---------------------------------------------------------------------
with st.sidebar:
    st.header("📄 Upload Document")
    uploaded_file = st.file_uploader("Choose a file", type=["pdf", "txt", "csv"])
    redact_mode = st.checkbox("Show masked values only (redaction mode)", value=True)

    if uploaded_file is not None:
        if st.button("Analyze Document", type="primary"):
            with st.spinner("Reading and analyzing document..."):
                text = load_document(uploaded_file, uploaded_file.name)
                findings = detect_sensitive_data(text)
                st.session_state.doc_text = text
                st.session_state.findings = findings
                st.session_state.doc_name = uploaded_file.name
                st.session_state.chat_history = []
            st.success("Analysis complete!")

    st.divider()
    st.caption(
        "Tip: set the `ANTHROPIC_API_KEY` environment variable before "
        "launching to enable LLM-enhanced summaries & free-form Q&A."
    )

# ---------------------------------------------------------------------
# Main area
# ---------------------------------------------------------------------
if st.session_state.findings is None:
    st.info("👈 Upload a document and click **Analyze Document** to get started.")
else:
    findings = st.session_state.findings
    risk = classify_document_risk(findings)
    counts = summarize_counts(findings)

    # --- Top metrics ---
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Overall Risk", risk["level"])
    col2.metric("High-Risk Items", risk["high_count"])
    col3.metric("Medium-Risk Items", risk["medium_count"])
    col4.metric("Total Findings", risk["total_findings"])

    risk_color = {"High Risk": "🔴", "Medium Risk": "🟠", "Low Risk": "🟢"}
    st.subheader(f"{risk_color.get(risk['level'], '')} {risk['level']} Document")

    tab1, tab2, tab3, tab4 = st.tabs(
        ["🔍 Detected Data", "📊 Compliance Summary", "💬 Ask Questions", "📄 Raw Text"]
    )

    # --- Tab 1: Findings table ---
    with tab1:
        if not findings:
            st.write("No sensitive data detected.")
        else:
            rows = []
            for f in findings:
                rows.append(
                    {
                        "Category": f.category,
                        "Value": f.masked_value if redact_mode else f.value,
                        "Risk Level": f.risk_level,
                        "Context": f.line_context,
                    }
                )
            df = pd.DataFrame(rows)
            st.dataframe(df, use_container_width=True)

            st.bar_chart(pd.Series(counts, name="Count"))

    # --- Tab 2: Compliance Summary ---
    with tab2:
        with st.spinner("Generating summary..."):
            summary = generate_compliance_summary(findings, st.session_state.doc_name)
        st.markdown(summary)
        st.download_button(
            "Download Summary (.txt)",
            data=summary,
            file_name=f"{st.session_state.doc_name}_compliance_summary.txt",
        )

    # --- Tab 3: Q&A ---
    with tab3:
        st.write("Ask a question about the uploaded document:")
        example_qs = [
            "What sensitive data exists in the document?",
            "How many email addresses are present?",
            "Summarize this document.",
            "What compliance risks are identified?",
        ]
        cols = st.columns(len(example_qs))
        picked = None
        for c, q in zip(cols, example_qs):
            if c.button(q):
                picked = q

        user_q = st.text_input("Or type your own question:")
        question = picked or user_q

        if st.button("Ask") or picked:
            if question:
                with st.spinner("Thinking..."):
                    answer = answer_question(question, st.session_state.doc_text, findings)
                st.session_state.chat_history.append((question, answer))

        for q, a in reversed(st.session_state.chat_history):
            st.markdown(f"**Q: {q}**")
            st.markdown(a)
            st.divider()

    # --- Tab 4: Raw text ---
    with tab4:
        st.text_area("Extracted document text", st.session_state.doc_text, height=400)
