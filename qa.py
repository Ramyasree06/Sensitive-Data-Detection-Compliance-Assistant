"""
qa.py
-----
Two things live here:

1. generate_compliance_summary() - builds a compliance/security summary
   (observations, risks, remediation) from the detection results.
2. answer_question() - lets the user ask free-text questions about the
   uploaded document.

AI/ML approach:
   - Primary path is fully rule-based / template-based (deterministic,
     explainable, works with zero API cost - important for a compliance
     tool where you must be able to justify every output).
   - OPTIONAL: if an ANTHROPIC_API_KEY (or OPENAI_API_KEY) environment
     variable is set, we call the LLM to turn the structured findings
     into a more natural-language summary / answer. This keeps the tool
     usable offline, but "AI-powered" when a key is available - this is
     called a "hybrid" approach and is worth mentioning in the README.
"""

import os
from detectors import Finding, summarize_counts
from risk import classify_document_risk

# ---------------------------------------------------------------------
# Optional LLM integration
# ---------------------------------------------------------------------
def _llm_available() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY"))


def _call_llm(prompt: str) -> str | None:
    """Best-effort call to Claude via the Anthropic SDK.
    Returns None if unavailable/fails, so callers can fall back."""
    if not _llm_available():
        return None
    try:
        import anthropic

        client = anthropic.Anthropic()
        response = client.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=600,
            messages=[{"role": "user", "content": prompt}],
        )
        return "".join(
            block.text for block in response.content if block.type == "text"
        )
    except Exception:
        return None


# ---------------------------------------------------------------------
# Compliance Summary
# ---------------------------------------------------------------------
REMEDIATION_MAP = {
    "Aadhaar Number": "Mask/redact Aadhaar numbers; store only last 4 digits if required, encrypt at rest.",
    "PAN Number": "Redact PAN numbers in shared documents; restrict access to Finance/HR only.",
    "Email Address": "Avoid sharing personal emails in bulk documents; use hashed identifiers where possible.",
    "Phone Number": "Mask phone numbers before sharing externally; apply data minimization.",
    "Credit Card Number": "Never store raw card numbers (PCI-DSS violation) - tokenize immediately or remove.",
    "Bank Account / IFSC": "Encrypt bank details at rest and in transit; limit access via role-based controls.",
    "API Key / Secret": "Rotate the exposed key immediately and move secrets to a vault (e.g. AWS Secrets Manager).",
    "Password": "Rotate the exposed password immediately; never store plaintext credentials in documents.",
    "Employee ID": "Low sensitivity, but avoid pairing with other PII in public-facing files.",
    "Confidential Business Information": "Apply document classification labels and restrict distribution (NDA-gated).",
}


def generate_compliance_summary(findings: list[Finding], doc_name: str = "document") -> str:
    counts = summarize_counts(findings)
    risk = classify_document_risk(findings)

    if not findings:
        base_summary = (
            f"No sensitive/confidential data patterns were detected in '{doc_name}'. "
            f"Overall Risk Level: {risk['level']}.\n\n"
            "Compliance Observations:\n- No PII, financial, or credential patterns matched.\n\n"
            "Security Risks:\n- None identified by the automated scan. Manual review still "
            "recommended for context-dependent sensitive data.\n\n"
            "Suggested Remediation Steps:\n- No immediate action required."
        )
    else:
        obs_lines = "\n".join(f"- Found {c} instance(s) of {k}" for k, c in counts.items())
        risk_lines = "\n".join(
            f"- {k}: classified as {v_risk_for(k)} risk" for k in counts
        )
        remediation_lines = "\n".join(
            f"- {k}: {REMEDIATION_MAP.get(k, 'Review and restrict access.')}" for k in counts
        )

        base_summary = (
            f"Overall Risk Level: {risk['level']} "
            f"(Score: {risk['score']} | High: {risk['high_count']}, "
            f"Medium: {risk['medium_count']}, Low: {risk['low_count']})\n\n"
            f"Compliance Observations:\n{obs_lines}\n\n"
            f"Security Risks:\n{risk_lines}\n\n"
            f"Suggested Remediation Steps:\n{remediation_lines}"
        )

    # Try LLM enhancement (optional)
    llm_prompt = (
        "You are a data compliance assistant. Rewrite the following structured "
        "findings into a short, clear compliance/security summary for a business "
        "audience. Keep the three sections: Compliance Observations, Security Risks, "
        "Suggested Remediation Steps. Be concise.\n\n" + base_summary
    )
    llm_output = _call_llm(llm_prompt)
    return llm_output if llm_output else base_summary


def v_risk_for(category: str) -> str:
    from detectors import RISK_MAP
    return RISK_MAP.get(category, "Medium")


# ---------------------------------------------------------------------
# Question Answering
# ---------------------------------------------------------------------
def answer_question(question: str, text: str, findings: list[Finding]) -> str:
    q = question.lower().strip()
    counts = summarize_counts(findings)
    risk = classify_document_risk(findings)

    # Rule-based fast paths for common questions
    if "how many" in q:
        for category in counts:
            if category.lower().split()[0] in q:
                return f"There are {counts[category]} instance(s) of {category} detected."
        # generic "how many" -> total
        if "sensitive" in q or "total" in q:
            return f"Total sensitive data items detected: {risk['total_findings']}."

    if "what sensitive data" in q or "list" in q and "sensitive" in q:
        if not counts:
            return "No sensitive data was detected in this document."
        lines = "\n".join(f"- {k}: {v}" for k, v in counts.items())
        return f"The following sensitive data categories were detected:\n{lines}"

    if "summar" in q:
        return generate_compliance_summary(findings)

    if "compliance risk" in q or "risk" in q:
        return (
            f"Overall document risk level: {risk['level']} "
            f"(High-risk items: {risk['high_count']}, Medium: {risk['medium_count']}, "
            f"Low: {risk['low_count']})."
        )

    # Fallback: try LLM with document context, else simple keyword search
    llm_prompt = (
        "Answer the user's question using ONLY the context below. Be concise.\n\n"
        f"Detected sensitive data summary: {counts}\n"
        f"Overall risk: {risk['level']}\n\n"
        f"Document text (truncated):\n{text[:3000]}\n\n"
        f"Question: {question}"
    )
    llm_output = _call_llm(llm_prompt)
    if llm_output:
        return llm_output

    # Simple fallback: keyword search in text
    keywords = [w for w in q.split() if len(w) > 3]
    matches = []
    for line in text.split("\n"):
        if any(kw in line.lower() for kw in keywords):
            matches.append(line.strip())
        if len(matches) >= 3:
            break
    if matches:
        return "Relevant excerpt(s) found:\n" + "\n".join(matches)
    return (
        "I couldn't find a specific rule-based answer for that question. "
        "Try asking about counts, sensitive data types, risk level, or a summary. "
        "(Tip: set ANTHROPIC_API_KEY to enable free-form Q&A via Claude.)"
    )
