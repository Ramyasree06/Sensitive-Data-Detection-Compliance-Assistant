"""
risk.py
-------
Aggregates individual Finding risk levels into one overall
document-level risk classification: Low / Medium / High.

Rule (simple, explainable, weighted scoring):
    High-risk item found      -> +3 points each
    Medium-risk item found    -> +2 points each
    Low-risk item found       -> +1 point each

    total >= 6                -> Document risk: High
    2 <= total < 6             -> Document risk: Medium
    0 < total < 2               -> Document risk: Low
    total == 0                  -> Document risk: Low (no sensitive data found)
"""

from detectors import Finding

WEIGHTS = {"High": 3, "Medium": 2, "Low": 1}


def classify_document_risk(findings: list[Finding]) -> dict:
    score = sum(WEIGHTS.get(f.risk_level, 1) for f in findings)

    if score >= 6:
        level = "High Risk"
    elif score >= 2:
        level = "Medium Risk"
    elif score > 0:
        level = "Low Risk"
    else:
        level = "Low Risk"

    high_items = [f for f in findings if f.risk_level == "High"]
    medium_items = [f for f in findings if f.risk_level == "Medium"]

    return {
        "score": score,
        "level": level,
        "high_count": len(high_items),
        "medium_count": len(medium_items),
        "low_count": len(findings) - len(high_items) - len(medium_items),
        "total_findings": len(findings),
    }
