"""
detectors.py
------------
Regex + rule based sensitive-data detection engine.

Design choice (explain this in the interview):
- We use regex/rule-based detection instead of a heavy NER model because:
    1. PII like Aadhaar/PAN/credit-cards follow strict, well-known formats
       -> regex gives near-100% recall/precision for these, cheaply, offline.
    2. It's fast, needs no GPU/API cost, and is fully explainable
       (important for a "compliance" tool - auditors want to know WHY
       something was flagged).
    3. spaCy/NER is added as an OPTIONAL layer for free-text entities like
       "Confidential Business Information" that doesn't have a fixed pattern.
"""

import re
from dataclasses import dataclass, field


@dataclass
class Finding:
    category: str          # e.g. "PAN Number"
    value: str              # matched raw text
    masked_value: str        # redacted version for display
    risk_level: str          # Low / Medium / High (per-item)
    line_context: str = ""   # surrounding text for reference


# ---------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------
PATTERNS = {
    "Aadhaar Number": r"\b\d{4}\s?\d{4}\s?\d{4}\b",
    "PAN Number": r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
    "Email Address": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    "Phone Number": r"\b(?:\+91[-\s]?)?[6-9]\d{9}\b",
    "Credit Card Number": r"\b(?:\d[ -]*?){13,16}\b",
    "Bank Account / IFSC": r"\b[A-Z]{4}0[A-Z0-9]{6}\b",
    "API Key / Secret": r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|sk-[A-Za-z0-9]{10,})\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{8,}['\"]?",
    "Password": r"(?i)\bpassword\s*[:=]\s*['\"]?\S+['\"]?",
    "Employee ID": r"\b(?:EMP|EID|EMPID)[-_]?\d{3,7}\b",
}

CONFIDENTIAL_KEYWORDS = [
    "confidential", "internal use only", "trade secret", "proprietary",
    "do not distribute", "restricted", "classified", "nda", "non-disclosure",
]

# Per-category default risk level
RISK_MAP = {
    "Aadhaar Number": "High",
    "PAN Number": "High",
    "Credit Card Number": "High",
    "Bank Account / IFSC": "High",
    "API Key / Secret": "High",
    "Password": "High",
    "Email Address": "Medium",
    "Phone Number": "Medium",
    "Employee ID": "Low",
    "Confidential Business Information": "Medium",
}


def _luhn_check(number: str) -> bool:
    """Validate credit-card-like numbers using the Luhn algorithm
    to cut down false positives from Credit Card regex."""
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def _mask(value: str, category: str) -> str:
    """Return a masked/redacted version of the matched value."""
    if category == "Email Address":
        name, _, domain = value.partition("@")
        return name[:2] + "***@" + domain
    digits_only = re.sub(r"\D", "", value)
    if len(digits_only) >= 4:
        return "X" * (len(value) - 4) + value[-4:]
    return "*" * len(value)


def detect_sensitive_data(text: str) -> list[Finding]:
    findings: list[Finding] = []

    for category, pattern in PATTERNS.items():
        for match in re.finditer(pattern, text):
            value = match.group().strip()

            # Reduce false positives for credit cards using Luhn
            if category == "Credit Card Number" and not _luhn_check(value):
                continue
            # Aadhaar and phone numbers can overlap with generic 10/12 digit
            # numbers - keep as-is for this assignment scope but flag clearly.

            start = max(0, match.start() - 25)
            end = min(len(text), match.end() + 25)
            context = text[start:end].replace("\n", " ")

            findings.append(
                Finding(
                    category=category,
                    value=value,
                    masked_value=_mask(value, category),
                    risk_level=RISK_MAP.get(category, "Medium"),
                    line_context=context,
                )
            )

    # Confidential business info - keyword based
    lower_text = text.lower()
    for kw in CONFIDENTIAL_KEYWORDS:
        for match in re.finditer(re.escape(kw), lower_text):
            start = max(0, match.start() - 25)
            end = min(len(text), match.end() + 25)
            context = text[start:end].replace("\n", " ")
            findings.append(
                Finding(
                    category="Confidential Business Information",
                    value=kw,
                    masked_value=kw,
                    risk_level=RISK_MAP["Confidential Business Information"],
                    line_context=context,
                )
            )

    return findings


def summarize_counts(findings: list[Finding]) -> dict:
    """Category -> count, used for QA and dashboard."""
    counts: dict = {}
    for f in findings:
        counts[f.category] = counts.get(f.category, 0) + 1
    return counts
