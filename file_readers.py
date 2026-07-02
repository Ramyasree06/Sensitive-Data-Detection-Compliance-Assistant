"""
file_readers.py
----------------
Reads PDF / TXT / CSV files and returns raw text content.
Each reader returns a plain string so the rest of the pipeline
(detectors, risk scoring, QA) can work on a single text blob,
regardless of the original file format.
"""

import io
import pandas as pd


def read_txt(file) -> str:
    """file: a file-like object (bytes) or path string."""
    if hasattr(file, "read"):
        raw = file.read()
        if isinstance(raw, bytes):
            return raw.decode("utf-8", errors="ignore")
        return raw
    with open(file, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()


def read_csv(file) -> str:
    """Convert a CSV into a readable text blob (column: value per row)."""
    df = pd.read_csv(file)
    lines = []
    lines.append("Columns: " + ", ".join(df.columns.astype(str)))
    for idx, row in df.iterrows():
        row_text = " | ".join(f"{col}: {row[col]}" for col in df.columns)
        lines.append(row_text)
    return "\n".join(lines)


def read_pdf(file) -> str:
    """Extract text from a PDF using pypdf."""
    from pypdf import PdfReader

    reader = PdfReader(file)
    text_parts = []
    for i, page in enumerate(reader.pages):
        text = page.extract_text() or ""
        text_parts.append(f"--- Page {i + 1} ---\n{text}")
    return "\n".join(text_parts)


def load_document(file, filename: str) -> str:
    """
    Dispatch based on file extension.
    `file` can be a Streamlit UploadedFile, a file path, or bytes buffer.
    """
    ext = filename.lower().split(".")[-1]

    if ext == "txt":
        return read_txt(file)
    elif ext == "csv":
        return read_csv(file)
    elif ext == "pdf":
        return read_pdf(file)
    else:
        raise ValueError(f"Unsupported file type: {ext}")
