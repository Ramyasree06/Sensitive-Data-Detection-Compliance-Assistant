# Sensitive Data Detection & Compliance Assistant

An AI-powered Streamlit application that scans PDF/TXT/CSV documents for
sensitive/confidential information (Aadhaar, PAN, emails, phone numbers,
credit cards, bank details, API keys/passwords, employee IDs, confidential
business text), classifies overall document risk, generates a compliance
summary, and answers natural-language questions about the document.

## Demo
- Demo video: `<add your 2-5 min recording link here>`
- Deployed app: `<add Streamlit Community Cloud / Render link here>`

## 1. Setup Instructions

```bash
git clone <your-repo-url>
cd sensitive-data-compliance-assistant

python3 -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate

pip install -r requirements.txt

# Optional: enable LLM-enhanced summaries and free-form Q&A
export ANTHROPIC_API_KEY="your-key-here"     # Windows: set ANTHROPIC_API_KEY=...

streamlit run app.py
```

Then open the URL Streamlit prints (usually `http://localhost:8501`) and
upload a file from `sample_data/sample.txt` to try it immediately.

## 2. Architecture Overview

```
                 ┌────────────────────┐
   Upload  ───▶  │   file_readers.py  │  PDF / TXT / CSV → plain text
                 └─────────┬──────────┘
                           ▼
                 ┌────────────────────┐
                 │   detectors.py     │  Regex + rule-based PII/secret
                 │                    │  detection + Luhn validation for
                 │                    │  card numbers + masking
                 └─────────┬──────────┘
                           ▼
                 ┌────────────────────┐
                 │     risk.py        │  Weighted scoring → Low/Med/High
                 └─────────┬──────────┘
                           ▼
                 ┌────────────────────┐
                 │      qa.py         │  Compliance summary generator +
                 │                    │  Q&A (rule-based, optional LLM
                 │                    │  call to Claude if API key set)
                 └─────────┬──────────┘
                           ▼
                 ┌────────────────────┐
                 │      app.py        │  Streamlit UI: metrics, findings
                 │                    │  table, summary tab, chat tab
                 └────────────────────┘
```

Each module is independent and unit-testable in isolation
(`detectors.detect_sensitive_data(text)` can be tested without Streamlit
or any file at all — see the smoke test in the repo).

## 3. AI/ML Approach Used

This project uses a **hybrid detection + generation approach**, chosen
deliberately over a pure LLM pipeline:

- **Detection layer (deterministic):** Aadhaar, PAN, credit cards, emails,
  phone numbers, bank/IFSC codes, API keys and passwords all follow known,
  strict formats. Regex + the **Luhn algorithm** (for credit card
  validation) give high precision/recall with zero latency and zero API
  cost — critical for a compliance tool where every flag must be
  explainable and auditable ("why was this flagged?" -> "it matched the
  PAN format regex").
- **Free-text detection:** "Confidential Business Information" has no
  fixed format, so it's detected via a keyword list
  (`confidential`, `trade secret`, `proprietary`, `NDA`, etc.). This is
  the layer that would benefit most from a real NER/classification model
  (see Future Improvements).
- **Risk classification:** a transparent weighted-scoring rule
  (High=3, Medium=2, Low=1 points per finding) rather than a black-box
  classifier, so risk scores can be justified during an audit.
- **Generative layer (optional, "AI-powered"):** if `ANTHROPIC_API_KEY`
  is set, the structured findings + document risk are passed to
  **Claude (Anthropic API)** to produce a more natural-language
  compliance summary and to answer free-form questions that don't match
  the rule-based fast paths. If no key is set, the app still fully works
  using deterministic templates — this fallback design keeps the tool
  usable offline/for-free while still being "AI-powered" when a key is
  available.

## 4. Challenges Faced

- **False positives on generic numbers:** Aadhaar (12 digits) and phone
  numbers can overlap with other numeric IDs in a document. Mitigated
  partially with format anchors and Luhn validation for card numbers;
  full disambiguation would need contextual NER.
- **PDF text extraction quality:** scanned/image-based PDFs return no
  text via `pypdf` — this is called out explicitly under Future
  Improvements (OCR).
- **Balancing deterministic vs. generative answers:** decided to keep
  rule-based fast paths for the four required example questions (fast,
  free, reliable) and only fall back to the LLM for open-ended
  questions, rather than routing everything through an LLM call.
- **Masking without breaking readability:** designed a per-category
  masking function so redacted values still visually indicate their
  type (e.g. last 4 digits shown) without exposing the full value.

## 5. Future Improvements

- **OCR support** (e.g. `pytesseract`) for scanned/image PDFs.
- **spaCy/HuggingFace NER** for context-based sensitive entities
  (person names, addresses, organization names) beyond fixed-format PII.
- **RAG with FAISS/ChromaDB** for multi-document Q&A over a document
  corpus instead of single-document context stuffing.
- **Audit logging**: persist every scan + Q&A interaction with
  timestamps for compliance audit trails.
- **Multi-document dashboard** with historical risk trends.
- **Dockerfile + CI** for one-command deployment.
- **Role-based redaction**: different masking levels depending on the
  viewer's role (e.g. HR sees full PAN, external auditor sees masked only).

## Project Structure

```
.
├── app.py              # Streamlit UI
├── detectors.py         # Regex/rule-based PII detection engine
├── risk.py               # Risk scoring & classification
├── qa.py                  # Compliance summary + Q&A (rule-based + optional LLM)
├── file_readers.py        # PDF/TXT/CSV ingestion
├── requirements.txt
├── sample_data/
│   └── sample.txt          # Sample document for testing/demo
└── README.md
```

## Tech Stack

Python, Streamlit, Pandas, pypdf, regex, Anthropic Claude API (optional).
