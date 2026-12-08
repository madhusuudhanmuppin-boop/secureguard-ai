# SecureGuard AI — Programmable LLM Security & Policy Gateway

**SecureGuard AI** is a real-time LLM security gateway and observability dashboard built with **FastAPI**, **SQLite**, and **Colang-inspired programmable policy rails**. It intercepts user prompts and model outputs to block prompt injections, jailbreaks, secret leaks, and sensitive PII before they reach downstream tools or end users.

## Architecture

```
User / Client App
       │
       ▼
┌──────────────────────────────────────────────────────────┐
│                 SecureGuard AI Gateway                   │
│  1. Input Rails  ──► Prompt Injection / Jailbreak / PII  │
│  2. Policy Engine ──► JSON + Colang Rule Evaluation      │
│  3. LLM Router   ──► Groq API (or Local Safe Fallback)   │
│  4. Output Rails ──► Secret / Credential Redaction       │
│  5. Audit Logger ──► SQLite Telemetry & Risk Scoring     │
└──────────────────────────────────────────────────────────┘
```

## Quick Start

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000` for the employee chatbox and `http://127.0.0.1:8000/admin` for the security console. Administrators can upload text, Markdown, CSV, JSON, and HTML files in the Knowledge Vault; uploaded content is scanned for prompt injection before it is indexed for retrieval. Run the red-team evaluation suite with:

```bash
python eval/benchmark.py
```
