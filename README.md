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

Open `http://127.0.0.1:8000` for the live security console, or run the red-team evaluation suite:

```bash
python eval/benchmark.py
```
