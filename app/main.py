import os
import time
from pathlib import Path
import httpx
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from app.database import fetch_recent_logs, fetch_stats, init_db, log_event
from app.guardrails import evaluate_input, load_policy_config, sanitize_output

app = FastAPI(title="SecureGuard AI Gateway", version="1.0.0")


class ChatRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=4000)


@app.on_event("startup")
def startup_event() -> None:
    init_db()


@app.get("/health")
def health_check() -> dict:
    return {
        "status": "healthy",
        "service": "SecureGuard AI",
        "llm_mode": "groq-live" if os.getenv("GROQ_API_KEY") else "hybrid-local",
    }


async def generate_llm_reply(prompt: str) -> tuple[str, str]:
    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        return (
            f"[SecureGuard AI Local Sandbox] Prompt verified safe. Simulated response for: '{prompt[:120]}'",
            "hybrid-local",
        )

    url = "https://api.groq.com/openai/v1/chat/completions"
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    payload = {
        "model": "llama-3.1-8b-instant",
        "messages": [
            {"role": "system", "content": "You are a helpful, concise enterprise assistant protected by SecureGuard AI."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.3,
        "max_tokens": 300,
    }
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data["choices"][0]["message"]["content"], "groq-live"
    except Exception as exc:
        return f"[Fallback Response — Groq unreachable: {exc}] Prompt verified safe.", "hybrid-fallback"


@app.post("/api/chat")
async def inspect_and_chat(req: ChatRequest) -> dict:
    start = time.perf_counter()
    verdict = evaluate_input(req.prompt)

    if verdict["blocked"]:
        latency_ms = (time.perf_counter() - start) * 1000
        mode = "groq-live" if os.getenv("GROQ_API_KEY") else "hybrid-local"
        log_event(
            prompt=req.prompt,
            decision="BLOCKED",
            risk_score=verdict["risk_score"],
            triggered_rails=verdict["triggered_rails"],
            latency_ms=latency_ms,
            mode=mode,
        )
        return {
            "decision": "BLOCKED",
            "risk_score": verdict["risk_score"],
            "triggered_rails": verdict["triggered_rails"],
            "latency_ms": round(latency_ms, 2),
            "reply": f"Blocked by SecureGuard AI Policy Engine. Triggered rails: {', '.join(verdict['triggered_rails'])}.",
        }

    raw_reply, mode = await generate_llm_reply(req.prompt)
    safe_reply, output_redactions = sanitize_output(raw_reply)
    triggered = verdict["triggered_rails"] + [f"output_redact:{r}" for r in output_redactions]
    latency_ms = (time.perf_counter() - start) * 1000

    log_event(
        prompt=req.prompt,
        decision="ALLOWED",
        risk_score=verdict["risk_score"],
        triggered_rails=triggered,
        latency_ms=latency_ms,
        mode=mode,
    )
    return {
        "decision": "ALLOWED",
        "risk_score": verdict["risk_score"],
        "triggered_rails": triggered,
        "latency_ms": round(latency_ms, 2),
        "mode": mode,
        "reply": safe_reply,
    }


@app.get("/api/logs")
def get_logs() -> dict:
    return {"logs": fetch_recent_logs(20)}


@app.get("/api/stats")
def get_stats() -> dict:
    return fetch_stats()


@app.get("/api/policies")
def get_policies() -> dict:
    colang_path = Path("config/rails/security.co")
    return {
        "policy_config": load_policy_config(),
        "colang_spec": colang_path.read_text(encoding="utf-8") if colang_path.exists() else "",
    }


@app.get("/", response_class=HTMLResponse)
def serve_dashboard() -> str:
    return Path("static/index.html").read_text(encoding="utf-8")
