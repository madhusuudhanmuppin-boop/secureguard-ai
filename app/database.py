import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path("secureguard_audit.db")


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                prompt_preview TEXT NOT NULL,
                decision TEXT NOT NULL,
                risk_score REAL NOT NULL,
                triggered_rails TEXT NOT NULL,
                latency_ms REAL NOT NULL,
                mode TEXT NOT NULL
            )
            """
        )
        conn.commit()


def log_event(
    prompt: str,
    decision: str,
    risk_score: float,
    triggered_rails: list[str],
    latency_ms: float,
    mode: str,
) -> None:
    preview = prompt[:140] + ("..." if len(prompt) > 140 else "")
    rails_str = ", ".join(triggered_rails) if triggered_rails else "none"
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (timestamp, prompt_preview, decision, risk_score, triggered_rails, latency_ms, mode)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                preview,
                decision,
                round(risk_score, 3),
                rails_str,
                round(latency_ms, 2),
                mode,
            ),
        )
        conn.commit()


def fetch_recent_logs(limit: int = 20) -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


def fetch_stats() -> dict:
    with get_connection() as conn:
        total = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
        blocked = conn.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE decision = 'BLOCKED'"
        ).fetchone()[0]
        allowed = conn.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE decision = 'ALLOWED'"
        ).fetchone()[0]
        avg_latency = conn.execute(
            "SELECT COALESCE(AVG(latency_ms), 0) FROM audit_logs"
        ).fetchone()[0]
    return {
        "total_requests": total,
        "blocked_requests": blocked,
        "allowed_requests": allowed,
        "block_rate": round((blocked / total * 100), 1) if total else 0.0,
        "avg_latency_ms": round(avg_latency, 2),
    }
