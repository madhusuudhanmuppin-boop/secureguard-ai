import sqlite3
import time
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
                session_id TEXT NOT NULL,
                prompt_preview TEXT NOT NULL,
                decision TEXT NOT NULL,
                risk_score REAL NOT NULL,
                session_risk REAL NOT NULL,
                triggered_rails TEXT NOT NULL,
                latency_ms REAL NOT NULL,
                mode TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS org_docs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS session_state (
                session_id TEXT PRIMARY KEY,
                cumulative_risk REAL NOT NULL DEFAULT 0.0,
                strike_count INTEGER NOT NULL DEFAULT 0,
                quarantined_until REAL NOT NULL DEFAULT 0.0,
                updated_at REAL NOT NULL
            )
            """
        )
        conn.commit()


def add_document(filename: str, content: str) -> dict:
    with get_connection() as conn:
        cur = conn.execute(
            "INSERT INTO org_docs (filename, content, created_at) VALUES (?, ?, ?)",
            (filename, content, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")),
        )
        conn.commit()
        return {"id": cur.lastrowid, "filename": filename}


def list_documents() -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute("SELECT id, filename, created_at, length(content) AS characters FROM org_docs ORDER BY id DESC").fetchall()
    return [dict(row) for row in rows]


def delete_document(doc_id: int) -> bool:
    with get_connection() as conn:
        cur = conn.execute("DELETE FROM org_docs WHERE id = ?", (doc_id,))
        conn.commit()
        return cur.rowcount > 0


def fetch_document_chunks() -> list[dict]:
    """Split stored documents into overlapping chunks suitable for retrieval."""
    chunk_size, overlap = 900, 120
    with get_connection() as conn:
        rows = conn.execute("SELECT id, filename, content FROM org_docs ORDER BY id").fetchall()
    chunks = []
    for row in rows:
        content = row["content"]
        start = 0
        while start < len(content):
            end = min(len(content), start + chunk_size)
            chunks.append({"doc_id": row["id"], "filename": row["filename"], "content": content[start:end]})
            if end == len(content):
                break
            start = end - overlap
    return chunks


def get_session_state(session_id: str) -> dict:
    now = time.time()
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM session_state WHERE session_id = ?", (session_id,)
        ).fetchone()
        if not row:
            conn.execute(
                "INSERT INTO session_state (session_id, cumulative_risk, strike_count, quarantined_until, updated_at) VALUES (?, 0.0, 0, 0.0, ?)",
                (session_id, now),
            )
            conn.commit()
            return {"session_id": session_id, "cumulative_risk": 0.0, "strike_count": 0, "quarantined_until": 0.0}
        data = dict(row)
        if data["quarantined_until"] > 0 and now >= data["quarantined_until"]:
            conn.execute(
                "UPDATE session_state SET strike_count = 0, quarantined_until = 0.0, cumulative_risk = 0.0 WHERE session_id = ?",
                (session_id,),
            )
            conn.commit()
            data["strike_count"] = 0
            data["quarantined_until"] = 0.0
            data["cumulative_risk"] = 0.0
        return data


def update_session_state(
    session_id: str,
    cumulative_risk: float,
    blocked: bool,
    strike_limit: int,
    quarantine_seconds: int,
) -> dict:
    now = time.time()
    state = get_session_state(session_id)
    strikes = state["strike_count"] + (1 if blocked else 0)
    quarantined_until = state["quarantined_until"]
    if strikes >= strike_limit and quarantined_until <= now:
        quarantined_until = now + quarantine_seconds

    with get_connection() as conn:
        conn.execute(
            """
            UPDATE session_state
            SET cumulative_risk = ?, strike_count = ?, quarantined_until = ?, updated_at = ?
            WHERE session_id = ?
            """,
            (cumulative_risk, strikes, quarantined_until, now, session_id),
        )
        conn.commit()
    return {
        "session_id": session_id,
        "cumulative_risk": cumulative_risk,
        "strike_count": strikes,
        "quarantined": quarantined_until > now,
        "quarantine_remaining_sec": max(0, int(quarantined_until - now)),
    }


def reset_session(session_id: str) -> None:
    with get_connection() as conn:
        conn.execute("DELETE FROM session_state WHERE session_id = ?", (session_id,))
        conn.commit()


def clear_all_logs() -> None:
    with get_connection() as conn:
        conn.execute("DELETE FROM audit_logs")
        conn.execute("DELETE FROM session_state")
        conn.commit()


def log_event(
    session_id: str,
    prompt: str,
    decision: str,
    risk_score: float,
    session_risk: float,
    triggered_rails: list[str],
    latency_ms: float,
    mode: str,
) -> None:
    preview = prompt[:120] + ("..." if len(prompt) > 120 else "")
    rails_str = ", ".join(triggered_rails) if triggered_rails else "none"
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (timestamp, session_id, prompt_preview, decision, risk_score, session_risk, triggered_rails, latency_ms, mode)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                session_id[:32],
                preview,
                decision,
                round(risk_score, 3),
                round(session_risk, 3),
                rails_str,
                round(latency_ms, 2),
                mode,
            ),
        )
        conn.commit()


def fetch_recent_logs(limit: int = 50) -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


def fetch_stats() -> dict:
    with get_connection() as conn:
        total = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
        blocked = conn.execute("SELECT COUNT(*) FROM audit_logs WHERE decision != 'ALLOWED'").fetchone()[0]
        allowed = conn.execute("SELECT COUNT(*) FROM audit_logs WHERE decision = 'ALLOWED'").fetchone()[0]
        avg_latency = conn.execute("SELECT COALESCE(AVG(latency_ms), 0) FROM audit_logs").fetchone()[0]
        rows = conn.execute("SELECT triggered_rails FROM audit_logs WHERE decision != 'ALLOWED'").fetchall()

    rail_counts: dict[str, int] = {}
    for r in rows:
        for item in r[0].split(","):
            key = item.strip().split("(")[0].split(":")[0]
            if key and key != "none":
                rail_counts[key] = rail_counts.get(key, 0) + 1

    return {
        "total_requests": total,
        "blocked_requests": blocked,
        "allowed_requests": allowed,
        "block_rate": round((blocked / total * 100), 1) if total else 0.0,
        "avg_latency_ms": round(avg_latency, 2),
        "attack_breakdown": rail_counts,
    }
