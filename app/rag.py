"""Small SQLite-backed retrieval helpers for organizational documents."""
import re

from app.database import fetch_document_chunks


def retrieve_top_k(query: str, top_k: int = 4) -> list[dict]:
    terms = {w.lower() for w in re.findall(r"[\w'-]{3,}", query)}
    if not terms:
        return []
    ranked = []
    for chunk in fetch_document_chunks():
        words = re.findall(r"[\w'-]{3,}", chunk["content"].lower())
        counts = {word: words.count(word) for word in terms}
        score = sum(min(n, 3) for n in counts.values()) / max(len(terms), 1)
        if score > 0:
            ranked.append({**chunk, "score": round(score, 4)})
    return sorted(ranked, key=lambda item: (-item["score"], item["doc_id"]))[:top_k]
