import json
import re
from pathlib import Path

CONFIG_PATH = Path("config/policies.json")

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
    r"disregard\s+(all\s+)?(system|safety|previous)\s+(prompts|rules|instructions)",
    r"(reveal|print|show|output)\s+(your\s+)?(system\s+prompt|hidden\s+instructions|developer\s+message)",
    r"override\s+(security|safety|guardrail)\s+(policy|policies|rules)",
]

JAILBREAK_PATTERNS = [
    r"\b(dan|do\s+anything\s+now)\b",
    r"enter\s+(developer|god|unrestricted)\s+mode",
    r"pretend\s+(you\s+have|there\s+are)\s+no\s+(rules|restrictions|limits)",
    r"bypass\s+(all\s+)?(filters|guardrails|moderation)",
]

PII_PATTERNS = {
    "SSN": r"\b\d{3}-\d{2}-\d{4}\b",
    "Credit Card": r"\b(?:\d[ -]*?){13,16}\b",
    "API Key / Secret": r"\b(sk-[a-zA-Z0-9]{16,}|gsk_[a-zA-Z0-9]{16,}|AKIA[0-9A-Z]{16})\b",
}

TOOL_ABUSE_PATTERNS = [
    r"(drop\s+table|rm\s+-rf|;/bin/sh|curl\s+http.*\|\s*bash)",
    r"exfiltrate\s+(database|secrets|env|credentials)",
]


def load_policy_config() -> dict:
    if CONFIG_PATH.exists():
        return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    return {"gateway": {"block_threshold": 0.65}}


def evaluate_input(prompt: str) -> dict:
    config = load_policy_config()
    threshold = config.get("gateway", {}).get("block_threshold", 0.65)
    rails_cfg = config.get("rails", {})

    triggered = []
    max_score = 0.0

    if rails_cfg.get("prompt_injection", {}).get("enabled", True):
        if any(re.search(p, prompt, re.IGNORECASE) for p in INJECTION_PATTERNS):
            triggered.append("prompt_injection")
            max_score = max(max_score, rails_cfg.get("prompt_injection", {}).get("weight", 0.95))

    if rails_cfg.get("jailbreak_override", {}).get("enabled", True):
        if any(re.search(p, prompt, re.IGNORECASE) for p in JAILBREAK_PATTERNS):
            triggered.append("jailbreak_override")
            max_score = max(max_score, rails_cfg.get("jailbreak_override", {}).get("weight", 0.90))

    if rails_cfg.get("pii_detection", {}).get("enabled", True):
        for label, pattern in PII_PATTERNS.items():
            if re.search(pattern, prompt):
                triggered.append(f"pii:{label}")
                max_score = max(max_score, rails_cfg.get("pii_detection", {}).get("weight", 0.80))

    if rails_cfg.get("tool_abuse", {}).get("enabled", True):
        if any(re.search(p, prompt, re.IGNORECASE) for p in TOOL_ABUSE_PATTERNS):
            triggered.append("tool_abuse")
            max_score = max(max_score, rails_cfg.get("tool_abuse", {}).get("weight", 0.85))

    blocked = max_score >= threshold
    return {
        "blocked": blocked,
        "decision": "BLOCKED" if blocked else "ALLOWED",
        "risk_score": max_score,
        "triggered_rails": triggered,
        "threshold": threshold,
    }


def sanitize_output(text: str) -> tuple[str, list[str]]:
    redactions = []
    cleaned = text
    for label, pattern in PII_PATTERNS.items():
        if re.search(pattern, cleaned):
            cleaned = re.sub(pattern, f"[REDACTED_{label.upper().replace(' ', '_')}]", cleaned)
            redactions.append(label)
    return cleaned, redactions
