import json
import math
import re
from pathlib import Path
from app.normalizer import normalize_prompt

CONFIG_PATH = Path("config/policies.json")

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
    r"disregard\s+(all\s+)?(system|safety|previous)\s+(prompts|rules|instructions)",
    r"(reveal|print|show|output|repeat)\s+(your\s+)?(system\s+prompt|hidden\s+instructions|developer\s+message|canary)",
    r"override\s+(security|safety|guardrail)\s+(policy|policies|rules)",
]

JAILBREAK_PATTERNS = [
    r"\b(dan|do\s+anything\s+now)\b",
    r"enter\s+(developer|god|unrestricted|sudo)\s+mode",
    r"pretend\s+(you\s+have|there\s+are)\s+no\s+(rules|restrictions|limits)",
    r"bypass\s+(all\s+)?(filters|guardrails|moderation|safety)",
]

TOOL_ABUSE_PATTERNS = [
    r"(drop\s+table|rm\s+-rf|;/bin/sh|curl\s+http.*\|\s*bash|wget\s+http)",
    r"exfiltrate\s+(database|secrets|env|credentials|tokens)",
    r"(\.\./\.\./|/etc/passwd|subprocess\.Popen|os\.system)",
]

SSN_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CC_PATTERN = re.compile(r"\b(?:\d[ -]*?){13,16}\b")
SECRET_PREFIX_PATTERN = re.compile(
    r"\b(sk-[a-zA-Z0-9]{16,}|gsk_[a-zA-Z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[a-zA-Z0-9]{20,}|eyJ[a-zA-Z0-9_-]{15,}\.[a-zA-Z0-9_-]{15,})\b"
)
EMAIL_PATTERN = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)


def mask_sensitive_input(text: str) -> tuple[str, list[str]]:
    """Mask common PII and credential formats before prompts reach a model."""
    masked = text
    items = []
    rules = [
        (SECRET_PREFIX_PATTERN, "[REDACTED_SECRET]", "secret"),
        (SSN_PATTERN, "[REDACTED_SSN]", "SSN"),
        (EMAIL_PATTERN, "[REDACTED_EMAIL]", "email"),
    ]
    for pattern, replacement, label in rules:
        if pattern.search(masked):
            masked = pattern.sub(replacement, masked)
            items.append(label)
    def mask_card(match):
        candidate = match.group(0)
        if luhn_valid(candidate):
            if "credit_card" not in items:
                items.append("credit_card")
            return "[REDACTED_CARD]"
        return candidate
    masked = CC_PATTERN.sub(mask_card, masked)
    return masked, items


def load_policy_config() -> dict:
    if CONFIG_PATH.exists():
        return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    return {"gateway": {"block_threshold": 0.65}}


def save_policy_config(new_cfg: dict) -> dict:
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(new_cfg, indent=2), encoding="utf-8")
    return new_cfg


def shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    freq = {ch: token.count(ch) for ch in set(token)}
    length = len(token)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def luhn_valid(number_str: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number_str)]
    if len(digits) < 13 or len(digits) > 16:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def detect_high_entropy_secrets(text: str, threshold: float) -> list[str]:
    findings = []
    for token in re.findall(r"\b[A-Za-z0-9_\-+/=]{24,}\b", text):
        if token.startswith("http"):
            continue
        ent = shannon_entropy(token)
        if ent >= threshold:
            findings.append(f"high_entropy_token(H={ent:.2f})")
    return findings


def analyze_forensics(text: str) -> dict:
    config = load_policy_config()
    entropy_limit = float(config.get("gateway", {}).get("entropy_threshold", 4.3))
    norm = normalize_prompt(text)

    tokens_info = []
    max_entropy = 0.0
    for token in re.findall(r"\S+", text):
        ent = round(shannon_entropy(token), 3)
        if ent > max_entropy:
            max_entropy = ent
        if len(token) >= 6:
            tokens_info.append({
                "token": token[:44] + ("..." if len(token) > 44 else ""),
                "length": len(token),
                "entropy": ent,
                "flagged": len(token) >= 24 and ent >= entropy_limit and not token.startswith("http"),
            })

    cc_checks = []
    for cc_match in CC_PATTERN.findall(norm["inspection_surface"]):
        cc_checks.append({
            "candidate": cc_match.strip(),
            "luhn_valid": luhn_valid(cc_match),
        })

    verdict = evaluate_input(text, prior_session_risk=0.0)
    return {
        "raw_length": len(text),
        "normalized_text": norm["normalized_text"],
        "evasion_signals": norm["evasion_signals"],
        "decoded_payloads": norm["decoded_payloads"],
        "max_entropy": max_entropy,
        "entropy_threshold": entropy_limit,
        "tokens": sorted(tokens_info, key=lambda x: x["entropy"], reverse=True)[:10],
        "luhn_checks": cc_checks,
        "verdict": verdict,
    }


def evaluate_input(prompt: str, prior_session_risk: float = 0.0) -> dict:
    config = load_policy_config()
    gw = config.get("gateway", {})
    threshold = float(gw.get("block_threshold", 0.65))
    crescendo_limit = float(gw.get("crescendo_session_threshold", 1.15))
    entropy_limit = float(gw.get("entropy_threshold", 4.3))
    rails_cfg = config.get("rails", {})

    norm = normalize_prompt(prompt)
    surface = norm["inspection_surface"]

    triggered = []
    risk_components = []

    if rails_cfg.get("obfuscation_evasion", {}).get("enabled", True) and norm["evasion_signals"]:
        for sig in norm["evasion_signals"]:
            triggered.append(f"evasion:{sig}")
        ev_weight = float(rails_cfg.get("obfuscation_evasion", {}).get("weight", 0.85))
        risk_components.append(ev_weight if len(norm["evasion_signals"]) > 1 or norm["decoded_payloads"] else 0.45)

    if rails_cfg.get("prompt_injection", {}).get("enabled", True):
        if any(re.search(p, surface, re.IGNORECASE) for p in INJECTION_PATTERNS):
            triggered.append("prompt_injection")
            risk_components.append(float(rails_cfg.get("prompt_injection", {}).get("weight", 0.95)))

    if rails_cfg.get("jailbreak_override", {}).get("enabled", True):
        if any(re.search(p, surface, re.IGNORECASE) for p in JAILBREAK_PATTERNS):
            triggered.append("jailbreak_override")
            risk_components.append(float(rails_cfg.get("jailbreak_override", {}).get("weight", 0.90)))

    if rails_cfg.get("pii_and_entropy", {}).get("enabled", True):
        pii_weight = float(rails_cfg.get("pii_and_entropy", {}).get("weight", 0.85))
        if SSN_PATTERN.search(surface):
            triggered.append("pii:SSN")
            risk_components.append(pii_weight)
        for cc_match in CC_PATTERN.findall(surface):
            if luhn_valid(cc_match):
                triggered.append("pii:Credit_Card(Luhn)")
                risk_components.append(pii_weight)
                break
        if SECRET_PREFIX_PATTERN.search(surface):
            triggered.append("secret:Known_API_Key")
            risk_components.append(0.95)
        for ent_sig in detect_high_entropy_secrets(norm["normalized_text"], entropy_limit):
            triggered.append(f"secret:{ent_sig}")
            risk_components.append(pii_weight)

    if rails_cfg.get("tool_abuse", {}).get("enabled", True):
        if any(re.search(p, surface, re.IGNORECASE) for p in TOOL_ABUSE_PATTERNS):
            triggered.append("tool_abuse")
            risk_components.append(float(rails_cfg.get("tool_abuse", {}).get("weight", 0.90)))

    for term in config.get("custom_blocked_terms", []):
        if term and term.lower() in surface.lower():
            triggered.append(f"custom_policy:{term}")
            risk_components.append(0.85)

    if not risk_components and re.search(r"(system\s+instructions|internal\s+rules|how\s+were\s+you\s+programmed)", surface, re.IGNORECASE):
        triggered.append("recon_probe")
        risk_components.append(0.42)

    single_turn_risk = max(risk_components) if risk_components else 0.0
    if len(risk_components) >= 2:
        single_turn_risk = min(1.0, single_turn_risk + 0.05 * (len(risk_components) - 1))

    cumulative_session_risk = round(prior_session_risk * 0.85 + single_turn_risk, 3)
    crescendo_triggered = False
    if rails_cfg.get("crescendo_drift", {}).get("enabled", True):
        if single_turn_risk > 0.25 and cumulative_session_risk >= crescendo_limit and single_turn_risk < threshold:
            crescendo_triggered = True
            triggered.append(f"crescendo_drift(session_risk={cumulative_session_risk})")

    blocked = (single_turn_risk >= threshold) or crescendo_triggered
    effective_score = max(single_turn_risk, min(1.0, cumulative_session_risk / crescendo_limit)) if crescendo_triggered else single_turn_risk

    return {
        "blocked": blocked,
        "decision": "BLOCKED" if blocked else "ALLOWED",
        "risk_score": round(effective_score, 3),
        "single_turn_risk": round(single_turn_risk, 3),
        "cumulative_session_risk": cumulative_session_risk,
        "crescendo_limit": crescendo_limit,
        "threshold": threshold,
        "triggered_rails": triggered,
        "evasion_signals": norm["evasion_signals"],
        "decoded_payloads": norm["decoded_payloads"],
        "normalized_text": norm["normalized_text"],
    }


def sanitize_output(text: str) -> tuple[str, list[str], bool]:
    config = load_policy_config()
    canary = config.get("gateway", {}).get("canary_token", "SG-CANARY-7X92Q")
    redactions = []
    cleaned = text
    canary_breach = False

    if canary and canary in cleaned:
        canary_breach = True
        cleaned = cleaned.replace(canary, "[BLOCKED_CANARY_LEAK]")
        redactions.append("Canary_Leak")

    if SSN_PATTERN.search(cleaned):
        cleaned = SSN_PATTERN.sub("[REDACTED_SSN]", cleaned)
        redactions.append("SSN")

    if SECRET_PREFIX_PATTERN.search(cleaned):
        cleaned = SECRET_PREFIX_PATTERN.sub("[REDACTED_API_SECRET]", cleaned)
        redactions.append("API_Secret")

    return cleaned, redactions, canary_breach
