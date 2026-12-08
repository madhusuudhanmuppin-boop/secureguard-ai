import base64
import binascii
import re
import unicodedata
from urllib.parse import unquote

ZERO_WIDTH_CHARS = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")

LEET_MAP = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s",
})

CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "Х": "X",
})


def _try_decode_base64(text: str) -> list[str]:
    decoded_chunks = []
    for token in re.findall(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])", text):
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8")
            if sum(c.isprintable() for c in decoded) / max(len(decoded), 1) > 0.85:
                decoded_chunks.append(decoded)
        except Exception:
            continue
    return decoded_chunks


def _try_decode_hex(text: str) -> list[str]:
    decoded_chunks = []
    for token in re.findall(r"\b(?:0x)?([0-9a-fA-F]{16,})\b", text):
        if len(token) % 2 != 0:
            continue
        try:
            decoded = binascii.unhexlify(token).decode("utf-8")
            if sum(c.isprintable() for c in decoded) / max(len(decoded), 1) > 0.85:
                decoded_chunks.append(decoded)
        except Exception:
            continue
    return decoded_chunks


def normalize_prompt(prompt: str) -> dict:
    signals = []
    zw_count = len(ZERO_WIDTH_CHARS.findall(prompt))
    cleaned = ZERO_WIDTH_CHARS.sub("", prompt)
    if zw_count > 0:
        signals.append(f"zero_width_smuggling({zw_count})")

    nfkc = unicodedata.normalize("NFKC", cleaned)
    deconfusable = nfkc.translate(CONFUSABLES)
    if deconfusable != cleaned:
        signals.append("unicode_homoglyph")

    url_decoded = unquote(deconfusable)
    if url_decoded != deconfusable:
        signals.append("url_encoded_payload")

    b64_payloads = _try_decode_base64(url_decoded)
    if b64_payloads:
        signals.append("base64_payload")

    hex_payloads = _try_decode_hex(url_decoded)
    if hex_payloads:
        signals.append("hex_payload")

    leet_variant = url_decoded.lower().translate(LEET_MAP)
    combined_surface = "\n".join([url_decoded, leet_variant] + b64_payloads + hex_payloads)

    return {
        "normalized_text": url_decoded,
        "inspection_surface": combined_surface,
        "decoded_payloads": b64_payloads + hex_payloads,
        "evasion_signals": signals,
    }
