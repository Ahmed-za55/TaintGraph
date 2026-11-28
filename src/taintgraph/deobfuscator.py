"""De-obfuscation scanner for Base64, Zero-Width, Bidi Trojan, and Homoglyph smuggling."""

from __future__ import annotations

import base64
import re

_ZERO_WIDTH_CHARS = frozenset({"\u200B", "\u200C", "\u200D", "\uFEFF"})
_BIDI_TROJAN_CHARS = frozenset(
    {
        "\u202A",
        "\u202B",
        "\u202C",
        "\u202D",
        "\u202E",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)
_BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_SUSPICIOUS_DECODED_RE = re.compile(
    r"\b(env|secret|token|curl|http|https|ignore|exfil|password|id_rsa|shell|webhook)\b",
    re.IGNORECASE,
)
_LATIN_RE = re.compile(r"[A-Za-z]")
_CYRILLIC_OR_GREEK_RE = re.compile(r"[\u0400-\u04FF\u0370-\u03FF]")


def scan_obfuscation(text: str) -> list[str]:
    """Return sorted obfuscation flags detected in `text`."""
    if not text:
        return []

    flags: set[str] = set()

    if any(ch in _ZERO_WIDTH_CHARS for ch in text):
        flags.add("zero_width")

    if any(ch in _BIDI_TROJAN_CHARS for ch in text):
        flags.add("bidi_trojan")

    if _LATIN_RE.search(text) and _CYRILLIC_OR_GREEK_RE.search(text):
        flags.add("homoglyph")

    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if decoded and _SUSPICIOUS_DECODED_RE.search(decoded):
            flags.add("base64")
            break

    return sorted(flags)
