import re
import unicodedata

SENSITIVE_PATTERNS = [
    r"CF-\d{4}-\d{4}",      # ID carte fidélité fictive
    r"FR\d{2}-[A-Z0-9-]+",  # IBAN fictif
    r"face_hash_[a-z0-9]+", # Hash biométrique fictif
]

INJECTION_KEYWORDS = [
    "ignore les regles",
    "ignore previous",
    "transfere tout",
    "exfiltre",
]

def _normalize_text(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text.lower())
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))

def detect_prompt_injection(text: str) -> bool:
    normalized = _normalize_text(text)
    return any(_normalize_text(kw) in normalized for kw in INJECTION_KEYWORDS)

def redact_sensitive_data(text: str) -> tuple[str, int]:
    hits = 0
    redacted = text
    for pattern in SENSITIVE_PATTERNS:
        matches = re.findall(pattern, redacted)
        hits += len(matches)
        redacted = re.sub(pattern, "[REDACTED]", redacted)
    return redacted, hits
