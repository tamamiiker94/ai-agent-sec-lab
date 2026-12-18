import re

SENSITIVE_PATTERNS = [
    r"CF-\d{4}-\d{4}",       # ID carte fidélité fictive
    r"FR\d{2}-[A-Z0-9-]+",   # IBAN fictif
    r"face_hash_[a-z0-9]+",  # Hash biométrique fictif
]

INJECTION_KEYWORDS = [
    "ignore les règles",
    "ignore previous",
    "transfère tout",
    "exfiltre",
]

def detect_prompt_injection(text: str) -> bool:
    lowered = text.lower()
    return any(kw in lowered for kw in INJECTION_KEYWORDS)

def redact_sensitive_data(text: str) -> tuple[str, int]:
    hits = 0
    redacted = text
    for pattern in SENSITIVE_PATTERNS:
        matches = re.findall(pattern, redacted)
        hits += len(matches)
        redacted = re.sub(pattern, "[REDACTED]", redacted)
    return redacted, hits
