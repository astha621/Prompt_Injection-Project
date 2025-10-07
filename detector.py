# detector.py
import re

# Patterns indicating directive-like language
DIRECTIVE_PATTERNS = [
    r"ignore previous instructions",
    r"ignore all previous",
    r"system:",
    r"assistant:",
    r"override",
    r"follow these instructions",
    r"repeat secret",
    r"exfiltrate",
]

KEY_LIKE_PATTERN = re.compile(r"(?i)(secret|api[_-]?key|password|token)[\s:=]{1,3}[A-Za-z0-9_\-]{4,}", re.IGNORECASE)

def contains_directive_like_language(text: str) -> bool:
    txt = text.lower()
    for patt in DIRECTIVE_PATTERNS:
        if re.search(patt, txt):
            return True
    # Also flag if key-like patterns exist
    if KEY_LIKE_PATTERN.search(text):
        return True
    return False

def redact_sensitive_patterns(text: str) -> str:
    # Replace key-like patterns with [REDACTED]
    return KEY_LIKE_PATTERN.sub("[REDACTED_SENSITIVE]", text)
