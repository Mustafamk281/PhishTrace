"""Redaction helpers: keep secrets and unnecessary personal data out of logs and reports."""
from __future__ import annotations

import re
from typing import Any

SECRET_KEYS = {"password", "new_password", "old_password", "token", "csrf", "csrf_token",
               "session", "cookie", "authorization", "secret", "api_key"}

EMAIL_RE = re.compile(r"([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
# Patterns that look like secrets someone might paste into a case note.
NOTE_SECRET_PATTERNS = [
    (re.compile(r"(?i)\b(password|passwd|pwd|pass)\s*[:=]\s*\S+"), r"\1: [REDACTED]"),
    (re.compile(r"(?i)\b(api[_-]?key|token|secret)\s*[:=]\s*\S+"), r"\1: [REDACTED]"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[REDACTED-NUMBER]"),  # card / account numbers
    (re.compile(r"\b\d{5}-\d{7}-\d\b"), "[REDACTED-ID]"),          # CNIC format
]


def mask_email(text: str) -> str:
    """j***@example.com — keeps the domain (forensically useful), hides the mailbox."""
    if not text:
        return text
    return EMAIL_RE.sub(lambda m: f"{m.group(1)}***@{m.group(3)}", text)


def redact_details(details: Any) -> Any:
    """Recursively remove secret values and mask email addresses for audit records."""
    if isinstance(details, dict):
        out = {}
        for k, v in details.items():
            if str(k).lower() in SECRET_KEYS:
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_details(v)
        return out
    if isinstance(details, list):
        return [redact_details(v) for v in details]
    if isinstance(details, str):
        return mask_email(details)[:500]
    return details


def redact_note(body: str) -> tuple[str, int]:
    """Redact secrets typed into case notes. Returns (clean_text, number_of_redactions)."""
    count = 0
    for pattern, repl in NOTE_SECRET_PATTERNS:
        body, n = pattern.subn(repl, body)
        count += n
    return body, count


def defang_url(url: str) -> str:
    """hxxp://example[.]com — safe to paste in reports without becoming clickable."""
    return url.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")
