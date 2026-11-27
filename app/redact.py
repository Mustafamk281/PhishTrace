
"""Redaction helpers for audit records, case notes and report exports."""

from __future__ import annotations

import ipaddress
import re

from typing import Any
from urllib.parse import urlsplit


SECRET_KEYS = {
    "password",
    "new_password",
    "old_password",
    "token",
    "csrf",
    "csrf_token",
    "session",
    "cookie",
    "authorization",
    "secret",
    "api_key"
}


EMAIL_RE = re.compile(
    r"([A-Za-z0-9._%+-])"
    r"([A-Za-z0-9._%+-]*)"
    r"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})"
)


NOTE_SECRET_PATTERNS = [

    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|pass)\s*[:=]\s*\S+"
        ),
        r"\1: [REDACTED]"
    ),

    (
        re.compile(
            r"(?i)\b(api[_-]?key|token|secret)\s*[:=]\s*\S+"
        ),
        r"\1: [REDACTED]"
    ),

    (
        re.compile(
            r"\b(?:\d[ -]?){13,19}\b"
        ),
        "[REDACTED-NUMBER]"
    ),

    (
        re.compile(
            r"\b\d{5}-\d{7}-\d\b"
        ),
        "[REDACTED-ID]"
    )
]


def mask_email(text: str) -> str:
    """Mask mailbox identifiers while preserving their domains."""

    if not text:
        return text

    return EMAIL_RE.sub(
        lambda m: f"{m.group(1)}***@{m.group(3)}",
        text
    )


def redact_details(details: Any) -> Any:
    """Redact sensitive values in audit records."""

    if isinstance(details, dict):

        out = {}

        for k, v in details.items():

            if str(k).lower() in SECRET_KEYS:

                out[k] = "[REDACTED]"

            else:

                out[k] = redact_details(v)

        return out

    if isinstance(details, list):

        return [
            redact_details(v)
            for v in details
        ]

    if isinstance(details, str):

        return mask_email(details)[:500]

    return details


def redact_note(body: str) -> tuple[str, int]:
    """Redact recognizable secrets in case notes."""

    count = 0

    for pattern, repl in NOTE_SECRET_PATTERNS:

        body, n = pattern.subn(
            repl,
            body
        )

        count += n

    return body, count


def defang_url(url: str) -> str:
    """Defang a URL without changing its remaining contents."""

    return (
        url
        .replace("http://", "hxxp://")
        .replace("https://", "hxxps://")
        .replace(".", "[.]")
    )


# ============================================================
# Report-specific privacy reduction
# ============================================================

REPORT_PRIVACY_VERSION = "1.0.0"


REPORT_URL_RE = re.compile(
    r"""(?ix)
    (?<![\w@.])
    (?:
        (?:https?://|hxxps?://|//)
        [^\s<>"']+
        |
        [a-z0-9-]+
        (?:\.[a-z0-9-]+)+
        (?::\d+)?
        [/?\#]
        [^\s<>"']*
    )
    """
)


REPORT_SECRET_RE = re.compile(
    r"""(?ix)
    \b(
        password|passwd|pwd|pass|
        api[_-]?key|
        access[_-]?token|
        refresh[_-]?token|
        token|secret|
        csrf[_-]?token|
        session[_-]?id|
        cookie|authorization
    )
    ["']?
    \s*[:=]\s*
    (?:
        "[^"\r\n]*"
        |
        '[^'\r\n]*'
        |
        [^\s,;]+
    )
    """
)


REPORT_BEARER_RE = re.compile(
    r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"
)


REPORT_ID_RE = re.compile(
    r"\b\d{5}-\d{7}-\d\b"
)


REPORT_NUMBER_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(?:\d[ -]?){12,18}\d"
    r"(?![A-Za-z0-9])"
)


HOST_LABEL_RE = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
)


def report_url(value: str) -> str:
    """Export only a defanged scheme and host.

    User information, ports, paths, queries and fragments
    are never copied into the returned representation.

    Unparseable URLs are replaced completely.
    No network operations are performed.
    """

    if not isinstance(value, str) or not value:

        return "[REDACTED-URL]"

    raw = (
        value.strip()
        .replace("[.]", ".")
        .replace("[:]", ":")
    )

    raw = re.sub(
        r"(?i)^hxxp(s?)://",
        r"http\1://",
        raw
    )

    if (

        any(
            c.isspace()
            or ord(c) < 32
            or ord(c) == 127
            for c in raw
        )

        or "\\" in raw

    ):

        return "[REDACTED-URL]"

    explicit = bool(
        re.match(
            r"(?i)^https?://",
            raw
        )
    )

    if not explicit and "://" in raw:

        return "[REDACTED-URL]"

    try:

        if explicit:

            parts = urlsplit(raw)

        elif raw.startswith("//"):

            parts = urlsplit(
                "https:" + raw
            )

        else:

            parts = urlsplit(
                "https://" + raw
            )

        host = (
            parts.hostname or ""
        ).rstrip(".").lower()

        if not host or "%" in host:

            return "[REDACTED-URL]"

        try:

            host = ipaddress.ip_address(
                host
            ).compressed

        except ValueError:

            host = (
                host.encode("idna")
                .decode("ascii")
                .lower()
            )

            if (

                len(host) > 253

                or not all(

                    HOST_LABEL_RE.fullmatch(label)

                    for label in host.split(".")
                )
            ):

                return "[REDACTED-URL]"

    except (ValueError, UnicodeError):

        return "[REDACTED-URL]"

    if explicit:

        prefix = (
            parts.scheme.replace(
                "http",
                "hxxp"
            )
            + "://"
        )

    else:

        prefix = ""

    if ":" in host:

        host = "[" + host.replace(":", "[:]") + "]"

    else:

        host = host.replace(".", "[.]")

    return prefix + host + "/[REDACTED]"


def redact_report_text(text: str) -> str:
    """Best-effort privacy reduction for report text.

    Recognizable web URLs are reduced to hosts.
    Recognizable credential assignments, bearer tokens,
    identification numbers and mailboxes are redacted.

    This is not an anonymization guarantee.
    """

    if not text:

        return text

    text = REPORT_URL_RE.sub(

        lambda m: report_url(m.group(0)),

        text
    )

    text = REPORT_BEARER_RE.sub(

        "Bearer [REDACTED]",

        text
    )

    text = REPORT_SECRET_RE.sub(

        lambda m: m.group(1) + ": [REDACTED]",

        text
    )

    text = REPORT_ID_RE.sub(

        "[REDACTED-ID]",

        text
    )

    text = REPORT_NUMBER_RE.sub(

        "[REDACTED-NUMBER]",

        text
    )

    return mask_email(text)
