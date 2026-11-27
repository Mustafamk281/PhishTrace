"""Identity, sessions, CSRF, rate limiting and server-side authorization."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from .errors import AuthRequired, CsrfFailed, Forbidden, RateLimited

SESSION_COOKIE = "mf_session"
CSRF_HEADER = "X-CSRF-Token"
ROLES = ("admin", "analyst", "viewer")


# ------------------------------------------------------------------ passwords
def hash_password(password: str, iterations: int) -> str:
    """PBKDF2-HMAC-SHA256 with a per-user 16-byte random salt."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_b64, dk_b64 = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), base64.b64decode(salt_b64), int(iters))
        return hmac.compare_digest(dk, base64.b64decode(dk_b64))
    except (ValueError, TypeError):
        return False


# Used so that "unknown user" takes the same time as "wrong password" (no timing enumeration).
DUMMY_HASH = "pbkdf2_sha256$1000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="


def password_policy_problems(password: str, username: str = "") -> list[str]:
    problems = []
    if len(password) < 10:
        problems.append("at least 10 characters")
    if len(password) > 128:
        problems.append("at most 128 characters")
    if not any(ch.isalpha() for ch in password) or not any(ch.isdigit() for ch in password):
        problems.append("both letters and digits")
    if username and username.lower() in password.lower():
        problems.append("must not contain the username")
    return problems


# ------------------------------------------------------------------- sessions
def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def parse_ts(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def session_valid(session, idle_minutes: int) -> bool:
    now = datetime.now(timezone.utc)
    if parse_ts(session["expires_at"]) < now:
        return False
    if parse_ts(session["last_seen"]) + timedelta(minutes=idle_minutes) < now:
        return False
    return True


def check_csrf(session, header_value: str | None) -> None:
    if not header_value or not hmac.compare_digest(session["csrf_token"], header_value):
        raise CsrfFailed()


def require_role(user: dict | None, *roles: str) -> dict:
    """Server-side authorization. Raise generic errors that never reveal record existence."""
    if not user:
        raise AuthRequired()
    if roles and user["role"] not in roles:
        raise Forbidden()
    return user


# ------------------------------------------------------------- rate limiting
class RateLimiter:
    """In-memory sliding-window limiter keyed by (bucket, client)."""

    def __init__(self) -> None:
        self._hits: dict[tuple[str, str], deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, bucket: str, key: str, limit: int, window_seconds: int = 60) -> None:
        now = time.monotonic()
        with self._lock:
            q = self._hits[(bucket, key)]
            while q and q[0] <= now - window_seconds:
                q.popleft()
            if len(q) >= limit:
                raise RateLimited()
            q.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}
