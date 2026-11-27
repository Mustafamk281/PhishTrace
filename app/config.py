"""Runtime settings, read from environment variables (see .env.example).

Nothing secret is hard-coded here. Defaults are safe for a local demo on a laptop.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

APP_NAME = "MailForensics"
ENGINE_VERSION = "1.0.0"
BASE_DIR = Path(__file__).resolve().parent.parent


def load_dotenv(path: Path = BASE_DIR / ".env") -> None:
    """Minimal .env loader (no extra dependency). Real environment variables take precedence."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


load_dotenv()


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("MF_DATA_DIR", BASE_DIR / "instance")))
    max_upload_bytes: int = field(default_factory=lambda: _int("MF_MAX_UPLOAD_BYTES", 2 * 1024 * 1024))
    pbkdf2_iterations: int = field(default_factory=lambda: _int("MF_PBKDF2_ITERATIONS", 600_000))
    session_idle_minutes: int = field(default_factory=lambda: _int("MF_SESSION_IDLE_MINUTES", 30))
    session_absolute_hours: int = field(default_factory=lambda: _int("MF_SESSION_ABSOLUTE_HOURS", 8))
    cookie_secure: bool = field(default_factory=lambda: _bool("MF_COOKIE_SECURE", False))
    login_rate_per_minute: int = field(default_factory=lambda: _int("MF_LOGIN_RATE_PER_MINUTE", 10))
    upload_rate_per_minute: int = field(default_factory=lambda: _int("MF_UPLOAD_RATE_PER_MINUTE", 30))
    lockout_threshold: int = field(default_factory=lambda: _int("MF_LOCKOUT_THRESHOLD", 5))
    lockout_minutes: int = field(default_factory=lambda: _int("MF_LOCKOUT_MINUTES", 15))
    retain_raw_evidence: bool = field(default_factory=lambda: _bool("MF_RETAIN_RAW_EVIDENCE", True))

    # Structural limits for uploaded messages (FR-1)
    max_mime_parts: int = 200
    max_header_lines: int = 500
    max_attachments: int = 25
    max_urls: int = 500

    @property
    def db_path(self) -> Path:
        return self.data_dir / "mailforensics.db"

    @property
    def evidence_dir(self) -> Path:
        return self.data_dir / "evidence"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
