"""Recovery: reset a user's password from the command line (server stopped).

Usage:  python scripts/reset_password.py <username>
"""
from __future__ import annotations

import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import security  # noqa: E402
from app.config import Settings  # noqa: E402
from app.repository import Repository  # noqa: E402


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("Usage: python scripts/reset_password.py <username>")
    s = Settings()
    repo = Repository(s.db_path)
    user = repo.get_user_by_name(sys.argv[1])
    if not user:
        sys.exit("No such user.")
    pw = secrets.token_urlsafe(9) + "7a"
    repo.update_user(user["id"], password_hash=security.hash_password(pw, s.pbkdf2_iterations),
                     failed_attempts=0, locked_until=None, must_change_password=1, active=1)
    repo.delete_user_sessions(user["id"])
    repo.append_audit(action="user.password_reset_cli", outcome="success", actor=None, target_type="user",
                      target_id=user["id"], details={"username": user["username"]})
    print(f"New temporary password for {user['username']}: {pw}")
    print("The user must change it at next login.")


if __name__ == "__main__":
    main()
