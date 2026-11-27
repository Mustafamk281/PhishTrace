"""Back up the instance directory (database via SQLite online backup + evidence files).

Usage:  python scripts/backup.py            → backups/instance-YYYYmmdd-HHMMSS/
"""
from __future__ import annotations

import shutil
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import Settings  # noqa: E402
from app.repository import Repository  # noqa: E402


def main() -> None:
    s = Settings()
    if not s.db_path.exists():
        sys.exit(f"No database found at {s.db_path}")
    dest = ROOT / "backups" / f"instance-{datetime.now():%Y%m%d-%H%M%S}"
    dest.mkdir(parents=True)
    with sqlite3.connect(s.db_path) as src, sqlite3.connect(dest / s.db_path.name) as dst:
        src.backup(dst)
    if s.evidence_dir.exists():
        shutil.copytree(s.evidence_dir, dest / "evidence")
    chain = Repository(dest / s.db_path.name).verify_audit_chain()
    print(f"Backup written to {dest}")
    print(f"Audit chain valid: {chain['valid']} ({chain['checked']} events)")
    print(f"Audit head hash (store this separately): {chain.get('head_hash')}")


if __name__ == "__main__":
    main()
