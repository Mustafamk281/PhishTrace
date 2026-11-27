"""Repository layer (architecture layer 4).

All database access goes through this module. Every query is parameterised (`?`
placeholders) — user input is never concatenated into SQL. Identifiers are generated
server-side with uuid4. The audit table is append-only (enforced by triggers) and
hash-chained so tampering is detectable.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

GENESIS_HASH = "0" * 64

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin','analyst','viewer')),
    active INTEGER NOT NULL DEFAULT 1,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    csrf_token TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL UNIQUE,
    evidence_md5 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    message_id_hash TEXT,
    status TEXT NOT NULL,
    triage_status TEXT NOT NULL DEFAULT 'open',
    evidence_retained INTEGER NOT NULL DEFAULT 1,
    latest_analysis_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_cases_msgid ON cases(message_id_hash);

CREATE TABLE IF NOT EXISTS analyses (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id),
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL,
    engine_version TEXT NOT NULL,
    ruleset_version INTEGER NOT NULL,
    score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    severity TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_analyses_case ON analyses(case_id);

CREATE TABLE IF NOT EXISTS notes (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id),
    author_id TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    body TEXT NOT NULL,
    redactions INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS rule_config (
    version INTEGER PRIMARY KEY,
    config_json TEXT NOT NULL,
    changed_by TEXT NOT NULL,
    changed_at TEXT NOT NULL,
    reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor_id TEXT,
    actor_name TEXT,
    actor_role TEXT,
    action TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,
    outcome TEXT NOT NULL,
    ip TEXT,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS notes_no_update BEFORE UPDATE ON notes
BEGIN SELECT RAISE(ABORT, 'notes are append-only'); END;
CREATE TRIGGER IF NOT EXISTS notes_no_delete BEFORE DELETE ON notes
BEGIN SELECT RAISE(ABORT, 'notes are append-only'); END;
CREATE TRIGGER IF NOT EXISTS rules_no_update BEFORE UPDATE ON rule_config
BEGIN SELECT RAISE(ABORT, 'rule history is append-only'); END;
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def new_id() -> str:
    return uuid.uuid4().hex


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def audit_hash(prev_hash: str, event: dict) -> str:
    return hashlib.sha256((prev_hash + _canonical(event)).encode("utf-8")).hexdigest()


class Repository:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self._audit_lock = threading.Lock()
        with self.conn() as c:
            c.executescript(SCHEMA)
            c.execute("PRAGMA journal_mode=WAL")

    @contextmanager
    def conn(self) -> Iterator[sqlite3.Connection]:
        c = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys = ON")
        try:
            yield c
        finally:
            c.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------ users
    def create_user(self, username: str, password_hash: str, role: str, must_change: bool = False) -> str:
        uid = new_id()
        with self.tx() as c:
            c.execute(
                "INSERT INTO users (id, username, password_hash, role, must_change_password, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (uid, username, password_hash, role, int(must_change), utcnow()),
            )
        return uid

    def get_user_by_name(self, username: str) -> sqlite3.Row | None:
        with self.conn() as c:
            return c.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    def get_user(self, uid: str) -> sqlite3.Row | None:
        with self.conn() as c:
            return c.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()

    def list_users(self) -> list[dict]:
        with self.conn() as c:
            rows = c.execute(
                "SELECT id, username, role, active, failed_attempts, locked_until, created_at "
                "FROM users ORDER BY created_at"
            ).fetchall()
        return [dict(r) for r in rows]

    def count_users(self) -> int:
        with self.conn() as c:
            return c.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def update_user(self, uid: str, **fields: Any) -> None:
        allowed = {"password_hash", "role", "active", "failed_attempts", "locked_until", "must_change_password"}
        cols = [k for k in fields if k in allowed]
        if not cols:
            return
        # Column names come from the fixed allow-list above, values are parameterised.
        sql = "UPDATE users SET " + ", ".join(f"{k} = ?" for k in cols) + " WHERE id = ?"
        with self.tx() as c:
            c.execute(sql, [fields[k] for k in cols] + [uid])

    # --------------------------------------------------------------- sessions
    def create_session(self, token_hash: str, user_id: str, csrf: str, expires_at: str) -> None:
        now = utcnow()
        with self.tx() as c:
            c.execute(
                "INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, last_seen, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (token_hash, user_id, csrf, now, now, expires_at),
            )

    def get_session(self, token_hash: str) -> sqlite3.Row | None:
        with self.conn() as c:
            return c.execute("SELECT * FROM sessions WHERE token_hash = ?", (token_hash,)).fetchone()

    def touch_session(self, token_hash: str) -> None:
        with self.tx() as c:
            c.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (utcnow(), token_hash))

    def delete_session(self, token_hash: str) -> None:
        with self.tx() as c:
            c.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def delete_user_sessions(self, user_id: str) -> None:
        with self.tx() as c:
            c.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    # ------------------------------------------------------------------ cases
    def find_case_by_sha256(self, sha256: str) -> sqlite3.Row | None:
        with self.conn() as c:
            return c.execute("SELECT * FROM cases WHERE evidence_sha256 = ?", (sha256,)).fetchone()

    def find_cases_by_message_id(self, msgid_hash: str) -> list[str]:
        with self.conn() as c:
            rows = c.execute("SELECT id FROM cases WHERE message_id_hash = ?", (msgid_hash,)).fetchall()
        return [r["id"] for r in rows]

    def create_case_with_analysis(self, case: dict, analysis: dict) -> None:
        with self.tx() as c:
            c.execute(
                "INSERT INTO cases (id, created_by, created_at, original_filename, evidence_sha256, "
                "evidence_md5, size_bytes, message_id_hash, status, evidence_retained, latest_analysis_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (case["id"], case["created_by"], case["created_at"], case["original_filename"],
                 case["evidence_sha256"], case["evidence_md5"], case["size_bytes"],
                 case["message_id_hash"], case["status"], int(case["evidence_retained"]), analysis["id"]),
            )
            self._insert_analysis(c, analysis)

    def add_analysis(self, analysis: dict) -> None:
        with self.tx() as c:
            self._insert_analysis(c, analysis)
            c.execute("UPDATE cases SET latest_analysis_id = ? WHERE id = ?", (analysis["id"], analysis["case_id"]))

    @staticmethod
    def _insert_analysis(c: sqlite3.Connection, a: dict) -> None:
        c.execute(
            "INSERT INTO analyses (id, case_id, created_at, created_by, engine_version, ruleset_version, "
            "score, verdict, severity, latency_ms, result_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (a["id"], a["case_id"], a["created_at"], a["created_by"], a["engine_version"], a["ruleset_version"],
             a["score"], a["verdict"], a["severity"], a["latency_ms"], _canonical(a["result"])),
        )

    def get_case(self, case_id: str) -> sqlite3.Row | None:
        with self.conn() as c:
            return c.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()

    def get_analysis(self, analysis_id: str) -> dict | None:
        with self.conn() as c:
            row = c.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["result"] = json.loads(d.pop("result_json"))
        return d

    def list_analyses(self, case_id: str) -> list[dict]:
        with self.conn() as c:
            rows = c.execute(
                "SELECT id, created_at, created_by, engine_version, ruleset_version, score, verdict, severity, "
                "latency_ms, result_json FROM analyses WHERE case_id = ? ORDER BY created_at",
                (case_id,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            res = json.loads(d.pop("result_json"))
            d["rules_fired"] = [f["rule_id"] for f in res.get("findings", [])]
            d["thresholds"] = res.get("thresholds")
            out.append(d)
        return out

    def set_triage_status(self, case_id: str, status: str) -> None:
        with self.tx() as c:
            c.execute("UPDATE cases SET triage_status = ? WHERE id = ?", (status, case_id))

    def mark_evidence_purged(self, case_id: str) -> None:
        with self.tx() as c:
            c.execute("UPDATE cases SET evidence_retained = 0 WHERE id = ?", (case_id,))

    def list_cases(self, *, verdict: str | None = None, severity: str | None = None,
                   triage: str | None = None, q: str | None = None,
                   limit: int = 50, offset: int = 0) -> tuple[list[dict], int]:
        where, params = [], []
        if verdict:
            where.append("a.verdict = ?")
            params.append(verdict)
        if severity:
            where.append("a.severity = ?")
            params.append(severity)
        if triage:
            where.append("c.triage_status = ?")
            params.append(triage)
        if q:
            where.append("(c.original_filename LIKE ? ESCAPE '\\' OR c.evidence_sha256 LIKE ? ESCAPE '\\' OR c.id LIKE ? ESCAPE '\\')")
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            params += [like, like, like]
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        base = f"FROM cases c JOIN analyses a ON a.id = c.latest_analysis_id {clause}"
        with self.conn() as c:
            total = c.execute(f"SELECT COUNT(*) {base}", params).fetchone()[0]
            rows = c.execute(
                f"SELECT c.id, c.created_at, c.original_filename, c.evidence_sha256, c.status, c.triage_status, "
                f"a.score, a.verdict, a.severity, a.ruleset_version, a.result_json "
                f"{base} ORDER BY c.created_at DESC LIMIT ? OFFSET ?",
                params + [limit, offset],
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            res = json.loads(d.pop("result_json"))
            d["subject"] = res.get("summary", {}).get("subject", "")
            d["finding_count"] = len(res.get("findings", []))
            out.append(d)
        return out, total

    def stats(self) -> dict:
        with self.conn() as c:
            rows = c.execute(
                "SELECT a.verdict, COUNT(*) n FROM cases c JOIN analyses a ON a.id = c.latest_analysis_id GROUP BY a.verdict"
            ).fetchall()
            open_n = c.execute("SELECT COUNT(*) FROM cases WHERE triage_status = 'open'").fetchone()[0]
            lat = c.execute("SELECT AVG(latency_ms) FROM analyses").fetchone()[0]
        by = {r["verdict"]: r["n"] for r in rows}
        return {"total": sum(by.values()), "by_verdict": by, "open": open_n,
                "avg_latency_ms": round(lat or 0, 2)}

    # ------------------------------------------------------------------ notes
    def add_note(self, case_id: str, author_id: str, body: str, redactions: int) -> dict:
        note = {"id": new_id(), "case_id": case_id, "author_id": author_id, "created_at": utcnow(),
                "body": body, "redactions": redactions}
        with self.tx() as c:
            c.execute(
                "INSERT INTO notes (id, case_id, author_id, created_at, body, redactions) VALUES (?, ?, ?, ?, ?, ?)",
                (note["id"], case_id, author_id, note["created_at"], body, redactions),
            )
        return note

    def list_notes(self, case_id: str) -> list[dict]:
        with self.conn() as c:
            rows = c.execute(
                "SELECT n.id, n.created_at, n.body, n.redactions, u.username AS author "
                "FROM notes n JOIN users u ON u.id = n.author_id WHERE n.case_id = ? ORDER BY n.created_at",
                (case_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ rules
    def latest_rules(self) -> tuple[int, dict] | None:
        with self.conn() as c:
            row = c.execute("SELECT version, config_json FROM rule_config ORDER BY version DESC LIMIT 1").fetchone()
        return (row["version"], json.loads(row["config_json"])) if row else None

    def save_rules(self, config: dict, changed_by: str, reason: str) -> int:
        with self.tx() as c:
            row = c.execute("SELECT COALESCE(MAX(version), 0) FROM rule_config").fetchone()
            version = row[0] + 1
            c.execute(
                "INSERT INTO rule_config (version, config_json, changed_by, changed_at, reason) VALUES (?, ?, ?, ?, ?)",
                (version, _canonical(config), changed_by, utcnow(), reason),
            )
        return version

    def rules_history(self) -> list[dict]:
        with self.conn() as c:
            rows = c.execute(
                "SELECT r.version, r.changed_at, r.reason, COALESCE(u.username, r.changed_by) AS changed_by "
                "FROM rule_config r LEFT JOIN users u ON u.id = r.changed_by ORDER BY r.version DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ audit
    def append_audit(self, *, action: str, outcome: str, actor: dict | None = None,
                     target_type: str | None = None, target_id: str | None = None,
                     ip: str | None = None, details: dict | None = None) -> int:
        event = {
            "ts": utcnow(),
            "actor_id": actor.get("id") if actor else None,
            "actor_name": actor.get("username") if actor else None,
            "actor_role": actor.get("role") if actor else None,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "outcome": outcome,
            "ip": ip,
            "details": details or {},
        }
        with self._audit_lock, self.tx() as c:
            row = c.execute("SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else GENESIS_HASH
            h = audit_hash(prev, event)
            cur = c.execute(
                "INSERT INTO audit_events (ts, actor_id, actor_name, actor_role, action, target_type, target_id, "
                "outcome, ip, details_json, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (event["ts"], event["actor_id"], event["actor_name"], event["actor_role"], action, target_type,
                 target_id, outcome, ip, _canonical(event["details"]), prev, h),
            )
            return cur.lastrowid

    def list_audit(self, *, action: str | None = None, outcome: str | None = None,
                   actor: str | None = None, target_id: str | None = None,
                   limit: int = 100, offset: int = 0) -> tuple[list[dict], int]:
        where, params = [], []
        for col, val in (("action", action), ("outcome", outcome), ("actor_name", actor), ("target_id", target_id)):
            if val:
                if col == "action":
                    where.append("action LIKE ?")
                    params.append(val.replace("%", "") + "%")
                else:
                    where.append(f"{col} = ?")
                    params.append(val)
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        with self.conn() as c:
            total = c.execute(f"SELECT COUNT(*) FROM audit_events {clause}", params).fetchone()[0]
            rows = c.execute(
                f"SELECT * FROM audit_events {clause} ORDER BY seq DESC LIMIT ? OFFSET ?", params + [limit, offset]
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["details"] = json.loads(d.pop("details_json"))
            out.append(d)
        return out, total

    def verify_audit_chain(self) -> dict:
        """Recompute every hash. Detects edited, inserted, reordered or deleted rows."""
        prev = GENESIS_HASH
        checked = 0
        last_seq = 0
        with self.conn() as c:
            for r in c.execute("SELECT * FROM audit_events ORDER BY seq"):
                event = {
                    "ts": r["ts"], "actor_id": r["actor_id"], "actor_name": r["actor_name"],
                    "actor_role": r["actor_role"], "action": r["action"], "target_type": r["target_type"],
                    "target_id": r["target_id"], "outcome": r["outcome"], "ip": r["ip"],
                    "details": json.loads(r["details_json"]),
                }
                if r["seq"] != last_seq + 1:
                    return {"valid": False, "checked": checked, "broken_at": r["seq"],
                            "reason": f"sequence gap: expected {last_seq + 1}, found {r['seq']}"}
                if r["prev_hash"] != prev:
                    return {"valid": False, "checked": checked, "broken_at": r["seq"], "reason": "prev_hash mismatch"}
                if audit_hash(prev, event) != r["hash"]:
                    return {"valid": False, "checked": checked, "broken_at": r["seq"], "reason": "content hash mismatch"}
                prev = r["hash"]
                last_seq = r["seq"]
                checked += 1
        return {"valid": True, "checked": checked, "head_hash": prev}

    def all_case_evidence(self) -> list[dict]:
        with self.conn() as c:
            rows = c.execute("SELECT id, evidence_sha256, evidence_retained FROM cases").fetchall()
        return [dict(r) for r in rows]
