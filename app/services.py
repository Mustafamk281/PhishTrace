"""Service layer (architecture layer 2, business rules).

Every public method: (1) authorises the caller on the server, (2) validates input,
(3) calls the security engine / repository, (4) writes an audit event — for successes,
rejections and denials alike.
"""
from __future__ import annotations

import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import security
from .config import Settings
from .engine import analyze_eml
from .engine.findings import finding
from .engine.report import build_report
from .engine.rules import default_config, merge_config, validate_config
from .engine.upload import sanitize_filename, validate_upload
from .errors import (AppError, AuthInvalid, ConfirmationRequired, Conflict, Forbidden, NotFound,
                     ValidationFailed)
from .redact import mask_email, redact_details, redact_note
from .repository import Repository, utcnow


def _ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Service:
    def __init__(self, settings: Settings):
        settings.ensure_dirs()
        self.settings = settings
        self.repo = Repository(settings.db_path)
        self.limiter = security.RateLimiter()

        self.dummy_password_hash = security.hash_password(
            secrets.token_urlsafe(32),
            settings.pbkdf2_iterations
        )

    # ================================================================ helpers
    def audit(self, action: str, outcome: str, actor: dict | None = None, *, target_type=None,
              target_id=None, ip=None, details=None) -> None:
        self.repo.append_audit(action=action, outcome=outcome, actor=actor, target_type=target_type,
                               target_id=target_id, ip=ip, details=redact_details(details or {}))

    def authorize(self, user: dict | None, roles: tuple[str, ...], *, action: str, ip: str | None,
                  target_type: str | None = None, target_id: str | None = None) -> dict:
        try:
            return security.require_role(user, *roles)
        except Forbidden:
            # Log the attempt, but do not reveal whether the target exists.
            self.audit("access.denied", "denied", user, target_type=target_type, target_id=target_id, ip=ip,
                       details={"attempted": action, "required_roles": list(roles)})
            raise

    def rules(self) -> tuple[int, dict]:
        latest = self.repo.latest_rules()
        if latest is None:
            self.repo.save_rules(default_config(), "system", "initial default ruleset")
            latest = self.repo.latest_rules()
        return latest  # type: ignore[return-value]

    def evidence_path(self, sha256: str) -> Path:
        if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
            raise ValidationFailed("Invalid evidence identifier.")
        return self.settings.evidence_dir / f"{sha256}.eml.bin"

    @staticmethod
    def public_user(row) -> dict:
        return {"id": row["id"], "username": row["username"], "role": row["role"],
                "must_change_password": bool(row["must_change_password"])}

    # ============================================================== bootstrap
    def bootstrap(self) -> dict | None:
        """Create the default ruleset and, on a brand-new install, one account per role.

        Random passwords are generated (nothing hard-coded) and written once to
        instance/FIRST_RUN_CREDENTIALS.txt. Users must change them at first login.
        """
        self.rules()
        created = None
        if self.repo.count_users() == 0:
            created = {}
            for role in ("admin", "analyst", "viewer"):
                pw = os.environ.get(f"MF_{role.upper()}_PASSWORD") or (secrets.token_urlsafe(9) + "7a")
                self.repo.create_user(role, security.hash_password(pw, self.settings.pbkdf2_iterations), role,
                                      must_change=not os.environ.get(f"MF_{role.upper()}_PASSWORD"))
                created[role] = pw
            cred_file = self.settings.data_dir / "FIRST_RUN_CREDENTIALS.txt"
            cred_file.write_text(
                "MailForensics first-run accounts (change these passwords at first login, then delete this file)\n"
                + "".join(f"{r:8s} username={r:8s} password={p}\n" for r, p in created.items()),
                encoding="utf-8")
            try:
                os.chmod(cred_file, 0o600)
            except OSError:
                pass
            self.audit("user.bootstrap", "success", None, details={"accounts": list(created)})
        integrity = self.integrity_report()
        self.audit("system.start", "success" if integrity["ok"] else "warning", None,
                   details={"audit_chain_valid": integrity["audit_chain"]["valid"],
                            "evidence_problems": len(integrity["evidence_problems"])})
        return created

    # =================================================================== auth
    def login(self, username: str, password: str, ip: str) -> tuple[str, str, dict]:
        self.limiter.hit("login", ip, self.settings.login_rate_per_minute)
        row = self.repo.get_user_by_name(username)
        now = datetime.now(timezone.utc)
        if row is None:
            security.verify_password(password, self.dummy_password_hash)
            self.audit("auth.login_failed", "failure", None, ip=ip, details={"username": username[:64], "reason": "unknown user"})
            raise AuthInvalid()
        actor = dict(row)
        if not row["active"]:
            security.verify_password(password, self.dummy_password_hash)
            self.audit("auth.login_failed", "failure", actor, ip=ip, details={"reason": "account disabled"})
            raise AuthInvalid()
        if row["locked_until"] and security.parse_ts(row["locked_until"]) > now:
            security.verify_password(password, self.dummy_password_hash)
            self.audit("auth.login_failed", "failure", actor, ip=ip, details={"reason": "account locked"})
            raise AuthInvalid()
        if not security.verify_password(password, row["password_hash"]):
            attempts = row["failed_attempts"] + 1
            fields = {"failed_attempts": attempts}
            if attempts >= self.settings.lockout_threshold:
                fields.update(failed_attempts=0,
                              locked_until=_ts(now + timedelta(minutes=self.settings.lockout_minutes)))
                self.audit("auth.locked", "warning", actor, ip=ip,
                           details={"minutes": self.settings.lockout_minutes})
            self.repo.update_user(row["id"], **fields)
            self.audit("auth.login_failed", "failure", actor, ip=ip, details={"reason": "bad password", "attempt": attempts})
            raise AuthInvalid()
        self.repo.update_user(row["id"], failed_attempts=0, locked_until=None)
        token, csrf = security.new_token(), security.new_token()
        expires = _ts(now + timedelta(hours=self.settings.session_absolute_hours))
        self.repo.create_session(security.token_hash(token), row["id"], csrf, expires)
        self.audit("auth.login", "success", actor, ip=ip)
        return token, csrf, self.public_user(row)

    def session_user(self, token: str | None) -> tuple[dict | None, object | None]:
        if not token or len(token) > 200:
            return None, None
        th = security.token_hash(token)
        sess = self.repo.get_session(th)
        if not sess:
            return None, None
        if not security.session_valid(sess, self.settings.session_idle_minutes):
            self.repo.delete_session(th)
            return None, None
        row = self.repo.get_user(sess["user_id"])
        if not row or not row["active"]:
            self.repo.delete_session(th)
            return None, None
        self.repo.touch_session(th)
        return {**self.public_user(row)}, sess

    def logout(self, token: str, user: dict, ip: str) -> None:
        self.repo.delete_session(security.token_hash(token))
        self.audit("auth.logout", "success", user, ip=ip)

    def change_password(self, user: dict, old: str, new: str, ip: str) -> None:
        row = self.repo.get_user(user["id"])
        if not security.verify_password(old, row["password_hash"]):
            self.audit("auth.password_change", "failure", user, ip=ip, details={"reason": "old password wrong"})
            raise AuthInvalid("Current password is incorrect.")
        problems = security.password_policy_problems(new, user["username"])
        if problems:
            raise ValidationFailed("Password must have " + ", ".join(problems) + ".")
        self.repo.update_user(user["id"], password_hash=security.hash_password(new, self.settings.pbkdf2_iterations),
                              must_change_password=0)
        self.audit("auth.password_change", "success", user, ip=ip)

    # ============================================================ cases / FR-1
    def submit(self, user: dict, filename: str, data: bytes, ip: str) -> dict:
        self.authorize(user, ("admin", "analyst"), action="case.submit", ip=ip)
        self.limiter.hit("upload", user["id"], self.settings.upload_rate_per_minute)
        safe_name = sanitize_filename(filename)

        try:
            validate_upload(
                filename,
                data,
                max_bytes=self.settings.max_upload_bytes,
                max_header_lines=self.settings.max_header_lines
            )

            if safe_name != filename:
                validate_upload(
                    safe_name,
                    data,
                    max_bytes=self.settings.max_upload_bytes,
                    max_header_lines=self.settings.max_header_lines
                )

        except AppError as exc:
            self.audit(
                "case.reject",
                "rejected",
                user,
                ip=ip,
                details={
                    "filename": safe_name,
                    "size": len(data),
                    "code": exc.code,
                    "reason": exc.message
                }
            )
            raise

        sha = hashlib.sha256(data).hexdigest()

        existing = self.repo.find_case_by_sha256(sha) if data else None
        if existing:
            self.audit("case.duplicate", "success", user, target_type="case", target_id=existing["id"], ip=ip,
                       details={"sha256": sha, "filename": safe_name})
            return {"case_id": existing["id"], "duplicate": True,
                    "message": "This exact file was already analysed; returning the existing case."}

        version, cfg = self.rules()
        extra = []
        msgid_hash = None
        try:
            result = analyze_eml(data, safe_name, cfg, version, max_bytes=self.settings.max_upload_bytes,
                                 max_parts=self.settings.max_mime_parts,
                                 max_header_lines=self.settings.max_header_lines,
                                 max_attachments=self.settings.max_attachments, max_urls=self.settings.max_urls,include_ml=True)
            if result["message_id"]:
                msgid_hash = hashlib.sha256(result["message_id"].lower().encode()).hexdigest()
                others = self.repo.find_cases_by_message_id(msgid_hash)
                if others:
                    extra = [finding("HDR-MSGID-DUPLICATE",
                                     "Another case has the same Message-ID but different bytes: the message was "
                                     "re-sent or modified (possible tampering or a campaign re-send).",
                                     [f"related case: {o}" for o in others])]
                    result = analyze_eml(data, safe_name, cfg, version, max_bytes=self.settings.max_upload_bytes,
                                         max_parts=self.settings.max_mime_parts,
                                         max_header_lines=self.settings.max_header_lines,
                                         max_attachments=self.settings.max_attachments,
                                         max_urls=self.settings.max_urls, extra_findings=extra,include_ml=True)
        except AppError as exc:
            self.audit("case.reject", "rejected", user, ip=ip,
                       details={"filename": safe_name, "size": len(data), "code": exc.code, "reason": exc.message})
            raise
        result.pop("message_id", None)

        if self.settings.retain_raw_evidence:
            path = self.evidence_path(sha)
            tmp = path.with_suffix(".tmp")
            tmp.write_bytes(data)
            os.replace(tmp, path)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

        from .repository import new_id
        now = utcnow()
        case = {"id": new_id(), "created_by": user["id"], "created_at": now, "original_filename": safe_name,
                "evidence_sha256": sha, "evidence_md5": result["evidence"]["md5"], "size_bytes": len(data),
                "message_id_hash": msgid_hash, "status": "completed",
                "evidence_retained": self.settings.retain_raw_evidence}
        analysis = self._analysis_row(case["id"], user, result)
        self.repo.create_case_with_analysis(case, analysis)
        self.audit("case.submit", "success", user, target_type="case", target_id=case["id"], ip=ip,
                   details={"filename": safe_name, "sha256": sha, "size": len(data)})
        self.audit("case.decision", "success", user, target_type="case", target_id=case["id"], ip=ip,
                   details={"verdict": result["verdict"], "score": result["score"],
                            "ruleset_version": version, "rules": [f["rule_id"] for f in result["findings"]],
                            "latency_ms": result["latency_ms"]})
        return {"case_id": case["id"], "duplicate": False, "verdict": result["verdict"], "score": result["score"]}

    @staticmethod
    def _analysis_row(case_id: str, user: dict, result: dict) -> dict:
        from .repository import new_id
        return {"id": new_id(), "case_id": case_id, "created_at": utcnow(), "created_by": user["username"],
                "engine_version": result["engine_version"], "ruleset_version": result["ruleset_version"],
                "score": result["score"], "verdict": result["verdict"], "severity": result["severity"],
                "latency_ms": result["latency_ms"], "result": result}

    def _case_or_404(self, case_id: str):
        if len(case_id) != 32 or any(c not in "0123456789abcdef" for c in case_id):
            raise NotFound()
        row = self.repo.get_case(case_id)
        if not row:
            raise NotFound()
        return row

    def reanalyze(self, user: dict, case_id: str, ip: str) -> dict:
        self.authorize(user, ("admin", "analyst"), action="case.reanalyze", ip=ip, target_type="case", target_id=case_id)
        case = self._case_or_404(case_id)
        path = self.evidence_path(case["evidence_sha256"])
        if not case["evidence_retained"] or not path.exists():
            raise Conflict("Raw evidence was purged; the case cannot be re-analysed.")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != case["evidence_sha256"]:
            self.audit("evidence.integrity", "failure", user, target_type="case", target_id=case_id, ip=ip)
            raise Conflict("Stored evidence failed its integrity check; re-analysis refused.")
        version, cfg = self.rules()
        extra = []
        others = [o for o in self.repo.find_cases_by_message_id(case["message_id_hash"]) if o != case_id] \
            if case["message_id_hash"] else []
        if others:
            extra = [finding("HDR-MSGID-DUPLICATE", "Another case has the same Message-ID but different bytes.",
                             [f"related case: {o}" for o in others])]
        result = analyze_eml(data, case["original_filename"], cfg, version, max_bytes=self.settings.max_upload_bytes,
                             extra_findings=extra,include_ml=True)
        result.pop("message_id", None)
        prev = self.repo.get_analysis(case["latest_analysis_id"])
        self.repo.add_analysis(self._analysis_row(case_id, user, result))
        self.audit("case.reanalyze", "success", user, target_type="case", target_id=case_id, ip=ip,
                   details={"previous": {"verdict": prev["verdict"], "score": prev["score"],
                                         "ruleset_version": prev["ruleset_version"]},
                            "current": {"verdict": result["verdict"], "score": result["score"],
                                        "ruleset_version": version}})
        return {"case_id": case_id, "verdict": result["verdict"], "score": result["score"], "ruleset_version": version,
                "previous": {"verdict": prev["verdict"], "score": prev["score"], "ruleset_version": prev["ruleset_version"]}}

    def list_cases(self, user: dict, ip: str, **filters) -> dict:
        self.authorize(user, ("admin", "analyst", "viewer"), action="case.list", ip=ip)
        items, total = self.repo.list_cases(**filters)
        if user["role"] == "viewer":   # restricted viewer: no hashes, no filenames
            items = [{k: i[k] for k in ("id", "created_at", "verdict", "severity", "score", "triage_status")}
                     for i in items]
        else:
            for i in items:
                i["subject"] = mask_email(i["subject"])
        return {"items": items, "total": total}

    def case_summary(self, user: dict, case_id: str, ip: str) -> dict:
        self.authorize(user, ("admin", "analyst", "viewer"), action="case.summary", ip=ip, target_type="case", target_id=case_id)
        case = self._case_or_404(case_id)
        a = self.repo.get_analysis(case["latest_analysis_id"])
        r = a["result"]
        return {"id": case_id, "created_at": case["created_at"], "verdict": r["verdict"], "score": r["score"],
                "severity": r["severity"], "triage_status": case["triage_status"],
                "recommended_action": r["recommended_action"],
                "indicators": [{"rule_id": f["rule_id"], "name": f["name"], "severity": f["severity"]}
                               for f in r["findings"]]}

    def case_full(self, user: dict, case_id: str, ip: str) -> dict:
        self.authorize(user, ("admin", "analyst"), action="case.view", ip=ip, target_type="case", target_id=case_id)
        case = self._case_or_404(case_id)
        analysis = self.repo.get_analysis(case["latest_analysis_id"])
        self.audit("case.view", "success", user, target_type="case", target_id=case_id, ip=ip)
        return {"case": dict(case), "analysis": analysis, "notes": self.repo.list_notes(case_id),
                "history": self.repo.list_analyses(case_id)}

    # ======================================================== FR-6 notes/triage
    def add_note(self, user: dict, case_id: str, body: str, ip: str) -> dict:
        self.authorize(user, ("admin", "analyst"), action="note.add", ip=ip, target_type="case", target_id=case_id)
        self._case_or_404(case_id)
        cleaned = "".join(ch for ch in body if ch in "\n\t" or ch.isprintable()).strip()
        if not cleaned:
            raise ValidationFailed("Note is empty.")
        cleaned, n = redact_note(cleaned)
        note = self.repo.add_note(case_id, user["id"], cleaned, n)
        self.audit("note.add", "success", user, target_type="case", target_id=case_id, ip=ip,
                   details={"note_id": note["id"], "length": len(cleaned), "redactions": n})
        return {"id": note["id"], "created_at": note["created_at"], "body": cleaned, "redactions": n,
                "author": user["username"]}

    def set_triage(self, user: dict, case_id: str, status: str, ip: str) -> None:
        self.authorize(user, ("admin", "analyst"), action="case.status", ip=ip, target_type="case", target_id=case_id)
        case = self._case_or_404(case_id)
        self.repo.set_triage_status(case_id, status)
        self.audit("case.status", "success", user, target_type="case", target_id=case_id, ip=ip,
                   details={"from": case["triage_status"], "to": status})

    # ============================================================== FR-7 report
    def export_report(self, user: dict, case_id: str, ip: str, fmt: str) -> dict:
        self.authorize(user, ("admin", "analyst"), action="report.export", ip=ip, target_type="case", target_id=case_id)
        case = self._case_or_404(case_id)
        analysis = self.repo.get_analysis(case["latest_analysis_id"])
        report = build_report(dict(case), analysis, self.repo.list_notes(case_id), self.repo.list_analyses(case_id),
                              user["username"], utcnow())
        self.audit("report.export", "success", user, target_type="case", target_id=case_id, ip=ip,
                   details={"format": fmt, "report_sha256": report["report_sha256"],
                            "evidence_sha256": case["evidence_sha256"]})
        return report

    def stats(self, user: dict, ip: str) -> dict:
        self.authorize(user, ("admin", "analyst", "viewer"), action="stats", ip=ip)
        return self.repo.stats()

    # ================================================================== admin
    def get_rules(self, user: dict, ip: str) -> dict:
        self.authorize(user, ("admin",), action="rules.read", ip=ip)
        version, cfg = self.rules()
        from .engine.rules import RULE_CATALOGUE
        catalogue = {rid: {"name": s[0], "stage": s[1], "severity": s[2], "default_weight": s[3]}
                     for rid, s in RULE_CATALOGUE.items()}
        return {"version": version, "config": cfg, "catalogue": catalogue, "history": self.repo.rules_history()}

    def update_rules(self, user: dict, changes: dict, reason: str, confirm: bool, ip: str) -> dict:
        self.authorize(user, ("admin",), action="rules.update", ip=ip)
        if not confirm:
            raise ConfirmationRequired()
        version, cfg = self.rules()
        new_cfg = merge_config(cfg, changes)
        problems = validate_config(new_cfg)
        if problems:
            self.audit("rules.update", "rejected", user, ip=ip, details={"problems": problems[:10]})
            raise ValidationFailed("; ".join(problems[:5]))
        diff = _diff(cfg, new_cfg)
        if not diff:
            raise ValidationFailed("No changes to apply.")
        new_version = self.repo.save_rules(new_cfg, user["id"], reason)
        self.audit("rules.update", "success", user, target_type="ruleset", target_id=str(new_version), ip=ip,
                   details={"from_version": version, "to_version": new_version, "reason": reason, "changes": diff[:30]})
        return {"version": new_version, "changes": diff}

    def list_users(self, user: dict, ip: str) -> list[dict]:
        self.authorize(user, ("admin",), action="user.list", ip=ip)
        return self.repo.list_users()

    def create_user(self, user: dict, username: str, password: str, role: str, ip: str) -> dict:
        self.authorize(user, ("admin",), action="user.create", ip=ip)
        if self.repo.get_user_by_name(username):
            raise Conflict("That username is already taken.")
        problems = security.password_policy_problems(password, username)
        if problems:
            raise ValidationFailed("Password must have " + ", ".join(problems) + ".")
        uid = self.repo.create_user(username, security.hash_password(password, self.settings.pbkdf2_iterations),
                                    role, must_change=True)
        self.audit("user.create", "success", user, target_type="user", target_id=uid, ip=ip,
                   details={"username": username, "role": role})
        return {"id": uid, "username": username, "role": role}

    def update_user(self, user: dict, uid: str, role, active, unlock, confirm: bool, ip: str) -> None:
        self.authorize(user, ("admin",), action="user.update", ip=ip, target_type="user", target_id=uid)
        if not confirm:
            raise ConfirmationRequired()
        target = self.repo.get_user(uid)
        if not target:
            raise NotFound()
        if uid == user["id"] and (role not in (None, "admin") or active is False):
            raise ValidationFailed("You cannot remove your own admin role or deactivate yourself.")
        fields = {}
        if role:
            fields["role"] = role
        if active is not None:
            fields["active"] = int(active)
        if unlock:
            fields.update(failed_attempts=0, locked_until=None)
        self.repo.update_user(uid, **fields)
        if role or active is False:
            self.repo.delete_user_sessions(uid)   # privilege change takes effect immediately
        self.audit("user.update", "success", user, target_type="user", target_id=uid, ip=ip,
                   details={"username": target["username"], "changes": fields})

    def audit_log(self, user: dict, ip: str, **filters) -> dict:
        self.authorize(user, ("admin",), action="audit.read", ip=ip)
        items, total = self.repo.list_audit(**filters)
        return {"items": items, "total": total}

    def verify_audit(self, user: dict, ip: str) -> dict:
        self.authorize(user, ("admin",), action="audit.verify", ip=ip)
        res = self.repo.verify_audit_chain()
        self.audit("audit.verify", "success" if res["valid"] else "failure", user, ip=ip,
                   details={"valid": res["valid"], "checked": res["checked"]})
        return res

    def purge_evidence(self, user: dict, case_id: str, confirm_case_id: str, reason: str, ip: str) -> None:
        self.authorize(user, ("admin",), action="evidence.purge", ip=ip, target_type="case", target_id=case_id)
        case = self._case_or_404(case_id)
        if confirm_case_id != case_id:
            raise ConfirmationRequired("Type the full case ID to confirm the purge.")
        path = self.evidence_path(case["evidence_sha256"])
        if path.exists():
            path.unlink()
        self.repo.mark_evidence_purged(case_id)
        self.audit("evidence.purge", "success", user, target_type="case", target_id=case_id, ip=ip,
                   details={"sha256": case["evidence_sha256"], "reason": reason})

    def integrity_report(self) -> dict:
        chain = self.repo.verify_audit_chain()
        problems = []
        for c in self.repo.all_case_evidence():
            if not c["evidence_retained"]:
                continue
            p = self.evidence_path(c["evidence_sha256"])
            if not p.exists():
                problems.append({"case_id": c["id"], "problem": "evidence file missing"})
            elif hashlib.sha256(p.read_bytes()).hexdigest() != c["evidence_sha256"]:
                problems.append({"case_id": c["id"], "problem": "evidence hash mismatch"})
        return {"ok": chain["valid"] and not problems, "audit_chain": chain, "evidence_problems": problems}

    def health(self, user: dict, ip: str) -> dict:
        self.authorize(user, ("admin",), action="system.health", ip=ip)
        rep = self.integrity_report()
        version, _ = self.rules()
        return {**rep, "ruleset_version": version, "stats": self.repo.stats()}


def _diff(old: dict, new: dict, prefix: str = "") -> list[str]:
    out = []
    for k in sorted(set(old) | set(new)):
        a, b = old.get(k), new.get(k)
        path = f"{prefix}{k}"
        if isinstance(a, dict) and isinstance(b, dict):
            out += _diff(a, b, path + ".")
        elif a != b:
            out.append(f"{path}: {a!r} -> {b!r}"[:200])
    return out
