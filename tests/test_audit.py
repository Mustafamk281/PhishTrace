"""Append-only, hash-chained audit log and redaction of logged data."""
import json
import sqlite3

import pytest

from conftest import upload


def test_audit_rows_cannot_be_updated_or_deleted(client_for, app):
    client_for("analyst")
    with sqlite3.connect(app.state.svc.settings.db_path) as db:
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            db.execute("UPDATE audit_events SET outcome = 'success'")
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            db.execute("DELETE FROM audit_events")


def test_chain_detects_tampering(client_for, app, record):
    c = client_for("analyst")
    upload(c, "t1_phish_credential.eml")
    repo = app.state.svc.repo
    assert repo.verify_audit_chain()["valid"]
    # An attacker with raw DB access drops the trigger and rewrites history:
    with sqlite3.connect(app.state.svc.settings.db_path) as db:
        db.execute("DROP TRIGGER audit_no_update")
        db.execute("UPDATE audit_events SET details_json = ? WHERE action = 'case.decision'",
                   (json.dumps({"verdict": "clean"}),))
    res = repo.verify_audit_chain()
    record("T6", "audit row for a decision edited directly in SQLite (trigger dropped)", "chain verification fails at that row",
           f"valid={res['valid']}, reason={res.get('reason')}", f"broken_at seq {res.get('broken_at')}")
    assert not res["valid"] and res["reason"] == "content hash mismatch"


def test_required_events_are_logged(client_for, app):
    a = client_for("analyst")
    cid = upload(a, "t1_phish_credential.eml").json()["case_id"]
    a.get(f"/api/cases/{cid}/report")
    admin = client_for("admin")
    admin.put("/api/admin/rules", json={"changes": {"thresholds": {"suspicious": 25}}, "reason": "tuning", "confirm": True})
    actions = {e["action"] for e in app.state.svc.repo.list_audit(limit=500)[0]}
    for needed in ("auth.login", "case.submit", "case.decision", "report.export", "rules.update", "system.start"):
        assert needed in actions, needed


def test_secrets_never_reach_the_audit_log(client_for, app):
    c = client_for(None)
    c.post("/api/auth/login", json={"username": "analyst", "password": "MySecretGuess99"})
    a = client_for("analyst")
    cid = upload(a, "t1_phish_credential.eml").json()["case_id"]
    a.post("/api/auth/change-password", json={"old_password": "AnalystPass123", "new_password": "NewSecretPass77"})
    with sqlite3.connect(app.state.svc.settings.db_path) as db:
        dump = "\n".join(r[0] for r in db.execute("SELECT details_json FROM audit_events"))
    assert "MySecretGuess99" not in dump and "NewSecretPass77" not in dump and "AnalystPass123" not in dump
    assert cid  # sanity


def test_email_addresses_are_masked_in_audit(app):
    svc = app.state.svc
    svc.audit("test.event", "success", None, details={"who": "victim.person@unimail.example"})
    ev = svc.repo.list_audit(action="test.event")[0][0]
    assert ev["details"]["who"] == "v***@unimail.example"
