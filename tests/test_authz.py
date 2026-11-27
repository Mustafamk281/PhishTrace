"""Authentication, authorization, CSRF, sessions, rate limiting and injection resistance."""
import sqlite3

import pytest

from conftest import PASSWORDS, upload

ADMIN_ONLY = [("GET", "/api/admin/rules"), ("GET", "/api/admin/users"), ("GET", "/api/admin/audit"),
              ("GET", "/api/admin/audit/verify"), ("GET", "/api/admin/health")]


@pytest.mark.parametrize("role", ["analyst", "viewer"])
@pytest.mark.parametrize("method,path", ADMIN_ONLY)
def test_admin_endpoints_denied_to_other_roles(client_for, role, method, path):
    r = client_for(role).request(method, path)
    assert r.status_code == 403 and r.json()["error"]["code"] == "E_FORBIDDEN"


def test_viewer_cannot_write(client_for):
    a = client_for("analyst")
    cid = upload(a, "t1_legit_statement.eml").json()["case_id"]
    v = client_for("viewer")
    assert v.post(f"/api/cases/{cid}/notes", json={"body": "x"}).status_code == 403
    assert v.patch(f"/api/cases/{cid}/status", json={"triage_status": "closed"}).status_code == 403
    assert v.get(f"/api/cases/{cid}/report").status_code == 403
    assert v.post(f"/api/cases/{cid}/reanalyze").status_code == 403
    listing = v.get("/api/cases").json()["items"][0]
    assert "original_filename" not in listing and "evidence_sha256" not in listing and "subject" not in listing


def test_csrf_required_for_state_changes(client_for, app):
    c = client_for("analyst")
    del c.headers["X-CSRF-Token"]
    r = upload(c, "t1_legit_statement.eml")
    assert r.status_code == 403 and r.json()["error"]["code"] == "E_CSRF"
    c.headers["X-CSRF-Token"] = "forged-token"
    assert upload(c, "t1_legit_statement.eml").status_code == 403
    assert app.state.svc.repo.list_audit(action="csrf.failed")[1] == 2


def test_session_cookie_flags(client_for):
    c = client_for(None)
    r = c.post("/api/auth/login", json={"username": "analyst", "password": PASSWORDS["analyst"]})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_wrong_password_and_unknown_user_look_identical(client_for):
    c = client_for(None)
    a = c.post("/api/auth/login", json={"username": "analyst", "password": "wrong"}).json()
    b = c.post("/api/auth/login", json={"username": "nobody", "password": "wrong"}).json()
    assert a == b == {"error": {"code": "E_AUTH_INVALID", "message": "Invalid username or password."}}


def test_account_lockout_and_admin_unlock(client_for, app):
    c = client_for(None)
    for _ in range(app.state.svc.settings.lockout_threshold):
        c.post("/api/auth/login", json={"username": "viewer", "password": "nope"})
    r = c.post("/api/auth/login", json={"username": "viewer", "password": PASSWORDS["viewer"]})
    assert r.status_code == 401       # correct password refused while locked
    admin = client_for("admin")
    uid = next(u["id"] for u in admin.get("/api/admin/users").json()["items"] if u["username"] == "viewer")
    assert admin.patch(f"/api/admin/users/{uid}", json={"unlock": True}).json()["error"]["code"] == "E_CONFIRM_REQUIRED"
    assert admin.patch(f"/api/admin/users/{uid}", json={"unlock": True, "confirm": True}).status_code == 200
    assert c.post("/api/auth/login", json={"username": "viewer", "password": PASSWORDS["viewer"]}).status_code == 200
    assert app.state.svc.repo.list_audit(action="auth.locked")[1] == 1


def test_login_rate_limit(client_for, app):
    app.state.svc.settings.login_rate_per_minute = 3
    app.state.svc.limiter.reset()
    c = client_for(None)
    codes = [c.post("/api/auth/login", json={"username": "x", "password": "y"}).status_code for _ in range(5)]
    assert codes[-1] == 429
    assert app.state.svc.repo.list_audit(action="rate.limited")[1] >= 1


def test_idle_session_expires(client_for, app):
    c = client_for("analyst")
    with sqlite3.connect(app.state.svc.settings.db_path) as db:
        db.execute("UPDATE sessions SET last_seen = '2000-01-01T00:00:00.000000Z'")
    assert c.get("/api/auth/me").status_code == 401


def test_logout_invalidates_session(client_for):
    c = client_for("analyst")
    assert c.post("/api/auth/logout").status_code == 200
    assert c.get("/api/auth/me").status_code == 401


def test_passwords_and_tokens_not_stored_in_plaintext(client_for, app):
    client_for("analyst")
    with sqlite3.connect(app.state.svc.settings.db_path) as db:
        hashes = [r[0] for r in db.execute("SELECT password_hash FROM users")]
        dump = "\n".join(db.iterdump())
    assert all(h.startswith("pbkdf2_sha256$") for h in hashes)
    assert not any(pw in dump for pw in PASSWORDS.values())


def test_privilege_change_revokes_sessions(client_for):
    analyst = client_for("analyst")
    admin = client_for("admin")
    uid = next(u["id"] for u in admin.get("/api/admin/users").json()["items"] if u["username"] == "analyst")
    admin.patch(f"/api/admin/users/{uid}", json={"role": "viewer", "confirm": True})
    assert analyst.get("/api/auth/me").status_code == 401


@pytest.mark.parametrize("payload", ["' OR '1'='1", "%'; DROP TABLE cases; --", "_%_", "\\"])
def test_search_filter_is_injection_safe(client_for, payload):
    c = client_for("analyst")
    upload(c, "t1_legit_statement.eml")
    r = c.get("/api/cases", params={"q": payload})
    assert r.status_code == 200 and r.json()["total"] == 0
    assert c.get("/api/cases").json()["total"] == 1     # table still intact


def test_invalid_filter_values_rejected(client_for):
    r = client_for("analyst").get("/api/cases", params={"verdict": "malicious; --"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "E_VALIDATION"


def test_weak_password_rejected(client_for):
    r = client_for("admin").post("/api/admin/users", json={"username": "newuser", "password": "short", "role": "viewer"})
    assert r.status_code == 422


def test_first_login_password_change_enforced_on_server(client_for):
    admin = client_for("admin")
    admin.post("/api/admin/users", json={"username": "newanalyst", "password": "TempPass1234", "role": "analyst"})
    c = client_for(None)
    r = c.post("/api/auth/login", json={"username": "newanalyst", "password": "TempPass1234"})
    c.headers.update({"X-CSRF-Token": r.json()["csrf_token"]})
    assert r.json()["user"]["must_change_password"] is True
    blocked = c.get("/api/cases")
    assert blocked.status_code == 403 and blocked.json()["error"]["code"] == "E_PASSWORD_CHANGE_REQUIRED"
    assert c.post("/api/auth/change-password",
                  json={"old_password": "TempPass1234", "new_password": "FreshPass5678"}).status_code == 200
    assert c.get("/api/cases").status_code == 200
