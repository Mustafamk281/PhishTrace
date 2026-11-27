"""T-final: malformed/oversized input, unauthorized request, repeated submission,
safe failure behaviour, and recovery after restart."""
from conftest import fixture_bytes, upload

from app.main import create_app


def test_oversized_upload_rejected(client_for, settings, record):
    c = client_for("analyst")
    big = fixture_bytes("t1_legit_statement.eml") + b"A" * (settings.max_upload_bytes + 10)
    r = upload(c, "big.eml", big)
    huge = upload(c, "huge.eml", b"A" * (settings.max_upload_bytes + 200 * 1024))
    record("T-final", f"upload of {len(big)} bytes and {settings.max_upload_bytes + 200 * 1024} bytes (limit {settings.max_upload_bytes})",
           "413 E_FILE_TOO_LARGE; huge body refused by Content-Length before it is read",
           f"{r.status_code} {r.json()['error']['code']}; {huge.status_code} {huge.json()['error']['code']}", "no case created")
    assert r.status_code == 413 and r.json()["error"]["code"] == "E_FILE_TOO_LARGE"
    assert huge.status_code == 413
    assert c.get("/api/cases").json()["total"] == 0


def test_wrong_type_and_empty_file_rejected(client_for, record):
    c = client_for("analyst")
    r1 = upload(c, "invoice.exe", fixture_bytes("t1_legit_statement.eml"))
    r2 = upload(c, "empty.eml", b"")
    r3 = c.post("/api/cases", files={})
    record("T-final", "file named .exe; empty .eml; request without a file",
           "415 E_FILE_TYPE; 400 E_FILE_EMPTY; 422 E_VALIDATION",
           f"{r1.status_code} {r1.json()['error']['code']}; {r2.status_code} {r2.json()['error']['code']}; "
           f"{r3.status_code} {r3.json()['error']['code']}", "server-side validation, stable error codes")
    assert (r1.status_code, r1.json()["error"]["code"]) == (415, "E_FILE_TYPE")
    assert (r2.status_code, r2.json()["error"]["code"]) == (400, "E_FILE_EMPTY")
    assert (r3.status_code, r3.json()["error"]["code"]) == (422, "E_VALIDATION")


def test_path_traversal_filename_is_sanitised(client_for):
    c = client_for("analyst")
    cid = upload(c, "../../etc/passwd.eml", fixture_bytes("t1_legit_statement.eml")).json()["case_id"]
    assert c.get(f"/api/cases/{cid}").json()["case"]["original_filename"] == "passwd.eml"


def test_unauthenticated_and_unauthorised_requests(client_for, app, record):
    anon = client_for(None)
    r_anon = upload(anon, "t1_legit_statement.eml")
    analyst = client_for("analyst")
    cid = upload(analyst, "t1_phish_credential.eml").json()["case_id"]
    viewer = client_for("viewer")
    r_real = viewer.get(f"/api/cases/{cid}")
    r_fake = viewer.get(f"/api/cases/{'0' * 32}")
    r_up = upload(viewer, "t1_legit_statement.eml")
    denied = app.state.svc.repo.list_audit(action="access.denied")[0]
    record("T-final", "no session uploads; viewer opens an existing and a non-existent case; viewer uploads",
           "401 for anonymous; identical generic 403 for both cases (no existence leak); 403 upload; attempts logged",
           f"anon {r_anon.status_code}; real {r_real.status_code} {r_real.json()}; fake {r_fake.status_code}; upload {r_up.status_code}",
           f"{len(denied)} access.denied audit events, e.g. {denied[-1]['details']}")
    assert r_anon.status_code == 401
    assert r_real.status_code == r_fake.status_code == 403
    assert r_real.json() == r_fake.json() == {"error": {"code": "E_FORBIDDEN", "message": "Access denied."}}
    assert r_up.status_code == 403
    assert len(denied) >= 3


def test_repeated_submission_is_idempotent(client_for, record):
    c = client_for("analyst")
    ids = {upload(c, "t1_phish_attachment.eml").json()["case_id"] for _ in range(5)}
    total = c.get("/api/cases").json()["total"]
    record("T-final", "same file submitted 5 times", "one case, same id each time", f"{len(ids)} id(s), {total} case(s)", str(ids))
    assert len(ids) == 1 and total == 1


def test_internal_failure_is_safe(client_for, app, monkeypatch, record):
    c = client_for("analyst")

    def explode(*a, **k):
        raise RuntimeError("database password=hunter2 at C:\\secret\\path")
    monkeypatch.setattr(app.state.svc, "stats", explode)
    r = c.get("/api/stats")
    body = r.text
    ev = app.state.svc.repo.list_audit(action="error.internal")[0][0]
    record("T-final", "unexpected exception inside a handler (simulated)",
           "500 E_INTERNAL with a reference id; no stack trace or secret text; error audited with same ref",
           f"{r.status_code} {r.json()}", f"audit error.internal ref={ev['details']['ref']}")
    assert r.status_code == 500 and r.json()["error"]["code"] == "E_INTERNAL"
    assert "hunter2" not in body and "Traceback" not in body and "secret" not in body
    assert ev["details"]["ref"] == r.json()["error"]["ref"]


def test_unknown_route_and_bad_ids_fail_safely(client_for):
    c = client_for("analyst")
    assert c.get("/api/nope").json()["error"]["code"] == "E_NOT_FOUND"
    assert c.get("/api/cases/' OR 1=1 --").status_code == 404
    assert c.get("/api/cases/" + "z" * 32).status_code == 404


def test_recovery_after_restart(settings, client_for, app, record):
    c = client_for("analyst")
    cid = upload(c, "t1_phish_credential.eml").json()["case_id"]
    c.post(f"/api/cases/{cid}/notes", json={"body": "before restart"})
    app2 = create_app(settings)            # simulate a server restart on the same data directory
    from fastapi.testclient import TestClient
    c2 = TestClient(app2)
    login = c2.post("/api/auth/login", json={"username": "analyst", "password": "AnalystPass123"})
    c2.headers.update({"X-CSRF-Token": login.json()["csrf_token"]})
    case = c2.get(f"/api/cases/{cid}").json()
    integrity = app2.state.svc.integrity_report()
    starts = app2.state.svc.repo.list_audit(action="system.start")[1]
    record("T-final", "server restarted on the same instance/ directory",
           "case, analysis and notes persist; audit chain and evidence verify at start-up; re-analysis works",
           f"case verdict {case['analysis']['verdict']}, notes {len(case['notes'])}, integrity ok={integrity['ok']}, "
           f"reanalyze {c2.post(f'/api/cases/{cid}/reanalyze').status_code}",
           f"system.start events: {starts}; chain checked {integrity['audit_chain']['checked']} events")
    assert case["analysis"]["verdict"] == "phishing" and len(case["notes"]) == 1
    assert integrity["ok"] and starts == 2


def test_security_headers_present(client_for):
    r = client_for(None).get("/")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
