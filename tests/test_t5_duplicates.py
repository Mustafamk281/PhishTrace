"""T5: duplicates (exact re-submission and same Message-ID with different bytes)."""
from conftest import upload


def test_exact_duplicate_returns_existing_case(client_for, app, record):
    c = client_for("analyst")
    first = upload(c, "t1_phish_credential.eml")
    second = upload(c, "t1_phish_credential.eml")
    total = c.get("/api/cases").json()["total"]
    dup_events = app.state.svc.repo.list_audit(action="case.duplicate")[1]
    record("T5", "t1_phish_credential.eml submitted twice", "same case id returned, duplicate=true, one case, audited",
           f"{first.status_code}->{second.status_code}, same id={first.json()['case_id'] == second.json()['case_id']}, cases={total}",
           f"case.duplicate audit events: {dup_events}")
    assert first.status_code == 201 and second.status_code == 200
    assert second.json()["duplicate"] is True
    assert first.json()["case_id"] == second.json()["case_id"]
    assert total == 1 and dup_events == 1


def test_same_message_id_with_altered_content_is_linked(client_for, record):
    c = client_for("analyst")
    original = upload(c, "t1_legit_statement.eml").json()["case_id"]
    r = upload(c, "t5_same_msgid_altered.eml")
    res = c.get(f"/api/cases/{r.json()['case_id']}").json()["analysis"]["result"]
    f = next((x for x in res["findings"] if x["rule_id"] == "HDR-MSGID-DUPLICATE"), None)
    record("T5", "t5_same_msgid_altered.eml (same Message-ID as the statement, body changed)",
           "new case (different hash) with HDR-MSGID-DUPLICATE pointing at the original case",
           f"new case={r.json()['case_id'] != original}, finding={'yes' if f else 'no'}", f["evidence"][0] if f else "")
    assert r.status_code == 201 and r.json()["case_id"] != original
    assert f and original in f["evidence"][0]
