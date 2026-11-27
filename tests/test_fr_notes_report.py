"""FR-6 case notes and FR-7 report."""
import sqlite3

import pytest

from conftest import upload

XSS_EML = (b"From: Attacker <a@evil.example>\r\nTo: x@unimail.example\r\nDate: Tue, 20 Oct 2026 09:15:00 +0000\r\n"
           b"Subject: <script>alert('xss')</script><img src=x onerror=alert(1)>\r\n\r\nhi\r\n")


def test_notes_are_added_redacted_and_append_only(client_for, app, record):
    c = client_for("analyst")
    cid = upload(c, "t1_phish_credential.eml").json()["case_id"]
    n = c.post(f"/api/cases/{cid}/notes", json={"body": "User clicked. Their password: Summer2026! card 4111 1111 1111 1111"}).json()
    record("FR-6", "note containing a password and a card number", "stored with both values redacted; author/time recorded",
           n["body"], f"redactions={n['redactions']}, author={n['author']}")
    assert "Summer2026" not in n["body"] and "4111" not in n["body"] and n["redactions"] == 2
    with sqlite3.connect(app.state.svc.settings.db_path) as db, pytest.raises(sqlite3.DatabaseError):
        db.execute("UPDATE notes SET body = 'changed'")
    assert c.post(f"/api/cases/{cid}/notes", json={"body": ""}).status_code == 422
    assert c.post(f"/api/cases/{cid}/notes", json={"body": "x" * 5001}).status_code == 422
    assert c.post(f"/api/cases/{'a' * 32}/notes", json={"body": "ok"}).status_code == 404


def test_triage_status_workflow(client_for):
    c = client_for("analyst")
    cid = upload(c, "t1_phish_credential.eml").json()["case_id"]
    assert c.patch(f"/api/cases/{cid}/status", json={"triage_status": "confirmed_phishing"}).status_code == 200
    assert c.patch(f"/api/cases/{cid}/status", json={"triage_status": "hacked"}).status_code == 422
    assert c.get("/api/cases", params={"triage": "confirmed_phishing"}).json()["total"] == 1


def test_json_report_is_sanitised(client_for, record):
    c = client_for("analyst")
    cid = upload(c, "t1_phish_credential.eml").json()["case_id"]
    c.post(f"/api/cases/{cid}/notes", json={"body": "Reported by student@unimail.example"})
    r = c.get(f"/api/cases/{cid}/report?format=json")
    rep = r.json()
    text = r.text
    record("FR-7", "JSON export of the credential-phishing case", "attachment download; masked mailboxes; defanged URLs; "
           "no message body; decision with ruleset/thresholds", f"{r.headers['content-disposition']}",
           f"links {[l['defanged_url'] for l in rep['flagged_links']][:2]}; note '{rep['notes'][0]['body']}'")
    assert "attachment" in r.headers["content-disposition"]
    assert "alerts@secur3bank.example" not in text and "a***@secur3bank.example" in text
    assert "student@unimail.example" not in text
    assert all("hxxp" in l["defanged_url"] for l in rep["flagged_links"])
    assert "We detected" not in text      # body text is not exported
    assert rep["decision"]["ruleset_version"] == 1 and rep["decision"]["thresholds"]


def test_html_report_escapes_attacker_content(client_for, record):
    c = client_for("analyst")
    cid = upload(c, "xss.eml", XSS_EML).json()["case_id"]
    html = c.get(f"/api/cases/{cid}/report?format=html").text
    record("FR-7", "email whose Subject contains <script> and <img onerror>", "HTML report shows the text escaped, never as markup",
           "escaped" if "&lt;script&gt;" in html and "<script>" not in html else "NOT escaped", "html.escape on every value")
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "<img src=x" not in html
