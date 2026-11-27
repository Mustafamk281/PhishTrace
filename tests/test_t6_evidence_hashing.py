"""T6: evidence hashing (message, attachments, stored evidence, reports)."""
import hashlib
from email import policy
from email.parser import BytesParser

from conftest import fixture_bytes, upload

from app.engine.report import verify_report


def test_message_and_attachment_hashes_are_correct(client_for, record):
    c = client_for("analyst")
    data = fixture_bytes("t1_phish_attachment.eml")
    r = upload(c, "t1_phish_attachment.eml")
    res = c.get(f"/api/cases/{r.json()['case_id']}").json()["analysis"]["result"]
    msg = BytesParser(policy=policy.default).parsebytes(data)
    truth = {p.get_filename(): hashlib.sha256(p.get_payload(decode=True)).hexdigest() for p in msg.iter_attachments()}
    got = {a["filename"]: a["sha256"] for a in res["stages"]["attachments"]["items"]}
    record("T6", "t1_phish_attachment.eml (3 attachments)",
           "evidence SHA-256/MD5 = hash of uploaded bytes; each attachment SHA-256 = hash of its decoded payload",
           f"evidence match={res['evidence']['sha256'] == hashlib.sha256(data).hexdigest()}, attachments match={got == truth}",
           f"evidence {res['evidence']['sha256'][:16]}…; {', '.join(f'{k}={v[:12]}…' for k, v in got.items())}")
    assert res["evidence"]["sha256"] == hashlib.sha256(data).hexdigest()
    assert res["evidence"]["md5"] == hashlib.md5(data).hexdigest()
    assert got == truth


def test_tampered_stored_evidence_is_detected(client_for, app, record):
    c = client_for("analyst")
    cid = upload(c, "t1_legit_statement.eml").json()["case_id"]
    svc = app.state.svc
    sha = svc.repo.get_case(cid)["evidence_sha256"]
    path = svc.evidence_path(sha)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == sha
    path.write_bytes(path.read_bytes() + b"tampered")
    integrity = svc.integrity_report()
    re = c.post(f"/api/cases/{cid}/reanalyze")
    record("T6", "stored evidence file modified on disk after upload",
           "integrity check reports hash mismatch; re-analysis refused (409)",
           f"integrity ok={integrity['ok']}, problems={integrity['evidence_problems']}, reanalyze={re.status_code}",
           re.json()["error"]["message"])
    assert not integrity["ok"] and integrity["evidence_problems"][0]["problem"] == "evidence hash mismatch"
    assert re.status_code == 409


def test_exported_report_is_self_verifying(client_for, record):
    c = client_for("analyst")
    cid = upload(c, "t1_phish_credential.eml").json()["case_id"]
    rep = c.get(f"/api/cases/{cid}/report?format=json").json()
    ok = verify_report(rep)
    rep["decision"]["verdict"] = "clean"
    tampered_ok = verify_report(rep)
    record("T6", "exported JSON report, then verdict edited to 'clean'", "original verifies; edited report fails verification",
           f"original={ok}, edited={tampered_ok}", f"report_sha256 {rep['report_sha256'][:16]}…")
    assert ok and not tampered_ok
