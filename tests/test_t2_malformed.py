"""T2: malformed headers."""
from conftest import upload


def test_malformed_headers_are_flagged_not_crashed(client_for, record):
    c = client_for("analyst")
    r = upload(c, "t2_malformed_headers.eml")
    assert r.status_code == 201
    res = c.get(f"/api/cases/{r.json()['case_id']}").json()["analysis"]["result"]
    fired = {f["rule_id"]: f for f in res["findings"]}
    record("T2", "t2_malformed_headers.eml (line without colon, broken From, bad dates, missing MIME boundary)",
           "parsed safely; HDR-MALFORMED and HDR-DATE-INVALID with the exact defects as evidence",
           f"status completed, rules {sorted(fired)}",
           "; ".join(fired["HDR-MALFORMED"]["evidence"][:4]) if "HDR-MALFORMED" in fired else "none")
    assert "HDR-MALFORMED" in fired and "HDR-DATE-INVALID" in fired
    ev = " ".join(fired["HDR-MALFORMED"]["evidence"])
    assert "Not a valid header line" in ev
    assert res["stages"]["timeline"]["hops"][0]["timestamp"] is None   # unparsable Received date handled


def test_file_with_no_headers_is_rejected_before_processing(client_for, app, record):
    c = client_for("analyst")
    r = upload(c, "t2_not_an_email.eml")
    audit = app.state.svc.repo.list_audit(action="case.reject")[0]
    record("T2", "t2_not_an_email.eml (plain text, no header block)", "422 E_EML_STRUCTURE, no case created, rejection audited",
           f"{r.status_code} {r.json()['error']['code']}", f"audit: {audit[0]['action']} {audit[0]['details'].get('code')}")
    assert r.status_code == 422 and r.json()["error"]["code"] == "E_EML_STRUCTURE"
    assert c.get("/api/cases").json()["total"] == 0


def test_binary_disguised_as_eml_is_rejected(client_for, record):
    c = client_for("analyst")
    r = upload(c, "t2_binary_disguised.eml")
    record("T2", "t2_binary_disguised.eml (MZ executable bytes with .eml name)", "422 E_EML_STRUCTURE naming the real type",
           f"{r.status_code} {r.json()['error']['message']}", "magic-byte check in upload.validate_upload")
    assert r.status_code == 422
    assert "executable" in r.json()["error"]["message"]


def test_missing_from_header_is_rejected(client_for, record):
    c = client_for("analyst")
    data = b"Subject: hello\r\nDate: Tue, 20 Oct 2026 09:15:00 +0000\r\n\r\nbody\r\n"
    r = upload(c, "nofrom.eml", data)
    record("T2", "message without a From header", "422 E_EML_STRUCTURE", f"{r.status_code} {r.json()['error']['message']}",
           "required-header check")
    assert r.status_code == 422 and "From" in r.json()["error"]["message"]
