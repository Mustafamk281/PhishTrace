"""Administrator rule/threshold change is authorised, confirmed, versioned and traceable
(the proposal's illustrative working example)."""
from conftest import upload


def test_rule_change_is_traceable_end_to_end(client_for, app, record):
    analyst = client_for("analyst")
    cid = upload(analyst, "phish_html_attachment.eml").json()["case_id"]
    before = analyst.get(f"/api/cases/{cid}").json()["analysis"]
    admin = client_for("admin")
    r = admin.put("/api/admin/rules", json={"changes": {"thresholds": {"suspicious": 35}, "rules": {"ATT-HTML": {"weight": 30}}},
                                            "reason": "HTML attachments are a current campaign", "confirm": True})
    assert r.status_code == 200
    v = r.json()["version"]
    re = analyst.post(f"/api/cases/{cid}/reanalyze").json()
    full = analyst.get(f"/api/cases/{cid}").json()
    audit = app.state.svc.repo.list_audit(action="rules.update")[0][0]
    record("Admin rule change", "phish_html_attachment.eml; admin sets suspicious=35 and ATT-HTML weight 10→30, then analyst re-analyses",
           "new ruleset version; new result differs and records the new version; both results kept in history; change audited with diff",
           f"v{before['ruleset_version']} {before['verdict']}/{before['score']} → v{re['ruleset_version']} {re['verdict']}/{re['score']}; "
           f"history={len(full['history'])}", "; ".join(audit["details"]["changes"]))
    assert v == 2 and re["ruleset_version"] == 2
    assert (before["verdict"], before["score"]) == ("suspicious", 30)
    assert (re["verdict"], re["score"]) == ("suspicious", 50)
    assert [h["ruleset_version"] for h in full["history"]] == [1, 2]
    assert full["history"][1]["thresholds"]["suspicious"] == 35
    assert any("ATT-HTML" in ch for ch in audit["details"]["changes"])
    assert audit["actor_name"] == "admin"


def test_rule_change_requires_confirmation_and_admin(client_for):
    body = {"changes": {"thresholds": {"suspicious": 20}}, "reason": "lower threshold"}
    assert client_for("admin").put("/api/admin/rules", json=body).json()["error"]["code"] == "E_CONFIRM_REQUIRED"
    assert client_for("analyst").put("/api/admin/rules", json={**body, "confirm": True}).status_code == 403


def test_invalid_ruleset_rejected(client_for):
    admin = client_for("admin")
    bad = [{"thresholds": {"suspicious": 70, "phishing": 60}}, {"rules": {"NOT-A-RULE": {"weight": 5, "enabled": True}}},
           {"rules": {"URL-IP-HOST": {"weight": 500}}}, {"protected_domains": "not-a-list"}]
    for changes in bad:
        r = admin.put("/api/admin/rules", json={"changes": changes, "reason": "invalid test", "confirm": True})
        assert r.status_code == 422, changes
    assert admin.get("/api/admin/rules").json()["version"] == 1


def test_disabling_a_rule_removes_it_from_score(client_for):
    analyst = client_for("analyst")
    cid = upload(analyst, "t4_misleading_links.eml").json()["case_id"]
    client_for("admin").put("/api/admin/rules", json={"changes": {"rules": {"URL-SHORTENER": {"enabled": False}}},
                                                      "reason": "disable shortener rule", "confirm": True})
    analyst.post(f"/api/cases/{cid}/reanalyze")
    fired = {f["rule_id"] for f in analyst.get(f"/api/cases/{cid}").json()["analysis"]["result"]["findings"]}
    assert "URL-SHORTENER" not in fired


def test_evidence_purge_requires_typed_confirmation(client_for, app):
    analyst = client_for("analyst")
    cid = upload(analyst, "t1_legit_statement.eml").json()["case_id"]
    admin = client_for("admin")
    r = admin.post(f"/api/admin/cases/{cid}/purge-evidence", json={"confirm_case_id": "f" * 32, "reason": "retention"})
    assert r.json()["error"]["code"] == "E_CONFIRM_REQUIRED"
    assert admin.post(f"/api/admin/cases/{cid}/purge-evidence", json={"confirm_case_id": cid, "reason": "retention"}).status_code == 200
    assert analyst.post(f"/api/cases/{cid}/reanalyze").status_code == 409
    assert analyst.get(f"/api/cases/{cid}").json()["analysis"]["verdict"] == "clean"  # result & hashes kept
    assert app.state.svc.integrity_report()["ok"]
