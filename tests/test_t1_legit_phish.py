"""T1: synthetic legitimate / phishing messages."""
import pytest

from conftest import upload

LEGIT = ["t1_legit_statement.eml", "t1_legit_with_attachment.eml"]
PHISH = {
    "t1_phish_credential.eml": {"HDR-LOOKALIKE-SENDER", "URL-TEXT-HREF-MISMATCH", "AUTH-DMARC-FAIL", "AUTH-SPF-FAIL",
                                "URL-IP-HOST", "HDR-REPLYTO-MISMATCH", "HDR-DISPLAYNAME-SPOOF"},
    "t1_phish_attachment.eml": {"ATT-DOUBLE-EXT", "ATT-RISKY-EXT", "ATT-MACRO", "ATT-TYPE-MISMATCH",
                                "AUTH-DKIM-FAIL", "AUTH-DMARC-FAIL"},
}


@pytest.mark.parametrize("name", LEGIT)
def test_legitimate_message_is_clean_without_critical_warning(client_for, name, record):
    c = client_for("analyst")
    r = upload(c, name)
    assert r.status_code == 201
    case = c.get(f"/api/cases/{r.json()['case_id']}").json()
    res = case["analysis"]["result"]
    high = [f["rule_id"] for f in res["findings"] if f["severity"] == "high"]
    record("T1", name, "status completed, verdict clean, no high-severity (critical) indicator",
           f"status {case['case']['status']}, verdict {res['verdict']}, score {res['score']}, high={high}",
           f"rules fired: {[f['rule_id'] for f in res['findings']] or 'none'}; SPF/DKIM/DMARC="
           f"{res['stages']['authentication']['spf']}/{res['stages']['authentication']['dkim']}/{res['stages']['authentication']['dmarc']}")
    assert case["case"]["status"] == "completed"
    assert res["verdict"] == "clean"
    assert not high


@pytest.mark.parametrize("name,expected_rules", PHISH.items())
def test_phishing_message_names_specific_indicators(client_for, name, expected_rules, record):
    c = client_for("analyst")
    r = upload(c, name)
    res = c.get(f"/api/cases/{r.json()['case_id']}").json()["analysis"]["result"]
    fired = {f["rule_id"] for f in res["findings"]}
    record("T1", name, f"verdict phishing; specific indicators {sorted(expected_rules)} (not just 'unsafe')",
           f"verdict {res['verdict']}, score {res['score']}, rules {sorted(fired)}",
           "; ".join(f"{f['rule_id']}: {f['evidence'][0] if f['evidence'] else ''}" for f in res["findings"][:3]))
    assert res["verdict"] == "phishing"
    assert expected_rules <= fired
    # Every finding carries an explanation and at least one evidence item (explainability objective).
    assert all(f["explanation"] and f["evidence"] for f in res["findings"])
    # Decision is reproducible: rule ids, weights, thresholds and versions are stored with it.
    assert res["ruleset_version"] >= 1 and res["engine_version"] and res["thresholds"]
    assert sum(b["weight"] for b in res["score_breakdown"]) >= res["score"]
