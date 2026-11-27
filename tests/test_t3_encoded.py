"""T3: encoded text (RFC 2047 headers, base64 / quoted-printable bodies, HTML entities, punycode)."""
from conftest import upload


def test_legit_utf8_base64_message_is_decoded_and_clean(client_for, record):
    c = client_for("analyst")
    r = upload(c, "t3_legit_encoded_utf8.eml")
    res = c.get(f"/api/cases/{r.json()['case_id']}").json()["analysis"]["result"]
    links = [l["href"] for l in res["stages"]["urls"]["links"]]
    record("T3", "t3_legit_encoded_utf8.eml (UTF-8 encoded-word subject, base64 body with German/Urdu text)",
           "subject shown decoded, link found inside base64 body, verdict clean",
           f"subject '{res['summary']['subject']}', verdict {res['verdict']}", f"links decoded: {links}")
    assert "Bestätigung" in res["summary"]["subject"]
    assert "https://portal.unimail.example/settings" in links
    assert res["verdict"] == "clean"
    assert "HDR-ENCODED" in {f["rule_id"] for f in res["findings"]}


def test_phishing_hidden_behind_encoding_is_detected(client_for, record):
    c = client_for("analyst")
    r = upload(c, "t3_phish_encoded.eml")
    res = c.get(f"/api/cases/{r.json()['case_id']}").json()["analysis"]["result"]
    fired = {f["rule_id"]: f for f in res["findings"]}
    mismatch = fired.get("URL-TEXT-HREF-MISMATCH", {}).get("evidence", [""])[0]
    record("T3", "t3_phish_encoded.eml (base64 subject, Cyrillic homoglyph name, QP HTML with &#-entity link text, punycode host)",
           "subject decoded; HDR-MIXED-SCRIPT, URL-PUNYCODE, HDR-LOOKALIKE-SENDER, URL-TEXT-HREF-MISMATCH; verdict phishing",
           f"subject '{res['summary']['subject']}', verdict {res['verdict']}, rules {sorted(fired)}", mismatch)
    assert res["summary"]["subject"].startswith("Urgent action required")
    assert {"HDR-MIXED-SCRIPT", "URL-PUNYCODE", "HDR-LOOKALIKE-SENDER", "URL-TEXT-HREF-MISMATCH", "CNT-URGENCY"} <= set(fired)
    assert "securebank.example" in mismatch          # HTML entities were decoded before comparison
    assert res["verdict"] == "phishing"
