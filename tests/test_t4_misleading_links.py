"""T4: misleading links."""
import socket

import pytest

from conftest import upload

EXPECTED = {
    "URL-LOOKALIKE": "securebank.example.account-verify.login-check.docs-share.example",
    "URL-MANY-SUBDOMAINS": "securebank.example.account-verify",
    "URL-AT-SIGN": "@198.51.100.66",
    "URL-IP-HOST": "198.51.100.66",
    "URL-TEXT-HREF-MISMATCH": "unimail-login.example",
    "URL-SHORTENER": "tinyurl.com",
    "URL-SUSPICIOUS-TLD": "docs-share.top",
}


@pytest.fixture
def no_network(monkeypatch):
    """Proves links are never fetched: any socket creation during analysis fails the test."""
    def boom(*a, **k):
        raise AssertionError("network access attempted during analysis")
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)


def test_each_misleading_link_technique_is_identified(client_for, record, no_network):
    c = client_for("analyst")
    r = upload(c, "t4_misleading_links.eml")
    res = c.get(f"/api/cases/{r.json()['case_id']}").json()["analysis"]["result"]
    fired = {f["rule_id"]: " ".join(f["evidence"]) for f in res["findings"]}
    for rule, needle in EXPECTED.items():
        record("T4", f"t4_misleading_links.eml — link containing '{needle}'", f"{rule} with that link as evidence",
               f"{rule} {'fired' if rule in fired else 'NOT fired'}", fired.get(rule, "")[:160])
        assert rule in fired, rule
        assert needle in fired[rule], (rule, fired[rule])
    assert res["verdict"] == "phishing"


def test_matching_link_text_is_not_flagged(client_for, record):
    c = client_for("analyst")
    r = upload(c, "t1_legit_statement.eml")
    res = c.get(f"/api/cases/{r.json()['case_id']}").json()["analysis"]["result"]
    links = res["stages"]["urls"]["links"]
    record("T4", "t1_legit_statement.eml — <a href=https://www.securebank.example/...>www.securebank.example/...</a>",
           "no link features (negative control)", f"features {[l['features'] for l in links]}", f"{len(links)} links")
    assert all(not l["features"] for l in links)
