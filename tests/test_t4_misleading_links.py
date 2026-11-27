
"""T4: misleading links and offline analysis."""

import socket
from contextlib import contextmanager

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
    """Block network connections and DNS during analysis requests."""

    @contextmanager
    def guard():
        attempts = []

        def boom(*args, **kwargs):
            attempts.append("network operation")
            raise AssertionError(
                "network access attempted during analysis"
            )

        with monkeypatch.context() as m:
            m.setattr(socket, "create_connection", boom)
            m.setattr(socket.socket, "connect", boom)
            m.setattr(socket.socket, "connect_ex", boom)
            m.setattr(socket, "getaddrinfo", boom)

            yield attempts

    return guard


def test_each_misleading_link_technique_is_identified(
    client_for, record, no_network
):
    with client_for("analyst") as c:
        with no_network() as attempts:
            r = upload(c, "t4_misleading_links.eml")
            assert r.status_code == 201, r.text

            detail = c.get(
                f"/api/cases/{r.json()['case_id']}"
            )
            assert detail.status_code == 200, detail.text

            res = detail.json()["analysis"]["result"]

        assert not attempts, (
            "Network access was attempted during analysis"
        )

    fired = {
        f["rule_id"]: " ".join(f["evidence"])
        for f in res["findings"]
    }

    for rule, needle in EXPECTED.items():
        record(
            "T4",
            f"t4_misleading_links.eml — link containing '{needle}'",
            f"{rule} with that link as evidence",
            f"{rule} {'fired' if rule in fired else 'NOT fired'}",
            fired.get(rule, "")[:160],
        )

        assert rule in fired, rule
        assert needle in fired[rule], (rule, fired[rule])

    assert res["verdict"] == "phishing"


def test_matching_link_text_is_not_flagged(
    client_for, record
):
    c = client_for("analyst")

    r = upload(c, "t1_legit_statement.eml")

    res = c.get(
        f"/api/cases/{r.json()['case_id']}"
    ).json()["analysis"]["result"]

    links = res["stages"]["urls"]["links"]

    record(
        "T4",
        "t1_legit_statement.eml — matching link text",
        "no link features (negative control)",
        f"features {[l['features'] for l in links]}",
        f"{len(links)} links",
    )

    assert all(not l["features"] for l in links)
