
"""Regression tests for IOC extraction and case correlation."""

import json

import pytest

from conftest import upload

from app.engine.ioc import (
    extract_indicators,
    normalize_host,
    shared_indicators
)

from app import ioc_service


def test_indicator_extraction_and_privacy():

    case = {

        "evidence_sha256": "a" * 64,

        "message_id_hash": "b" * 64
    }

    result = {

        "message_id": "private-message-id",

        "stages": {

            "authentication": {

                "from_domain": "EXAMPLE.COM",

                "from_address": "private@example.com"
            },

            "timeline": {

                "origin_ip": "2001:db8::1"
            },

            "urls": {

                "links": [

                    {
                        "scheme": "https",

                        "host": "example.com",

                        "href":
                            "https://example.com/?token=private123"
                    },

                    {
                        "scheme": "https",

                        "host": "example.com"
                    },

                    {
                        "scheme": "https",

                        "host": "203.0.113.45"
                    }
                ]
            },

            "attachments": {

                "items": [

                    {
                        "sha256": "c" * 64,

                        "filename": "secret.pdf"
                    }
                ]
            }
        },

        "ml": {

            "predictions": [

                {
                    "domain": "example[.]com",

                    "url_sha256": "d" * 64
                }
            ]
        }
    }

    items = extract_indicators(case, result)

    values = {

        (x["type"], x["value"])

        for x in items
    }

    assert len(items) == 8

    assert (
        "domain",
        "example[.]com"
    ) in values

    assert (
        "ip",
        "2001[:]db8[:][:]1"
    ) in values

    assert (
        "ip",
        "203[.]0[.]113[.]45"
    ) in values

    assert (
        "url_sha256",
        "d" * 64
    ) in values

    assert (
        "attachment_sha256",
        "c" * 64
    ) in values

    assert (
        "message_id_sha256",
        "b" * 64
    ) in values

    domain = next(

        x for x in items

        if x["type"] == "domain"
    )

    assert domain["sources"] == [

        "extracted_web_link",

        "recorded_sender"
    ]

    serialized = json.dumps(items)

    for secret in (

        "private123",

        "private-message-id",

        "private@example.com",

        "secret.pdf",

        "https://"
    ):

        assert secret not in serialized


@pytest.mark.parametrize(
    "value",
    [
        "https://example.com/a",
        "a@example.com",
        "bad host.example",
        "<script>.example"
    ]
)
def test_invalid_host_rejected(value):

    assert normalize_host(value) is None


def test_matching_is_exact_and_typed():

    first = [

        {
            "type": "domain",

            "value": "a[.]example"
        }
    ]

    assert shared_indicators(

        first,

        [{
            "type": "url_domain_group",

            "value": "a[.]example"
        }]

    ) == []

    assert shared_indicators(

        first,

        [{
            "type": "domain",

            "value": "b[.]a[.]example"
        }]

    ) == []

    assert shared_indicators(
        first,
        first
    ) == first


@pytest.mark.parametrize(
    "role",
    ["admin", "analyst"]
)
def test_ioc_access_and_export(client_for, role):

    client = client_for(role)

    response = upload(
        client,
        "t1_phish_credential.eml"
    )

    assert response.status_code == 201

    case_id = response.json()["case_id"]

    path = f"/api/cases/{case_id}/iocs"

    response = client.get(path)

    assert response.status_code == 200, response.text

    data = response.json()

    assert data["case_id"] == case_id

    assert data["indicator_count"] == len(
        data["indicators"]
    )

    assert any(

        x["value"] == "203[.]0[.]113[.]45"

        for x in data["indicators"]
    )

    assert (
        data["correlation"]["cases_scanned"] == 0
    )

    assert "no-store" in response.headers.get(
        "Cache-Control",
        ""
    )

    export = client.get(
        path + "?download=true"
    )

    assert export.status_code == 200

    assert "attachment" in export.headers[
        "Content-Disposition"
    ]

    assert export.json()["indicators"] == (
        data["indicators"]
    )

    assert "alerts@" not in export.text

    assert "/securebank/login" not in export.text


@pytest.mark.parametrize(
    "role,status",
    [
        (None, 401),
        ("viewer", 403)
    ]
)
def test_ioc_access_denied(
    client_for,
    role,
    status
):

    client = client_for(role)

    for suffix in (
        "",
        "?download=true"
    ):

        response = client.get(

            "/api/cases/unknown/iocs"

            + suffix
        )

        assert response.status_code == status

        assert "indicators" not in response.json()


def test_related_cases(client_for):

    client = client_for("analyst")

    a = upload(
        client,
        "t1_legit_statement.eml"
    )

    b = upload(
        client,
        "t5_same_msgid_altered.eml"
    )

    assert a.status_code == b.status_code == 201

    first = a.json()["case_id"]

    second = b.json()["case_id"]

    assert first != second

    data = client.get(

        f"/api/cases/{first}/iocs"

    ).json()

    correlation = data["correlation"]

    assert correlation["cases_scanned"] == 1

    assert correlation["matched_cases"] == 1

    match = correlation["related_cases"][0]

    assert match["case_id"] == second

    assert any(

        x["type"] == "message_id_sha256"

        for x in match["shared_indicators"]
    )


def test_scan_limit(
    client_for,
    monkeypatch
):

    client = client_for("analyst")

    ids = []

    for name in (

        "t1_legit_statement.eml",

        "t5_same_msgid_altered.eml",

        "t1_phish_credential.eml"
    ):

        response = upload(
            client,
            name
        )

        assert response.status_code == 201

        ids.append(
            response.json()["case_id"]
        )

    monkeypatch.setattr(

        ioc_service,

        "SCAN_LIMIT",

        1
    )

    response = client.get(

        f"/api/cases/{ids[0]}/iocs"
    )

    assert response.status_code == 200

    data = response.json()["correlation"]

    assert data["cases_scanned"] == 1

    assert data["scan_truncated"] is True


def test_missing_case(client_for):

    client = client_for("analyst")

    response = client.get(
        "/api/cases/unknown/iocs"
    )

    assert response.status_code == 404
