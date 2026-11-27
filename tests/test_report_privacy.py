
"""Report privacy, integrity and evidence preservation regression tests."""

import hashlib

import pytest

from conftest import upload

from app.redact import (
    report_url,
    redact_report_text
)

from app.engine.report import verify_report


@pytest.mark.parametrize(
    "original,expected",
    [
        (
            "https://example.com/reset?token=SECRET123",
            "hxxps://example[.]com/[REDACTED]"
        ),
        (
            "http://privateuser:privatepass@example.com:8080/account",
            "hxxp://example[.]com/[REDACTED]"
        ),
        (
            "www.example.com/private/path?key=SECRET123",
            "www[.]example[.]com/[REDACTED]"
        ),
        (
            "https://[2001:db8::1]/private?token=SECRET123",
            "hxxps://[2001[:]db8[:][:]1]/[REDACTED]"
        ),
        (
            "https://[broken/private",
            "[REDACTED-URL]"
        )
    ]
)
def test_report_url_redaction(original, expected):

    result = report_url(original)

    assert result == expected

    assert redact_report_text(result) == result


def test_embedded_secret_redaction():

    original = (

        "href=https://example.com/private-path?token=UrlSecret123 "

        "password: PasswordSecret123 "

        'api_key="Private Key Value" '

        "Authorization: Bearer PrivateBearer123 "

        "account 4111 1111 1111 1111 "

        "CNIC 35202-1234567-1 "

        "student@unimail.example"
    )

    result = redact_report_text(original)

    for secret in (

        "private-path",

        "UrlSecret123",

        "PasswordSecret123",

        "Private Key Value",

        "PrivateBearer123",

        "4111",

        "35202-1234567-1",

        "student@unimail.example"
    ):

        assert secret not in result

    assert "hxxps://example[.]com/[REDACTED]" in result

    assert "s***@unimail.example" in result


def test_report_privacy_end_to_end(client_for):

    client = client_for("analyst")

    evidence = (

        b"From: Tester <sender@example.com>\r\n"

        b"To: analyst@unimail.example\r\n"

        b"Date: Tue, 20 Oct 2026 09:15:00 +0000\r\n"

        b"Message-ID: <report-privacy-test@example.com>\r\n"

        b"Subject: token=SubjectSecret123\r\n"

        b"Content-Type: text/plain; charset=utf-8\r\n"

        b"\r\n"

        b"http://203.0.113.45/PrivatePath123"
        b"?session=QuerySecret123#FragmentSecret123\r\n"

        b"https://bit.ly/PrivateShortPath123\r\n"
    )

    response = upload(

        client,

        "privacy_test.eml",

        evidence
    )

    assert response.status_code == 201

    case_id = response.json()["case_id"]

    note = client.post(

        f"/api/cases/{case_id}/notes",

        json={

            "body": (
                "Observed https://example.com/PrivateNotePath123 "
                "password: NotePassword123 "
                "reported by student@unimail.example"
            )
        }
    )

    assert note.status_code == 201

    path = f"/api/cases/{case_id}"

    original = client.get(path).json()["analysis"]["result"]

    json_response = client.get(
        path + "/report?format=json"
    )

    html_response = client.get(
        path + "/report?format=html"
    )

    assert json_response.status_code == 200

    assert html_response.status_code == 200

    report = json_response.json()

    assert report["sanitised"] is False

    assert report["privacy"]["fully_anonymized"] is False

    assert report["privacy"]["raw_evidence_modified"] is False

    assert report["authentication"]["trust_status"] == "unverified"

    assert (
        report["authentication"]["live_verification_performed"]
        is False
    )

    assert verify_report(report)

    assert report["flagged_links"]

    assert report["evidence"]["sha256"] == (

        hashlib.sha256(evidence).hexdigest()
    )

    assert report["evidence"]["md5"] == (

        hashlib.md5(evidence).hexdigest()
    )

    for secret in (

        "SubjectSecret123",

        "PrivatePath123",

        "QuerySecret123",

        "FragmentSecret123",

        "PrivateShortPath123",

        "PrivateNotePath123",

        "NotePassword123",

        "student@unimail.example"
    ):

        assert secret not in json_response.text

        assert secret not in html_response.text

    assert "privacy-reduced" in html_response.text

    assert "hxxp://203[.]0[.]113[.]45/[REDACTED]" in (
        json_response.text
    )

    # The original investigation record remains unchanged.

    after = client.get(path).json()["analysis"]["result"]

    assert after == original


def test_report_preserves_ml_evidence(client_for):

    client = client_for("analyst")

    response = upload(
        client,
        "t1_phish_credential.eml"
    )

    assert response.status_code == 201

    case_id = response.json()["case_id"]

    path = f"/api/cases/{case_id}"

    original = client.get(
        path
    ).json()["analysis"]["result"]

    report = client.get(

        path + "/report?format=json"

    ).json()

    assert verify_report(report)

    exported_ml = report["machine_learning"]

    original_ml = original["ml"]

    for field in (

        "model_sha256",

        "model_version",

        "threshold",

        "max_risk_score",

        "analyzed_urls",

        "explanations_generated"
    ):

        assert exported_ml[field] == original_ml[field]

    assert exported_ml["status"] == "ok"

    for original_prediction, exported_prediction in zip(

        original_ml["predictions"],

        exported_ml["predictions"],

        strict=True
    ):

        assert exported_prediction["risk_score"] == (

            original_prediction["risk_score"]
        )

        assert exported_prediction["url_sha256"] == (

            original_prediction["url_sha256"]
        )

        assert exported_prediction["explanation"] == (

            original_prediction["explanation"]
        )

    assert report["hybrid_assessment"]["policy_version"] == "3.0.0"

    assert report["hybrid_assessment"]["verdict"] == (

        original["hybrid"]["verdict"]
    )

    # Changing a finalized report invalidates its checksum.

    report["privacy"]["fully_anonymized"] = True

    assert not verify_report(report)
