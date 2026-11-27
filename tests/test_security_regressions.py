
import pytest

from conftest import fixture_bytes, upload


def test_duplicate_does_not_bypass_file_type(
    client_for, app
):
    client = client_for("analyst")

    data = fixture_bytes(
        "t1_legit_statement.eml"
    )

    first = upload(
        client,
        "valid.eml",
        data
    )

    assert first.status_code == 201

    response = upload(
        client,
        "invalid.txt",
        data
    )

    assert response.status_code == 415

    assert (
        response.json()["error"]["code"]
        == "E_FILE_TYPE"
    )

    duplicate = upload(
        client,
        "valid.eml",
        data
    )

    assert duplicate.status_code == 200

    assert (
        app.state.svc.repo.list_audit(
            action="case.reject"
        )[1] >= 1
    )


@pytest.mark.parametrize("changes", [
    {"thresholds": None},

    {"thresholds": {
        "unexpected": 5
    }},

    {"rules": None},

    {"rules": {
        "URL-IP-HOST": 5
    }},

    {"rules": {
        "URL-IP-HOST": {
            "weight": True
        }
    }},

    {"rules": {
        "URL-IP-HOST": {
            "unexpected": True
        }
    }},

    {"unexpected": 1},

    {"max_subdomains": True}
])
def test_invalid_config_shape_rejected(
    client_for, changes
):
    admin = client_for("admin")

    response = admin.put(
        "/api/admin/rules",
        json={
            "changes": changes,
            "reason": "Regression test",
            "confirm": True
        }
    )

    assert response.status_code == 422, response.text

    rules = admin.get(
        "/api/admin/rules"
    ).json()

    assert rules["version"] == 1


def test_dummy_password_cost_matches_settings(app):

    service = app.state.svc

    iterations = int(
        service.dummy_password_hash.split("$")[1]
    )

    assert (
        iterations
        == service.settings.pbkdf2_iterations
    )
