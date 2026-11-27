
"""ML performance dashboard and authorization tests."""

import pytest

from app.engine import ml_performance


@pytest.mark.parametrize(
    "role",
    ["admin", "analyst"]
)
def test_authorized_performance_access(client_for, role):

    client = client_for(role)

    response = client.get(
        "/api/ml/performance"
    )

    assert response.status_code == 200

    data = response.json()

    active = data["active_model"]

    assert active["status"] == "available"

    assert active["model_name"] == (
        "hannousse_random_forest"
    )

    assert active["policy_version"] == "3.0.0"

    assert active["decision_mode"] == "advisory_only"

    assert active["feature_count"] == 32

    assert active["tree_count"] == 100

    assert active["threshold"] == pytest.approx(
        0.43004552194970375
    )

    models = data["url_benchmark"]["models"]

    assert len(models) == 3

    selected = next(

        model for model in models

        if model["model_name"]
        == "hannousse_random_forest"
    )

    assert selected["samples"] == 1691

    assert selected["tp"] == 746

    assert selected["tn"] == 744

    assert selected["fp"] == 130

    assert selected["fn"] == 71

    email = data["email_benchmark"]

    assert email["matches_active_deployment"] is True

    assert email["current"]["total_emails"] == 74

    assert email["current"]["covered_emails"] == 64

    assert email["current"]["analyzed_urls"] == 79

    assert email["current"]["eligible_urls"] == 0

    assert "no-store" in response.headers.get(
        "Cache-Control", ""
    )


def test_viewer_cannot_access_performance(client_for):

    client = client_for("viewer")

    response = client.get(
        "/api/ml/performance"
    )

    assert response.status_code == 403

    assert "active_model" not in response.json()


def test_anonymous_cannot_access_performance(client_for):

    client = client_for()

    response = client.get(
        "/api/ml/performance"
    )

    assert response.status_code == 401

    assert "active_model" not in response.json()


def test_missing_evaluation_reports(
    client_for,
    monkeypatch,
    tmp_path
):

    monkeypatch.setattr(

        ml_performance,

        "REPORT_DIR",

        tmp_path
    )

    client = client_for("analyst")

    response = client.get(
        "/api/ml/performance"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["warnings"]

    assert data["url_benchmark"]["models"] == []

    assert data["email_benchmark"]["current"] == {}

    assert (
        data["email_benchmark"]
        ["matches_active_deployment"]
        is False
    )
