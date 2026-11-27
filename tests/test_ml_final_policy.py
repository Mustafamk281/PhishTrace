"""Regression tests for final ML deployment and Hybrid V3."""

import shutil

import pytest

from conftest import upload

from app.engine import deployed_model

from app.engine.url_classifier import (
    analyze_ml,
    build_hybrid,
    load_model
)


@pytest.mark.parametrize(
    "rule",
    ["clean", "suspicious", "phishing"]
)
@pytest.mark.parametrize("warning", [False, True])
def test_rule_verdict_preserved(rule, warning):

    ml = {
        "status": "ok",
        "analyzed_urls": 1,
        "high_risk_urls": int(warning),
        "eligible_urls": 0,
        "eligible_high_risk_urls": 0,
        "outside_scope_urls": 1
    }

    result = build_hybrid(rule, ml)

    assert result["policy_version"] == "3.0.0"

    assert result["verdict"] == rule

    assert result["raw_ml_warning"] == warning

    assert result["eligible_ml_warning"] is False

    assert result["review_required"] == (
        rule != "clean"
    )

    expected_difference = (
        (rule == "clean" and warning)
        or
        (rule != "clean" and not warning)
    )

    assert result["disagreement"] == expected_difference


@pytest.mark.parametrize(
    "status,review",
    [
        ("not_applicable", False),
        ("partial", True),
        ("unavailable", True)
    ]
)
def test_abstention_and_failure_handling(status, review):

    result = build_hybrid(
        "clean",
        {
            "status": status,
            "analyzed_urls": 0,
            "high_risk_urls": 0
        }
    )

    assert result["verdict"] == "clean"

    assert result["review_required"] == review

    assert result["raw_ml_warning"] is False

    assert result["disagreement"] is False


def test_candidate_deployment():

    model, metadata = load_model()

    assert model.n_features_in_ == 32

    assert list(model.classes_) == [0, 1]

    assert metadata["model_name"] == (
        "hannousse_random_forest"
    )

    assert metadata["threshold"] == pytest.approx(
        0.43004552194970375
    )

    result = analyze_ml(
        "https://example.org/account",
        ""
    )

    assert result["status"] == "ok"

    assert result["analyzed_urls"] == 1

    assert result["eligible_urls"] == 0

    assert result["outside_scope_urls"] == 1

    assert result["max_eligible_risk_score"] is None

    assert 0 <= result["max_risk_score"] <= 1

    prediction = result["predictions"][0]

    assert prediction["eligible_for_hybrid"] is False

    assert "advisory_only_policy" in (
        prediction["scope_reasons"]
    )

    assert prediction["explanation"] is not None

    assert (
        prediction["explanation"]["consistency_error"]
        <= 1e-6
    )


def test_candidate_artifact_corruption(
    tmp_path,
    monkeypatch
):

    name = deployed_model.MODEL_NAME

    metadata_name = f"{name}_metadata.json"

    shutil.copy2(
        deployed_model.CANDIDATE_DIR / metadata_name,
        tmp_path / metadata_name
    )

    (
        tmp_path / f"{name}.joblib"
    ).write_bytes(b"corrupted candidate")

    load_model.cache_clear()

    monkeypatch.setattr(
        deployed_model,
        "CANDIDATE_DIR",
        tmp_path
    )

    try:

        with pytest.raises(
            ValueError,
            match="integrity"
        ):

            load_model()

    finally:

        load_model.cache_clear()


def test_html_report_contains_final_policy(client_for):

    client = client_for("analyst")

    response = upload(
        client,
        "t1_phish_credential.eml"
    )

    assert response.status_code == 201

    case_id = response.json()["case_id"]

    report = client.get(
        f"/api/cases/{case_id}/report?format=html"
    )

    assert report.status_code == 200

    assert "hannousse_random_forest" in report.text

    assert "3.0.0" in report.text

    assert "advisory" in report.text.lower()

    assert (
        "Not eligible for automatic escalation"
        in report.text
    )
