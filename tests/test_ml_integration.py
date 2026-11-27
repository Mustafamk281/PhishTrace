
import copy

import numpy as np
import pytest

from conftest import upload

from app.engine import url_classifier

from app.engine.url_classifier import (
    analyze_ml,
    build_hybrid,
    explain_prediction,
    load_model
)

from app.engine.url_features import (
    extract_features,
    FEATURE_NAMES
)


def test_model_loads_successfully():

    model, metadata = load_model()

    assert model.n_features_in_ == 32

    assert list(model.classes_) == [0, 1]

    assert metadata["model_name"] == "hannousse_random_forest"

    assert 0 < metadata["threshold"] < 1


def test_prediction_is_deterministic():

    text = "https://example.com/account"

    a = analyze_ml(text, "")

    b = analyze_ml(text, "")

    assert a["status"] == "ok"

    assert b["status"] == "ok"

    assert (
        a["max_risk_score"]
        == b["max_risk_score"]
    )


def test_no_url_abstention():

    result = analyze_ml(
        "Please find the attached document.",
        ""
    )

    assert result["status"] == "not_applicable"

    assert result["analyzed_urls"] == 0

    assert result["max_risk_score"] is None

    assert result["eligible_urls"] == 0

    assert result["max_eligible_risk_score"] is None


def test_duplicate_urls():

    result = analyze_ml(
        "https://example.com/a\n"
        "https://example.com/a\n"
        "HTTPS://EXAMPLE.COM/a",
        ""
    )

    assert result["status"] == "ok"

    assert result["analyzed_urls"] == 1

    assert result["outside_scope_urls"] == 1


def test_prediction_explanation_consistency():

    model, _ = load_model()

    vector = np.asarray(

        extract_features(
            "https://example.com/verify?id=123"
        ),

        dtype=np.float32
    )

    score = float(

        model.predict_proba(
            vector.reshape(1, -1)
        )[0, 1]
    )

    explanation = explain_prediction(
        model,
        vector,
        score
    )

    reconstructed = (

        explanation["baseline_score"]

        + sum(
            f["contribution"]
            for f in explanation["top_features"]
        )

        + explanation["remaining_contribution"]
    )

    assert reconstructed == pytest.approx(
        score,
        abs=1e-6
    )

    assert all(

        f["feature"] in FEATURE_NAMES

        for f in explanation["top_features"]
    )


def test_long_url_inference():

    url = (
        "https://example.com/"
        + "a" * 6000
    )

    result = analyze_ml(url, "")

    assert result["status"] == "ok"

    assert result["analyzed_urls"] == 1

    assert result["outside_scope_urls"] == 1


def test_url_limit_reported():

    result = analyze_ml(

        "https://example.com/a "
        "https://example.com/b",

        "",

        max_urls=1
    )

    assert result["limit_reached"] is True

    assert result["status"] == "partial"

    assert result["analyzed_urls"] == 1

    hybrid = build_hybrid("clean", result)

    assert hybrid["review_required"] is True


def test_model_unavailable_fallback(monkeypatch):

    def unavailable():

        raise FileNotFoundError(
            "Test model missing"
        )

    monkeypatch.setattr(
        url_classifier,
        "load_model",
        unavailable
    )

    result = analyze_ml(
        "https://example.com/login",
        ""
    )

    assert result["status"] == "unavailable"

    assert result["eligible_urls"] == 0

    assert result["eligible_high_risk_urls"] == 0

    assert result["max_eligible_risk_score"] is None

    hybrid = build_hybrid(
        "clean",
        result
    )

    assert hybrid["review_required"] is True


def test_model_checksum_rejects_corruption(
    tmp_path,
    monkeypatch
):

    import json

    load_model = url_classifier.load_original_model

    metadata = json.loads(

        (
            url_classifier.MODEL_DIR
            / "model_metadata.json"
        ).read_text(
            encoding="utf-8"
        )
    )

    (
        tmp_path / "model_metadata.json"
    ).write_text(

        json.dumps(metadata),

        encoding="utf-8"
    )

    (
        tmp_path / "random_forest.joblib"
    ).write_bytes(
        b"corrupted artifact"
    )

    load_model.cache_clear()

    monkeypatch.setattr(
        url_classifier,
        "MODEL_DIR",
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


@pytest.mark.parametrize(
    "rule,high,status,expected,review",
    [

        (
            "clean",
            1,
            "ok",
            "suspicious",
            True
        ),

        (
            "phishing",
            0,
            "ok",
            "phishing",
            True
        ),

        (
            "suspicious",
            0,
            "ok",
            "suspicious",
            True
        ),

        (
            "clean",
            0,
            "ok",
            "clean",
            False
        ),

        (
            "clean",
            0,
            "not_applicable",
            "clean",
            False
        ),

        (
            "clean",
            0,
            "partial",
            "clean",
            True
        )
    ]
)
def test_hybrid_policy(
    rule,
    high,
    status,
    expected,
    review
):

    ml = {

        "status": status,

        "high_risk_urls": high,

        "eligible_urls": (
            1 if status == "ok" else 0
        ),

        "eligible_high_risk_urls": high,

        "outside_scope_urls": 0
    }

    result = url_classifier.build_hybrid_v2(
        rule,
        ml
    )

    assert result["verdict"] == expected

    assert result["review_required"] == review

    assert result["policy_version"] == "2.0.0"


def test_ml_persisted_in_case(client_for):

    client = client_for("analyst")

    response = upload(
        client,
        "t1_phish_credential.eml"
    )

    assert response.status_code == 201

    case_id = response.json()["case_id"]

    detail = client.get(
        f"/api/cases/{case_id}"
    )

    assert detail.status_code == 200

    result = detail.json()["analysis"]["result"]

    assert "ml" in result

    assert "hybrid" in result

    assert result["ml"]["status"] == "ok"

    assert "eligible_urls" in result["ml"]

    assert "outside_scope_urls" in result["ml"]

    assert "scope_version" in result["ml"]

    assert result["hybrid"]["policy_version"] == "3.0.0"

    assert (

        result["ml"]["eligible_urls"]

        + result["ml"]["outside_scope_urls"]

        == result["ml"]["analyzed_urls"]
    )

    assert all(

        "eligible_for_hybrid" in prediction

        and "scope_reasons" in prediction

        for prediction in result["ml"]["predictions"]
    )

    assert result["hybrid"]["verdict"] == "phishing"


def test_ml_report_export(client_for):

    client = client_for("analyst")

    response = upload(
        client,
        "t1_phish_credential.eml"
    )

    assert response.status_code == 201

    case_id = response.json()["case_id"]

    exported = client.get(
        f"/api/cases/{case_id}/report?format=json"
    )

    assert exported.status_code == 200

    report = exported.json()

    assert "machine_learning" in report

    assert "hybrid_assessment" in report

    assert "report_sha256" in report

    assert (
        report["machine_learning"]["status"]
        == "ok"
    )

    assert (
        report["hybrid_assessment"]["policy_version"]
        == "3.0.0"
    )

    assert (
        "eligible_urls"
        in report["machine_learning"]
    )

    from app.engine.report import verify_report

    assert verify_report(report)

    # Modify ML threshold.

    tampered_ml = copy.deepcopy(report)

    original_threshold = (
        tampered_ml["machine_learning"]["threshold"]
    )

    tampered_ml["machine_learning"]["threshold"] = (
        original_threshold / 2
    )

    assert not verify_report(tampered_ml)

    # Modify hybrid verdict.

    tampered_hybrid = copy.deepcopy(report)

    original_verdict = (
        tampered_hybrid["hybrid_assessment"]["verdict"]
    )

    tampered_hybrid["hybrid_assessment"]["verdict"] = (

        "clean"

        if original_verdict != "clean"

        else "phishing"
    )

    assert not verify_report(tampered_hybrid)

    # Modify authentication trust metadata.

    tampered_auth = copy.deepcopy(report)

    tampered_auth["authentication"][
        "live_verification_performed"
    ] = True

    assert not verify_report(tampered_auth)

    # Modify the applicability information.

    tampered_scope = copy.deepcopy(report)

    tampered_scope["machine_learning"][
        "eligible_urls"
    ] += 1

    assert not verify_report(tampered_scope)

    # Modify a URL's eligibility flag.

    tampered_prediction = copy.deepcopy(report)

    prediction = (
        tampered_prediction["machine_learning"]
        ["predictions"][0]
    )

    prediction["eligible_for_hybrid"] = (
        not prediction["eligible_for_hybrid"]
    )

    assert not verify_report(tampered_prediction)

    # The untouched report must still verify.

    assert verify_report(report)


def test_ml_excludes_raw_url_tokens():

    result = analyze_ml(
        "https://example.com/login?token=private123",
        ""
    )

    assert result["status"] == "ok"

    assert "private123" not in str(result)
