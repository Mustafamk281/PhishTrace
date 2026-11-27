
import pytest

from app.engine.ml_scope import scope_reasons

from app.engine.url_features import inspect_url

from app.engine.url_classifier import (
    analyze_ml,
    build_hybrid_v2 as build_hybrid
)


@pytest.mark.parametrize("url,expected", [

    (
        "https://python.org/",
        []
    ),

    (
        "https://python.org/downloads/",
        ["non_root_url"]
    ),

    (
        "http://python.org/",
        ["non_https_url"]
    ),

    (
        "https://example.org/",
        ["reserved_domain"]
    ),

    (
        "https://192.0.2.10/",
        ["ip_address_host"]
    )
])
def test_structural_scope(url, expected):

    _, domain, features = inspect_url(url)

    reasons = scope_reasons(
        domain, features
    )

    assert reasons == expected


def test_unsupported_prediction_retained():

    result = analyze_ml(
        "https://example.org/account",
        ""
    )

    assert result["status"] == "ok"

    assert result["analyzed_urls"] == 1

    assert result["eligible_urls"] == 0

    assert result["outside_scope_urls"] == 1

    assert result["max_risk_score"] is not None

    assert (
        result["max_eligible_risk_score"]
        is None
    )

    prediction = result["predictions"][0]

    assert (
        prediction["eligible_for_hybrid"]
        is False
    )

    assert (
        "advisory_only_policy"
        in prediction["scope_reasons"]
    )


def test_raw_warning_cannot_escalate():

    ml = {
        "status": "ok",

        "high_risk_urls": 1,

        "eligible_urls": 0,

        "eligible_high_risk_urls": 0,

        "outside_scope_urls": 1
    }

    result = build_hybrid(
        "clean", ml
    )

    assert result["verdict"] == "clean"

    assert result["raw_ml_warning"] is True

    assert result["eligible_ml_warning"] is False

    assert result["ml_scope_limited"] is True

    assert result["review_required"] is False


def test_applicable_warning_can_escalate():

    ml = {
        "status": "ok",

        "high_risk_urls": 2,

        "eligible_urls": 1,

        "eligible_high_risk_urls": 1,

        "outside_scope_urls": 1
    }

    result = build_hybrid(
        "clean", ml
    )

    assert result["verdict"] == "suspicious"

    assert result["disagreement"] is True

    assert result["review_required"] is True

    assert result["eligible_ml_warning"] is True


def test_unsupported_url_cannot_suppress_rules():

    ml = {
        "status": "ok",

        "high_risk_urls": 0,

        "eligible_urls": 0,

        "eligible_high_risk_urls": 0,

        "outside_scope_urls": 1
    }

    result = build_hybrid(
        "phishing", ml
    )

    assert result["verdict"] == "phishing"

    assert result["review_required"] is True

    assert result["ml_scope_limited"] is True
