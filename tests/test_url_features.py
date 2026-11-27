
import math
import socket

import pytest

from app.engine.url_features import (
    FEATURE_NAMES,
    extract_features,
    inspect_url,
)


def test_feature_vector_shape():
    vector = extract_features(
        "https://www.example.com/login"
    )

    assert len(vector) == len(FEATURE_NAMES)
    assert len(vector) == 32
    assert all(math.isfinite(v) for v in vector)


def test_domain_grouping():
    _, first, _ = inspect_url(
        "https://login.example.co.uk/account"
    )

    _, second, _ = inspect_url(
        "https://mail.example.co.uk/"
    )

    assert first == second == "example.co.uk"


def test_ip_address_detection():
    _, group, features = inspect_url(
        "http://192.0.2.10/login"
    )

    assert group == "192.0.2.10"
    assert features["is_ip_address"] == 1
    assert features["has_https"] == 0


def test_userinfo_detection():
    _, group, features = inspect_url(
        "https://trusted.example@other.example/"
    )

    assert group == "other.example"
    assert features["has_userinfo"] == 1


def test_normalization():
    first, _, _ = inspect_url(
        "HTTPS://EXAMPLE.COM"
    )

    second, _, _ = inspect_url(
        "https://example.com/"
    )

    assert first == second


def test_percent_encoded_features():
    _, _, features = inspect_url(
        "https://example.com/%6Cogin"
    )

    assert features["percent_encoded_count"] == 1
    assert features["suspicious_keyword_count"] >= 1


def test_long_url_not_truncated():
    url = (
        "https://example.com/"
        + "a" * 6000
    )

    _, _, features = inspect_url(url)

    assert features["url_length"] == len(url)


@pytest.mark.parametrize("url", [
    "",
    "javascript:alert(1)",
    "mailto:user@example.com",
    "https://",
    "https://example.com:99999/",
    "https://example.com/a b",
    "https://example.com/" + "a" * 9000,
])
def test_invalid_urls(url):
    with pytest.raises(ValueError):
        inspect_url(url)


def test_offline_feature_extraction(monkeypatch):
    attempts = []

    def blocked(*args, **kwargs):
        attempts.append(True)
        raise AssertionError(
            "Unexpected network access"
        )

    monkeypatch.setattr(
        socket, "create_connection", blocked
    )

    monkeypatch.setattr(
        socket.socket, "connect", blocked
    )

    monkeypatch.setattr(
        socket.socket, "connect_ex", blocked
    )

    monkeypatch.setattr(
        socket, "getaddrinfo", blocked
    )

    result = extract_features(
        "https://unseen.example.com/verify"
    )

    assert len(result) == 32
    assert not attempts


def test_feature_extraction_deterministic():
    url = "https://example.com/account?id=123"

    assert (
        extract_features(url)
        == extract_features(url)
    )
