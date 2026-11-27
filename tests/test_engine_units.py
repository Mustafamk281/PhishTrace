"""Unit tests for the independently testable security-engine functions."""
from email import policy
from email.parser import BytesParser

import pytest

from app.engine.auth_results import parse_authentication_results
from app.engine.domains import has_mixed_script, is_ip, lookalike_of, registrable_domain
from app.engine.pipeline import score
from app.engine.findings import finding
from app.engine.rules import default_config, validate_config
from app.engine.timeline import build_timeline, parse_received
from app.redact import defang_url, mask_email, redact_note

PROTECTED = ["securebank.example", "paypal.com"]


@pytest.mark.parametrize("host,expected", [
    ("secur3bank.example", True), ("securebank-login.example", True), ("paypa1.com", True),
    ("xn--scurbnk-6fg4bd.example", True), ("login.securebank.example.evil.example", True),
    ("securebank.example", False), ("www.securebank.example", False), ("unrelated.example", False),
])
def test_lookalike_detection(host, expected):
    assert (lookalike_of(host, PROTECTED) is not None) == expected


def test_registrable_domain_and_ip():
    assert registrable_domain("a.b.nu.edu.pk") == "nu.edu.pk"
    assert registrable_domain("mail.securebank.example") == "securebank.example"
    assert is_ip("203.0.113.5") and is_ip("3405803826") and is_ip("0xCB007105") and not is_ip("example.com")


def test_mixed_script():
    assert has_mixed_script("Sеcurebank")       # Cyrillic е
    assert not has_mixed_script("Securebank")


def test_authentication_results_parsing():
    r = parse_authentication_results("mx.example; spf=pass smtp.mailfrom=a.example; dkim=fail header.d=a.example; "
                                     "dmarc=fail header.from=a.example")
    assert r["authserv_id"] == "mx.example"
    assert (r["spf"]["result"], r["dkim"]["result"], r["dmarc"]["result"]) == ("pass", "fail", "fail")
    assert r["dkim"]["header.d"] == "a.example"


def test_received_parsing():
    hop = parse_received("from mail.a.example (mail.a.example [198.51.100.7]) by mx.b.example with ESMTPS id 1; "
                         "Tue, 20 Oct 2026 09:15:00 +0000")
    assert hop["from_host"] == "mail.a.example" and hop["by_host"] == "mx.b.example"
    assert hop["ip"] == "198.51.100.7" and hop["ip_kind"] == "documentation" and hop["protocol"] == "ESMTPS"


def test_clock_anomaly_detected():
    raw = (b"Received: from b by c; Tue, 20 Oct 2026 08:00:00 +0000\r\n"
           b"Received: from a by b; Tue, 20 Oct 2026 09:00:00 +0000\r\n"
           b"From: x@a.example\r\nDate: Tue, 20 Oct 2026 08:59:00 +0000\r\n\r\nbody")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    _, findings = build_timeline(msg, default_config())
    assert "TL-CLOCK-ANOMALY" in {f["rule_id"] for f in findings}


def test_scoring_counts_each_rule_once_and_caps():
    cfg = default_config()
    fs = [finding("URL-IP-HOST", "x", "a")]
    assert score(fs, cfg)["score"] == 20
    many = [finding(r, "x") for r in ("AUTH-DMARC-FAIL", "HDR-LOOKALIKE-SENDER", "URL-TEXT-HREF-MISMATCH", "ATT-DOUBLE-EXT")]
    s = score(many, cfg)
    assert s["score"] == 100 and s["verdict"] == "phishing" and s["severity"] == "high"


def test_clean_verdict_never_shows_high_severity():
    s = score([finding("URL-IP-HOST", "x")], {**default_config(), "thresholds": {"suspicious": 30, "phishing": 60}})
    assert s["verdict"] == "clean" and s["severity"] != "high"


def test_default_config_valid():
    assert validate_config(default_config()) == []


def test_redaction_helpers():
    assert mask_email("contact ali.khan@unimail.example now") == "contact a***@unimail.example now"
    assert defang_url("https://evil.example/x") == "hxxps://evil[.]example/x"
    body, n = redact_note("api_key=abc123 and CNIC 35202-1234567-1")
    assert "abc123" not in body and "35202" not in body and n == 2


def test_injected_authentication_results_header_is_not_trusted():
    """Threat T13: a sender adds its own 'spf=pass' header; only the top-most (receiver-added) one counts."""
    from app.engine.auth_results import analyze_authentication
    raw = (b"Authentication-Results: mx1.unimail.example; spf=fail smtp.mailfrom=evil.example; dkim=none; dmarc=fail\r\n"
           b"Authentication-Results: mx1.unimail.example; spf=pass; dkim=pass; dmarc=pass\r\n"
           b"From: x@evil.example\r\nDate: Tue, 20 Oct 2026 09:15:00 +0000\r\n\r\nbody")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    stage, findings = analyze_authentication(msg, default_config())
    assert (stage["spf"], stage["dmarc"]) == ("fail", "fail")
    assert len(stage["untrusted_authentication_results"]) == 1
    assert {"AUTH-SPF-FAIL", "AUTH-DMARC-FAIL"} <= {f["rule_id"] for f in findings}
