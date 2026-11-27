"""Default ruleset (version 1). Administrators can change weights, enable/disable rules,
thresholds and lists through the admin console; every change creates a new ruleset version."""
from __future__ import annotations

import copy

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}

RULE_CATALOGUE: dict[str, dict] = {
    # rule_id: name, stage, severity, default weight, recommended action
    "AUTH-SPF-FAIL": ("SPF check failed", "authentication", "high", 20),
    "AUTH-SPF-SOFTFAIL": ("SPF softfail / neutral", "authentication", "medium", 10),
    "AUTH-DKIM-FAIL": ("DKIM signature failed", "authentication", "high", 20),
    "AUTH-DKIM-NONE": ("No DKIM signature", "authentication", "low", 5),
    "AUTH-DMARC-FAIL": ("DMARC policy failed", "authentication", "high", 25),
    "AUTH-MISSING": ("No authentication results recorded", "authentication", "medium", 10),
    "HDR-REPLYTO-MISMATCH": ("Reply-To differs from sender domain", "authentication", "medium", 15),
    "HDR-RETURNPATH-MISMATCH": ("Return-Path differs from sender domain", "authentication", "medium", 10),
    "HDR-DISPLAYNAME-SPOOF": ("Display name impersonates another identity", "authentication", "high", 20),
    "HDR-LOOKALIKE-SENDER": ("Sender domain imitates a protected domain", "authentication", "high", 30),
    "HDR-MIXED-SCRIPT": ("Mixed-script (homoglyph) characters in sender", "authentication", "high", 20),
    "HDR-MALFORMED": ("Malformed headers or MIME structure", "upload", "medium", 10),
    "HDR-DATE-INVALID": ("Date header missing or invalid", "timeline", "low", 5),
    "HDR-MSGID-DUPLICATE": ("Message-ID seen in another case", "upload", "low", 5),
    "HDR-ENCODED": ("Encoded (RFC 2047) headers present", "upload", "info", 0),
    "TL-NO-RECEIVED": ("No Received headers (no routing trail)", "timeline", "medium", 10),
    "TL-CLOCK-ANOMALY": ("Routing timestamps out of order", "timeline", "medium", 10),
    "TL-LONG-DELAY": ("Unusually long delay between hops", "timeline", "low", 5),
    "URL-TEXT-HREF-MISMATCH": ("Link text points to a different domain", "url_features", "high", 30),
    "URL-IP-HOST": ("Link uses a raw IP address", "url_features", "high", 20),
    "URL-PUNYCODE": ("Link uses punycode (internationalised) host", "url_features", "medium", 15),
    "URL-LOOKALIKE": ("Link host imitates a protected brand", "url_features", "high", 30),
    "URL-SHORTENER": ("Link uses a URL shortener", "url_features", "medium", 10),
    "URL-AT-SIGN": ("Link hides real host behind '@'", "url_features", "high", 20),
    "URL-MANY-SUBDOMAINS": ("Link has excessive subdomains", "url_features", "medium", 10),
    "URL-NO-HTTPS": ("Link does not use HTTPS", "url_features", "low", 5),
    "URL-SUSPICIOUS-TLD": ("Link uses a high-abuse top-level domain", "url_features", "low", 5),
    "ATT-DOUBLE-EXT": ("Attachment uses a double extension", "attachments", "high", 30),
    "ATT-RISKY-EXT": ("Executable or script attachment", "attachments", "high", 25),
    "ATT-MACRO": ("Macro-enabled Office attachment", "attachments", "high", 20),
    "ATT-TYPE-MISMATCH": ("Attachment content does not match its extension", "attachments", "medium", 15),
    "ATT-HTML": ("HTML attachment (possible credential page)", "attachments", "medium", 10),
    "CNT-URGENCY": ("Urgency / credential-lure wording", "content", "low", 5),
}

DEFAULT_CONFIG: dict = {
    "thresholds": {"suspicious": 30, "phishing": 60},
    "rules": {rid: {"enabled": True, "weight": spec[3]} for rid, spec in RULE_CATALOGUE.items()},
    "protected_domains": ["securebank.example", "unimail.example", "paypal.com", "microsoft.com",
                          "google.com", "apple.com", "amazon.com"],
    "url_shorteners": ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
                       "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc"],
    "suspicious_tlds": ["zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "work"],
    "urgency_phrases": ["verify your account", "account will be suspended", "urgent action required",
                        "confirm your password", "within 24 hours", "unusual sign-in activity",
                        "update your payment", "your account has been locked"],
    "max_subdomains": 4,
    "max_hop_delay_seconds": 3600,
    "clock_skew_tolerance_seconds": 120,
}

RECOMMENDED_ACTIONS = {
    "clean": "No strong indicators detected. This does not guarantee legitimacy; use analyst judgment before release.",
    "suspicious": "Hold the message, warn the recipient not to click links or open attachments, "
                  "and have an analyst review the listed indicators.",
    "phishing": "Quarantine the message, block the sender domain and linked hosts, search mailboxes "
                "for the same evidence hash / Message-ID, and notify affected recipients.",
}


def default_config() -> dict:
    return copy.deepcopy(DEFAULT_CONFIG)



def validate_config(cfg: dict) -> list[str]:

    problems: list[str] = []

    unknown = set(cfg) - set(DEFAULT_CONFIG)

    if unknown:
        problems.append(
            "unknown configuration fields: "
            + ", ".join(sorted(unknown))
        )

    th = cfg.get("thresholds")

    if not isinstance(th, dict):
        problems.append("thresholds must be an object")
        th = {}

    if set(th) - {"suspicious", "phishing"}:
        problems.append("unknown threshold fields")

    s = th.get("suspicious")
    p = th.get("phishing")

    if not (
        type(s) is int
        and type(p) is int
        and 1 <= s < p <= 100
    ):
        problems.append(
            "thresholds must be integers with "
            "1 <= suspicious < phishing <= 100"
        )

    rules = cfg.get("rules")

    if not isinstance(rules, dict):
        problems.append("rules must be an object")
        rules = {}

    if set(RULE_CATALOGUE) - set(rules):
        problems.append("required rules are missing")

    for rid, r in rules.items():

        if rid not in RULE_CATALOGUE:
            problems.append(f"unknown rule {rid}")
            continue

        if not isinstance(r, dict):
            problems.append(
                f"{rid}: rule must be an object"
            )
            continue

        if set(r) - {"weight", "enabled"}:
            problems.append(
                f"{rid}: unknown rule fields"
            )

        w = r.get("weight")

        if type(w) is not int or not 0 <= w <= 100:
            problems.append(
                f"{rid}: weight must be an integer 0-100"
            )

        if not isinstance(r.get("enabled"), bool):
            problems.append(
                f"{rid}: enabled must be true/false"
            )

    list_fields = (
        "protected_domains",
        "url_shorteners",
        "suspicious_tlds",
        "urgency_phrases"
    )

    for key in list_fields:

        val = cfg.get(key)

        if (
            not isinstance(val, list)
            or not all(
                isinstance(x, str)
                and 0 < len(x) <= 100
                for x in val
            )
            or len(val) > 200
        ):
            problems.append(
                f"{key} must be a list of "
                "up to 200 short strings"
            )

    numeric_fields = (
        ("max_subdomains", 1, 20),
        ("max_hop_delay_seconds", 60, 604800),
        ("clock_skew_tolerance_seconds", 0, 86400)
    )

    for key, lo, hi in numeric_fields:

        v = cfg.get(key)

        if type(v) is not int or not lo <= v <= hi:
            problems.append(
                f"{key} must be an integer {lo}-{hi}"
            )

    return problems



def merge_config(base: dict, changes: dict) -> dict:
    """Apply a partial update from the admin console onto the current config."""
    cfg = copy.deepcopy(base)
    for key, value in changes.items():
        if key == "rules" and isinstance(value, dict):
            for rid, r in value.items():
                if isinstance(r, dict):
                    cfg["rules"].setdefault(rid, {}).update(r)
                else:
                    cfg["rules"][rid] = r
        elif key == "thresholds" and isinstance(value, dict):
            cfg["thresholds"].update(value)
        else:
            cfg[key] = value
    return cfg
