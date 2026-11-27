
"""Offline lexical URL features shared by training and inference."""

from collections import Counter
import ipaddress
import math
import re
from urllib.parse import urlsplit, urlunsplit, unquote

import idna
import tldextract


FEATURE_VERSION = "1.0.0"
MAX_URL_LENGTH = 8192

FEATURE_NAMES = (
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "fragment_length",
    "hostname_labels",
    "subdomain_count",
    "tld_length",
    "hostname_hyphens",
    "hostname_digit_ratio",
    "url_digit_ratio",
    "url_letter_ratio",
    "url_special_ratio",
    "dot_count",
    "hyphen_count",
    "slash_count",
    "query_parameter_count",
    "equals_count",
    "ampersand_count",
    "percent_encoded_count",
    "has_https",
    "has_explicit_scheme",
    "is_ip_address",
    "has_userinfo",
    "has_explicit_port",
    "has_punycode",
    "is_shortener",
    "has_suspicious_tld",
    "suspicious_keyword_count",
    "path_depth",
    "url_entropy",
    "hostname_entropy",
)

SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl",
    "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "tiny.cc"
})

SUSPICIOUS_TLDS = frozenset({
    "zip", "mov", "xyz", "top", "click",
    "country", "gq", "tk", "ml", "work"
})

KEYWORDS = (
    "login", "signin", "verify", "verification",
    "password", "account", "secure", "update",
    "confirm", "wallet", "payment", "recover",
    "credential", "authenticate", "suspended",
    "banking", "unlock"
)

PERCENT_PATTERN = re.compile(r"%[0-9a-fA-F]{2}")

# Use the bundled Public Suffix List.
# No downloading, DNS queries or network requests.
_SUFFIX = tldextract.TLDExtract(
    cache_dir=None,
    suffix_list_urls=(),
    fallback_to_snapshot=True,
    include_psl_private_domains=False,
)


def entropy(text):
    if not text:
        return 0.0

    length = len(text)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in Counter(text).values()
    )


def ratio(count, length):
    return count / max(length, 1)


def normalize_host(host):
    host = host.rstrip(".").lower()

    if not host:
        raise ValueError("Missing hostname")

    try:
        return str(ipaddress.ip_address(host)), True
    except ValueError:
        pass

    try:
        if host.isdecimal():
            number = int(host)

            if 0 <= number < 2**32:
                return str(ipaddress.IPv4Address(number)), True

        if host.startswith("0x"):
            number = int(host, 16)

            if 0 <= number < 2**32:
                return str(ipaddress.IPv4Address(number)), True

    except ValueError:
        pass

    host = idna.encode(
        host,
        uts46=True,
        std3_rules=True
    ).decode("ascii")

    if len(host) > 253:
        raise ValueError("Hostname too long")

    return host, False


def domain_parts(host, is_ip):
    if is_ip:
        return host, 0, ""

    extracted = _SUFFIX(host)

    if extracted.domain and extracted.suffix:
        group = (
            extracted.domain + "." + extracted.suffix
        )

        subdomains = (
            len(extracted.subdomain.split("."))
            if extracted.subdomain else 0
        )

        return group, subdomains, extracted.suffix

    # Reserved or unknown suffixes, including test domains.
    labels = host.split(".")

    group = ".".join(labels[-2:])

    subdomains = max(0, len(labels) - 2)

    suffix = labels[-1] if len(labels) > 1 else ""

    return group, subdomains, suffix


def inspect_url(url):
    """Return normalized URL, domain group and ordered features.

    Raises ValueError for unsupported or malformed URLs.
    Does not contact any remote system.
    """

    if not isinstance(url, str):
        raise ValueError("URL must be a string")

    raw = url.strip()

    if not raw or len(raw) > MAX_URL_LENGTH:
        raise ValueError("Invalid URL length")

    if any(
        c.isspace() or ord(c) < 32 or ord(c) == 127
        for c in raw
    ):
        raise ValueError("Whitespace or control character")

    if "\\" in raw:
        raise ValueError("Ambiguous URL separator")

    bare = raw.lower().startswith("www.")

    parts = urlsplit(
        "http://" + raw if bare else raw
    )

    scheme = parts.scheme.lower()

    if scheme not in ("http", "https"):
        raise ValueError("Unsupported URL scheme")

    if not parts.hostname:
        raise ValueError("Missing hostname")

    port = parts.port

    host, ip_flag = normalize_host(parts.hostname)

    group, subdomains, suffix = domain_parts(
        host, ip_flag
    )

    userinfo = (
        parts.netloc.rsplit("@", 1)[0]
        if "@" in parts.netloc else ""
    )

    formatted_host = (
        f"[{host}]" if ":" in host else host
    )

    netloc = formatted_host

    if port is not None:
        netloc += f":{port}"

    if "@" in parts.netloc:
        netloc = userinfo + "@" + netloc

    path = parts.path or "/"

    canonical = urlunsplit((
        "" if bare else scheme,
        netloc,
        path,
        parts.query,
        parts.fragment
    ))

    if bare:
        canonical = canonical.removeprefix("//")

    if len(canonical) > MAX_URL_LENGTH:
        raise ValueError("Normalized URL too long")

    decoded = unquote(canonical).lower()

    url_length = len(canonical)

    host_length = len(host)

    digit_count = sum(
        c.isdigit() for c in canonical
    )

    letter_count = sum(
        c.isalpha() for c in canonical
    )

    special_count = sum(
        not c.isalnum() for c in canonical
    )

    features = {
        "url_length": url_length,
        "hostname_length": host_length,
        "path_length": len(path),
        "query_length": len(parts.query),
        "fragment_length": len(parts.fragment),

        "hostname_labels":
            0 if ip_flag else len(host.split(".")),

        "subdomain_count": subdomains,
        "tld_length": len(suffix),
        "hostname_hyphens": host.count("-"),

        "hostname_digit_ratio": ratio(
            sum(c.isdigit() for c in host),
            host_length
        ),

        "url_digit_ratio": ratio(
            digit_count, url_length
        ),

        "url_letter_ratio": ratio(
            letter_count, url_length
        ),

        "url_special_ratio": ratio(
            special_count, url_length
        ),

        "dot_count": canonical.count("."),
        "hyphen_count": canonical.count("-"),
        "slash_count": canonical.count("/"),

        "query_parameter_count": sum(
            bool(p) for p in parts.query.split("&")
        ),

        "equals_count": canonical.count("="),
        "ampersand_count": canonical.count("&"),

        "percent_encoded_count": len(
            PERCENT_PATTERN.findall(canonical)
        ),

        "has_https": int(
            not bare and scheme == "https"
        ),

        "has_explicit_scheme": int(not bare),
        "is_ip_address": int(ip_flag),

        "has_userinfo": int(
            "@" in parts.netloc
        ),

        "has_explicit_port": int(
            port is not None
        ),

        "has_punycode": int(
            any(
                label.startswith("xn--")
                for label in host.split(".")
            )
        ),

        "is_shortener": int(
            host in SHORTENERS or group in SHORTENERS
        ),

        "has_suspicious_tld": int(
            suffix.rsplit(".", 1)[-1]
            in SUSPICIOUS_TLDS
        ),

        "suspicious_keyword_count": sum(
            word in decoded for word in KEYWORDS
        ),

        "path_depth": sum(
            bool(p) for p in path.split("/")
        ),

        "url_entropy": entropy(canonical),
        "hostname_entropy": entropy(host),
    }

    ordered = {
        name: float(features[name])
        for name in FEATURE_NAMES
    }

    return canonical, group, ordered


def extract_features(url):
    """Return a feature vector in the model's fixed order."""

    _, _, features = inspect_url(url)

    return [
        features[name] for name in FEATURE_NAMES
    ]
