
"""Applicability constraints for the PhiUSIIL-trained model."""

import tldextract


SCOPE_VERSION = "phiusiil-structural-v1"

EXAMPLE_DOMAINS = frozenset({
    "example.com",
    "example.org",
    "example.net"
})

RESERVED_SUFFIXES = frozenset({
    "example",
    "test",
    "invalid",
    "localhost",
    "local",
    "internal",
    "onion"
})

_SUFFIX = tldextract.TLDExtract(
    cache_dir=None,
    suffix_list_urls=(),
    fallback_to_snapshot=True,
    include_psl_private_domains=False
)


def scope_reasons(domain, features):
    """Explain why a URL falls outside the supported scope.

    An empty list means the URL meets the conservative
    structural applicability conditions.

    This is not an out-of-distribution detector and
    does not establish that a URL is safe.
    """

    reasons = []

    domain = domain.lower().rstrip(".")

    if features["has_https"] != 1:
        reasons.append("non_https_url")

    if features["has_explicit_scheme"] != 1:
        reasons.append("missing_explicit_scheme")

    if (
        features["path_length"] != 1
        or features["query_length"] != 0
        or features["fragment_length"] != 0
    ):
        reasons.append("non_root_url")

    if features["is_ip_address"] == 1:

        reasons.append("ip_address_host")

    else:

        suffix = domain.rsplit(".", 1)[-1]

        if (
            domain in EXAMPLE_DOMAINS
            or suffix in RESERVED_SUFFIXES
        ):

            reasons.append("reserved_domain")

        else:

            extracted = _SUFFIX(domain)

            if not extracted.domain or not extracted.suffix:
                reasons.append("unknown_public_suffix")

    return reasons
