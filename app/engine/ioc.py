"""Extract observed indicators from stored analysis; no network access."""

import ipaddress
import re


IOC_VERSION = "1.0.0"

HEX64 = re.compile(r"[0-9a-f]{64}")

LABEL = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
)


def normalize_host(value):

    if (
        not isinstance(value, str)
        or not value
        or len(value) > 253
    ):
        return None

    value = value.strip().rstrip(".").lower()

    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]

    if "%" in value:
        return None

    try:

        return "ip", ipaddress.ip_address(value).compressed

    except ValueError:

        pass

    try:

        value = value.encode("idna").decode("ascii").lower()

    except UnicodeError:

        return None

    labels = value.split(".")

    if (
        len(value) > 253
        or len(labels) < 2
        or not all(LABEL.fullmatch(x) for x in labels)
        or labels[-1].isdigit()
    ):
        return None

    return "domain", value


def extract_indicators(case, result):

    found = {}

    def add(kind, value, source):

        found.setdefault(
            (kind, value),
            set()
        ).add(source)

    def add_hash(kind, value, source):

        if (
            isinstance(value, str)
            and HEX64.fullmatch(value.lower())
        ):

            add(
                kind,
                value.lower(),
                source
            )

    def add_host(value, source, group=False):

        normalized = normalize_host(value)

        if normalized:

            kind, value = normalized

            if group and kind == "domain":

                kind = "url_domain_group"

            add(
                kind,
                value,
                source
            )

    add_hash(
        "evidence_sha256",
        case.get("evidence_sha256"),
        "email_evidence"
    )

    add_hash(
        "message_id_sha256",
        case.get("message_id_hash"),
        "recorded_message_id"
    )

    stages = result.get("stages", {})

    auth = stages.get("authentication", {})

    add_host(
        auth.get("from_domain"),
        "recorded_sender"
    )

    timeline = stages.get("timeline", {})

    origin = normalize_host(
        timeline.get("origin_ip")
    )

    if origin and origin[0] == "ip":

        add(
            "ip",
            origin[1],
            "recorded_origin_ip"
        )

    for link in stages.get(
        "urls", {}
    ).get("links", []):

        if link.get("scheme") in (
            "http",
            "https",
            ""
        ):

            add_host(
                link.get("host"),
                "extracted_web_link"
            )

    for item in stages.get(
        "attachments", {}
    ).get("items", []):

        add_hash(
            "attachment_sha256",
            item.get("sha256"),
            "attachment"
        )

    for prediction in result.get(
        "ml", {}
    ).get("predictions", []):

        add_hash(
            "url_sha256",
            prediction.get("url_sha256"),
            "normalized_url"
        )

        domain = prediction.get("domain")

        if isinstance(domain, str):

            add_host(
                domain.replace("[.]", "."),
                "ml_url_domain_group",
                group=True
            )

    return [

        {
            "type": kind,

            "value": defang(kind, value),

            "sources": sorted(sources)
        }

        for (kind, value), sources
        in sorted(found.items())
    ]


def defang(kind, value):

    if kind in (
        "domain",
        "url_domain_group",
        "ip"
    ):

        return (
            value
            .replace(".", "[.]")
            .replace(":", "[:]")
        )

    return value


def shared_indicators(first, second):

    right = {

        (row["type"], row["value"])

        for row in second
    }

    return [

        {
            "type": row["type"],
            "value": row["value"]
        }

        for row in first

        if (row["type"], row["value"]) in right
    ]