"""Authorized read-only IOC export and bounded case correlation."""

import json

from .engine.ioc import (
    IOC_VERSION,
    extract_indicators,
    shared_indicators
)

from .errors import NotFound

from .repository import utcnow


SCAN_LIMIT = 500

MATCH_LIMIT = 25

SHARED_LIMIT = 20


SELECT = """
    SELECT c.id, c.created_at,
           c.evidence_sha256,
           c.message_id_hash,
           a.id AS analysis_id,
           a.verdict,
           a.result_json
    FROM cases c
    JOIN analyses a
        ON a.id = c.latest_analysis_id
        AND a.case_id = c.id
"""


def get_case_iocs(
    svc,
    user,
    case_id,
    ip,
    download=False
):

    action = (
        "ioc.export"
        if download
        else "ioc.read"
    )

    svc.authorize(

        user,

        ("admin", "analyst"),

        action=action,

        ip=ip,

        target_type="case",

        target_id=case_id
    )

    matches = []

    scanned = 0

    scan_truncated = False

    # Read the target and comparison cases from
    # a single consistent SQLite snapshot.

    with svc.repo.conn() as conn:

        conn.execute("BEGIN")

        row = conn.execute(

            SELECT + " WHERE c.id = ?",

            (case_id,)

        ).fetchone()

        if row is None:

            raise NotFound("Case not found.")

        target = dict(row)

        result = json.loads(
            target["result_json"]
        )

        indicators = extract_indicators(
            target,
            result
        )

        candidates = conn.execute(

            SELECT
            + " WHERE c.id <> ?"
            + " ORDER BY c.created_at DESC, c.id DESC"
            + " LIMIT ?",

            (
                case_id,
                SCAN_LIMIT + 1
            )
        )

        for row in candidates:

            if scanned >= SCAN_LIMIT:

                scan_truncated = True

                break

            scanned += 1

            candidate = dict(row)

            other = extract_indicators(

                candidate,

                json.loads(
                    candidate["result_json"]
                )
            )

            shared = shared_indicators(
                indicators,
                other
            )

            if shared:

                matches.append({

                    "case_id":
                        candidate["id"],

                    "analysis_id":
                        candidate["analysis_id"],

                    "created_at":
                        candidate["created_at"],

                    "rule_verdict":
                        candidate["verdict"],

                    "shared_count":
                        len(shared),

                    "shared_indicators":
                        shared[:SHARED_LIMIT]
                })

        conn.execute("COMMIT")

    matches.sort(

        key=lambda item: item["shared_count"],

        reverse=True
    )

    output = {

        "ioc_version": IOC_VERSION,

        "case_id": case_id,

        "analysis_id": target["analysis_id"],

        "generated_at": utcnow(),

        "indicator_count": len(indicators),

        "indicators": indicators,

        "correlation": {

            "cases_scanned": scanned,

            "scan_limit": SCAN_LIMIT,

            "scan_truncated": scan_truncated,

            "matched_cases": len(matches),

            "returned_cases": min(
                len(matches),
                MATCH_LIMIT
            ),

            "shared_indicator_limit":
                SHARED_LIMIT,

            "related_cases":
                matches[:MATCH_LIMIT]
        },

        "limitations": [

            "Observed indicators are not confirmed "
            "malicious indicators.",

            "Sender and origin IP are unverified "
            "recorded header claims.",

            "Exact typed values are matched against "
            "latest stored analyses only.",

            "A shared domain, IP, URL or hash is not "
            "proof of a common attacker.",

            "URL domain groups may include visible "
            "text, not just destinations.",

            "Extraction is limited to stored results "
            "and their original analysis limits.",

            "URL hashes require stored ML predictions; "
            "older analyses may lack them.",

            "Hashes are correlation identifiers, not "
            "anonymization or proof of attribution."
        ]
    }

    svc.audit(

        action,

        "success",

        user,

        target_type="case",

        target_id=case_id,

        ip=ip,

        details={

            "indicator_count": len(indicators),

            "cases_scanned": scanned,

            "matched_cases": len(matches)
        }
    )

    return output