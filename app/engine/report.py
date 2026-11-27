
"""FR-7: Self-verifying forensic reports in JSON and printable HTML.

Reports apply best-effort privacy reduction.
Flagged web URLs are exported as defanged hosts only.
Recognizable secrets are redacted from exported text.
Raw evidence remains unchanged. Reports are not anonymous.
"""

from __future__ import annotations

import hashlib
import html
import json

from ..config import APP_NAME, ENGINE_VERSION
from ..redact import (
    mask_email,
    report_url,
    redact_report_text,
    REPORT_PRIVACY_VERSION
)


def _clean(value):

    if isinstance(value, str):
        return mask_email(value)

    if isinstance(value, list):
        return [_clean(v) for v in value]

    if isinstance(value, dict):
        return {
            k: _clean(v)
            for k, v in value.items()
        }

    return value


def _privacy_clean(value, key=None):
    """Create a privacy-reduced copy of report values."""

    # Preserve structured integrity identifiers exactly.
    # Free-form text is not covered by this exemption.

    preserved_hex_fields = {
        "sha256": 64,
        "md5": 32,
        "evidence_sha256": 64,
        "model_sha256": 64,
        "url_sha256": 64,
        "message_id_hash": 64,
        "message_id_sha256": 64,
        "case_id": 32,
        "analysis_id": 32,
        "model_version": 12
    }

    if isinstance(value, str):

        length = preserved_hex_fields.get(key)

        if (
            length is not None
            and len(value) == length
            and all(c in "0123456789abcdefABCDEF" for c in value)
        ):

            return value

        return redact_report_text(value)

    if isinstance(value, list):

        return [
            _privacy_clean(item)
            for item in value
        ]

    if isinstance(value, dict):

        return {
            k: _privacy_clean(v, k)
            for k, v in value.items()
        }

    return value


def report_digest(report: dict) -> str:
    """Calculate the checksum excluding the checksum field itself."""

    payload = {
        key: value
        for key, value in report.items()
        if key != "report_sha256"
    }

    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False
    )

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


def build_report(
    case: dict,
    analysis: dict,
    notes: list[dict],
    history: list[dict],
    exported_by: str,
    exported_at: str
) -> dict:

    r = analysis["result"]

    links = [
        {
            "defanged_url": report_url(l["href"]),

            "host": l["host"].replace(".", "[.]"),

            "features": l["features"]
        }

        for l in r["stages"]["urls"]["links"]

        if l["features"]
    ]

    report = {

        "report_type": f"{APP_NAME} case report",

        "sanitised": False,

        "privacy": {

            "version": REPORT_PRIVACY_VERSION,

            "mode": "best_effort_partial_redaction",

            "fully_anonymized": False,

            "notice": (
                "This report applies best-effort privacy reduction. "
                "It is not anonymous and may retain sensitive "
                "information in subjects, display names, domains, "
                "filenames, headers or free-form text. "
                "Review before external disclosure."
            ),

            "url_policy": (
                "Structured web URLs retain only defanged "
                "scheme and host. User information, ports, "
                "paths, queries and fragments are omitted."
            ),

            "text_policy": (
                "Recognizable secrets, web URLs, identification "
                "numbers and email addresses are redacted."
            ),

            "raw_evidence_modified": False
        },

        "case_id": case["id"],

        "exported_by": exported_by,

        "exported_at": exported_at,

        "evidence": {
            "filename": case["original_filename"],
            **r["evidence"]
        },

        "decision": {

            "verdict": r["verdict"],

            "score": r["score"],

            "severity": r["severity"],

            "thresholds": r["thresholds"],

            "ruleset_version": r["ruleset_version"],

            "engine_version": r.get(
                "engine_version",
                ENGINE_VERSION
            ),

            "analysed_at": analysis["created_at"],

            "recommended_action": r["recommended_action"],

            "triage_status": case["triage_status"]
        },

        "summary": _clean(r["summary"]),

        "findings": [

            _clean({

                k: f[k]

                for k in (
                    "rule_id",
                    "name",
                    "severity",
                    "weight",
                    "explanation",
                    "evidence"
                )
            })

            for f in r["findings"]
        ],

        "score_breakdown": r["score_breakdown"],

        "authentication": _clean({

            k: r["stages"]["authentication"][k]

            for k in (
                "spf",
                "dkim",
                "dmarc",
                "authserv_id",
                "from_domain",
                "source"
            )
        }),

        "timeline": [

            {
                k: h.get(k)

                for k in (
                    "hop",
                    "from_host",
                    "by_host",
                    "ip",
                    "timestamp",
                    "delay_seconds"
                )
            }

            for h in r["stages"]["timeline"]["hops"]
        ],

        "flagged_links": links,

        "attachments": [

            {
                k: a[k]

                for k in (
                    "filename",
                    "declared_type",
                    "detected_type",
                    "size_bytes",
                    "sha256",
                    "md5",
                    "flags"
                )
            }

            for a in r["stages"]["attachments"]["items"]
        ],

        "analysis_history": [

            {
                k: h[k]

                for k in (
                    "created_at",
                    "ruleset_version",
                    "score",
                    "verdict"
                )
            }

            for h in history
        ],

        "notes": [

            {
                "author": n["author"],

                "created_at": n["created_at"],

                "body": mask_email(n["body"])
            }

            for n in notes
        ]
    }

    report["machine_learning"] = r.get(
        "ml",
        {"status": "not_performed"}
    )

    report["hybrid_assessment"] = r.get(
        "hybrid",
        {"status": "not_performed"}
    )

    report["authentication"]["trust_status"] = "unverified"

    report["authentication"][
        "live_verification_performed"
    ] = False

    # Produce a separate privacy-reduced copy.
    # Do not modify the stored analysis or evidence.

    report = _privacy_clean(report)

    # Calculate integrity checksum after privacy reduction.
    report["report_sha256"] = report_digest(report)

    return report


def verify_report(report: dict) -> bool:
    """Verify the integrity of a complete report."""

    if not isinstance(report, dict):
        return False

    claimed = report.get("report_sha256")

    if not isinstance(claimed, str):
        return False

    if len(claimed) != 64:
        return False

    try:

        calculated = report_digest(report)

    except (TypeError, ValueError):

        return False

    return claimed == calculated


def render_html(report: dict) -> str:
    """Render printable HTML with escaped evidence values."""

    e = lambda v: html.escape(
        str(v if v is not None else "")
    )

    d = report["decision"]

    rows = "".join(

        f"<tr><td>{e(f['rule_id'])}</td>"
        f"<td>{e(f['severity'])}</td>"
        f"<td>{e(f['weight'])}</td>"
        f"<td>{e(f['explanation'])}"
        f"<ul>{''.join(f'<li>{e(x)}</li>' for x in f['evidence'])}</ul>"
        f"</td></tr>"

        for f in report["findings"]

    ) or "<tr><td colspan=4>No indicators fired.</td></tr>"

    hops = "".join(

        f"<tr><td>{e(h['hop'])}</td>"
        f"<td>{e(h['from_host'])}</td>"
        f"<td>{e(h['by_host'])}</td>"
        f"<td>{e(h['ip'])}</td>"
        f"<td>{e(h['timestamp'])}</td>"
        f"<td>{e(h['delay_seconds'])}</td></tr>"

        for h in report["timeline"]

    ) or "<tr><td colspan=6>No Received headers.</td></tr>"

    atts = "".join(

        f"<tr><td>{e(a['filename'])}</td>"
        f"<td>{e(a['detected_type'])}</td>"
        f"<td>{e(a['size_bytes'])}</td>"
        f"<td class=mono>{e(a['sha256'])}</td>"
        f"<td>{e(', '.join(a['flags']))}</td></tr>"

        for a in report["attachments"]

    ) or "<tr><td colspan=5>No attachments.</td></tr>"

    links = "".join(

        f"<li class=mono>{e(l['defanged_url'])} — "
        f"{e(', '.join(l['features']))}</li>"

        for l in report["flagged_links"]

    ) or "<li>None</li>"

    notes = "".join(

        f"<li><b>{e(n['author'])}</b> "
        f"{e(n['created_at'])}: "
        f"{e(n['body'])}</li>"

        for n in report["notes"]

    ) or "<li>None</li>"

    a = report["authentication"]

    ml = report.get("machine_learning", {})

    hybrid = report.get("hybrid_assessment", {})

    def format_risk(value):

        if value is None:
            return "N/A"

        return f"{float(value):.4f}"

    ml_rows = ""

    for prediction in ml.get("predictions", []):

        explanation = prediction.get(
            "explanation"
        ) or {}

        factors = explanation.get(
            "top_features", []
        )

        details = "<br>".join(

            f"{e(f['feature'])}: "
            f"{e(round(f['contribution'], 4))}"

            for f in factors
        )

        eligible = prediction.get(
            "eligible_for_hybrid"
        )

        if eligible is True:

            scope_label = "Eligible for automatic escalation"

        elif eligible is False:

            scope_label = "Not eligible for automatic escalation"

        else:

            scope_label = "Scope not recorded"

        reasons = ", ".join(

            reason.replace("_", " ")

            for reason in prediction.get(
                "scope_reasons", []
            )
        )

        ml_rows += (

            "<tr>"

            f"<td>{e(prediction['domain'])}</td>"

            f"<td>{e(format_risk(prediction['risk_score']))}</td>"

            f"<td>{e(prediction['prediction'])}</td>"

            f"<td>{e(scope_label)}<br>{e(reasons)}</td>"

            f"<td>{details or 'Not generated'}</td>"

            "</tr>"
        )

    if not ml_rows:

        ml_rows = (
            "<tr><td colspan='5'>"
            "No ML predictions available."
            "</td></tr>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">

<title>{e(APP_NAME)} report {e(report['case_id'])}</title>

<style>
body{{
    font:14px/1.45 system-ui,Segoe UI,Arial,sans-serif;
    margin:32px;
    color:#111
}}

h1{{
    font-size:20px;
    margin:0 0 4px
}}

h2{{
    font-size:16px;
    margin:24px 0 8px;
    border-bottom:1px solid #ccc
}}

table{{
    border-collapse:collapse;
    width:100%
}}

td,th{{
    border:1px solid #ccc;
    padding:4px 6px;
    vertical-align:top;
    text-align:left
}}

.mono{{
    font-family:Consolas,monospace;
    font-size:12px;
    word-break:break-all
}}

.v{{
    font-size:18px;
    font-weight:700
}}

.muted{{
    color:#555
}}

ul{{
    margin:4px 0 0 18px;
    padding:0
}}
</style>
</head>

<body>

<h1>{e(APP_NAME)} — Case Report (privacy-reduced)</h1>

<p class=muted>
{e(report.get('privacy', {}).get('notice', 'Privacy reduction is not guaranteed.'))}
</p>

<div class=muted>
Case {e(report['case_id'])} ·
exported by {e(report['exported_by'])}
at {e(report['exported_at'])}
</div>

<h2>Rule-based decision</h2>

<p class=v>
{e(d['verdict']).upper()} —
score {e(d['score'])}/100 ·
severity {e(d['severity'])}
</p>

<p>
Thresholds:
suspicious ≥ {e(d['thresholds']['suspicious'])},
phishing ≥ {e(d['thresholds']['phishing'])} ·
ruleset v{e(d['ruleset_version'])} ·
engine {e(d['engine_version'])} ·
triage: {e(d['triage_status'])}
</p>

<p>
<b>Rule-based recommended action:</b>
{e(d['recommended_action'])}
</p>

<h2>Evidence</h2>

<p>
File: {e(report['evidence']['filename'])}
({e(report['evidence']['size_bytes'])} bytes)<br>

SHA-256:
<span class=mono>{e(report['evidence']['sha256'])}</span><br>

MD5:
<span class=mono>{e(report['evidence']['md5'])}</span>
</p>

<p>
Subject: {e(report['summary']['subject'])}<br>
From: {e(report['summary']['from'])}<br>
Date: {e(report['summary']['date'])}
</p>

<h2>Authentication (FR-3)</h2>

<p>
SPF: <b>{e(a['spf'])}</b> ·
DKIM: <b>{e(a['dkim'])}</b> ·
DMARC: <b>{e(a['dmarc'])}</b> ·
recorded by {e(a['authserv_id'])}
</p>

<p>
Authentication trust status:
<b>{e(a.get('trust_status', 'unverified'))}</b><br>

Independent verification performed:
{e(a.get('live_verification_performed', False))}
</p>

<p class=muted>
Authentication results are recorded claims extracted from
the uploaded email. No independent SPF, DKIM or DMARC
verification has been performed.
</p>

<h2>Machine learning assessment</h2>

<p>
Model: {e(ml.get('model_name') or 'N/A')}<br>

Model version:
{e(ml.get('model_version') or 'N/A')}<br>

Model SHA-256:
<span class=mono>{e(ml.get('model_sha256'))}</span><br>

Analysis status:
{e(ml.get('status', 'not performed'))}<br>

Feature version:
{e(ml.get('feature_version', 'Not recorded'))}<br>

Applicability scope:
{e(ml.get('scope_version', 'Not recorded'))}<br>

Decision threshold:
{e(format_risk(ml.get('threshold')))}<br>

Maximum raw URL ML score:
{e(format_risk(ml.get('max_risk_score')))}<br>

URLs analyzed:
{e(ml.get('analyzed_urls', 0))}<br>

Raw high-risk URL predictions:
{e(ml.get('high_risk_urls', 0))}<br>

URLs eligible for automatic escalation:
{e(ml.get('eligible_urls', 'Not recorded'))}<br>

URLs excluded from automatic escalation:
{e(ml.get('outside_scope_urls', 'Not recorded'))}<br>

Escalation-eligible high-risk URLs:
{e(ml.get('eligible_high_risk_urls', 'Not recorded'))}<br>

Maximum escalation-eligible ML score:
{e(format_risk(ml.get('max_eligible_risk_score')))}<br>

Skipped URLs:
{e(ml.get('skipped_urls', 0))}<br>

Extraction limit reached:
{e(ml.get('limit_reached', False))}<br>

Possible body truncation:
{e(ml.get('body_limit_possible', False))}<br>

Individual explanations generated:
{e(ml.get('explanations_generated', 0))}
</p>

<table>
<tr>
<th>Domain</th>
<th>Raw ML score</th>
<th>Raw prediction</th>
<th>Model applicability</th>
<th>Feature contributions</th>
</tr>

{ml_rows}

</table>

<p class=muted>
Model scores are not calibrated email-level phishing
probabilities. Feature contributions are decision-path
attributions, not causal explanations.
Predictions not eligible for automatic escalation
are advisory only. The recorded policy determines
whether ML may change the forensic verdict.
</p>

<h2>Hybrid assessment</h2>

<p>
<b>Hybrid verdict:</b>
{e(hybrid.get('verdict', 'Not performed'))}<br>

<b>Policy version:</b>
{e(hybrid.get('policy_version', 'Not recorded'))}<br>

<b>Rule/ML signal difference:</b>
{e(hybrid.get('disagreement', 'N/A'))}<br>

<b>Raw ML warning:</b>
{e(hybrid.get('raw_ml_warning', 'Not recorded'))}<br>

<b>Applicable ML warning:</b>
{e(hybrid.get('eligible_ml_warning', 'Not recorded'))}<br>

<b>Analyst review:</b>
{e(hybrid.get('review_required', 'N/A'))}<br>

<b>Reason:</b>
{e(hybrid.get('reason', 'N/A'))}<br>

<b>Model scope limitation:</b>
{e(hybrid.get('scope_note') or 'None recorded')}
</p>

<h2>Indicators</h2>

<table>
<tr>
<th>Rule</th>
<th>Severity</th>
<th>Weight</th>
<th>Explanation and evidence</th>
</tr>

{rows}

</table>

<h2>Header timeline (FR-2)</h2>

<table>
<tr>
<th>#</th>
<th>From</th>
<th>By</th>
<th>IP</th>
<th>Time</th>
<th>Delay (s)</th>
</tr>

{hops}

</table>

<h2>Flagged links (FR-4, defanged hosts only)</h2>

<ul>{links}</ul>

<h2>Attachments (FR-5)</h2>

<table>
<tr>
<th>Name</th>
<th>Detected</th>
<th>Bytes</th>
<th>SHA-256</th>
<th>Flags</th>
</tr>

{atts}

</table>

<h2>Case notes (FR-6)</h2>

<ul>{notes}</ul>

<h2>Integrity</h2>

<p>
Report SHA-256:
<span class=mono>{e(report['report_sha256'])}</span><br>

<span class=muted>
Recompute SHA-256 over the canonical JSON export,
excluding the report_sha256 field, to check report integrity.
This checksum is not a digital signature.
</span>
</p>

</body>
</html>"""
