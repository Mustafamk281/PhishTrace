"""FR-7 Report: a sanitised, self-verifying export of a case (JSON or printable HTML).

Sanitisation: mailbox parts of email addresses are masked (j***@example.com), URLs are
defanged (hxxps://example[.]com), message bodies and raw evidence are NOT included.
The report carries the evidence SHA-256 and its own SHA-256 so it can be verified later.
"""
from __future__ import annotations

import hashlib
import html
import json

from ..config import APP_NAME, ENGINE_VERSION
from ..redact import defang_url, mask_email


def _clean(value):
    if isinstance(value, str):
        return mask_email(value)
    if isinstance(value, list):
        return [_clean(v) for v in value]
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    return value


def build_report(case: dict, analysis: dict, notes: list[dict], history: list[dict],
                 exported_by: str, exported_at: str) -> dict:
    r = analysis["result"]
    links = [{"defanged_url": defang_url(l["href"]), "host": l["host"].replace(".", "[.]"),
              "features": l["features"]} for l in r["stages"]["urls"]["links"] if l["features"]]
    report = {
        "report_type": f"{APP_NAME} case report",
        "sanitised": True,
        "case_id": case["id"],
        "exported_by": exported_by,
        "exported_at": exported_at,
        "evidence": {"filename": case["original_filename"], **r["evidence"]},
        "decision": {
            "verdict": r["verdict"], "score": r["score"], "severity": r["severity"],
            "thresholds": r["thresholds"], "ruleset_version": r["ruleset_version"],
            "engine_version": r.get("engine_version", ENGINE_VERSION),
            "analysed_at": analysis["created_at"], "recommended_action": r["recommended_action"],
            "triage_status": case["triage_status"],
        },
        "summary": _clean(r["summary"]),
        "findings": [_clean({k: f[k] for k in ("rule_id", "name", "severity", "weight", "explanation", "evidence")})
                     for f in r["findings"]],
        "score_breakdown": r["score_breakdown"],
        "authentication": _clean({k: r["stages"]["authentication"][k]
                                  for k in ("spf", "dkim", "dmarc", "authserv_id", "from_domain", "source")}),
        "timeline": [{k: h.get(k) for k in ("hop", "from_host", "by_host", "ip", "timestamp", "delay_seconds")}
                     for h in r["stages"]["timeline"]["hops"]],
        "flagged_links": links,
        "attachments": [{k: a[k] for k in ("filename", "declared_type", "detected_type", "size_bytes", "sha256", "md5", "flags")}
                        for a in r["stages"]["attachments"]["items"]],
        "analysis_history": [{k: h[k] for k in ("created_at", "ruleset_version", "score", "verdict")} for h in history],
        "notes": [{"author": n["author"], "created_at": n["created_at"], "body": mask_email(n["body"])} for n in notes],
    }
    body = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    report["report_sha256"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return report


def verify_report(report: dict) -> bool:
    claimed = report.get("report_sha256")
    body = {k: v for k, v in report.items() if k != "report_sha256"}
    data = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return claimed == hashlib.sha256(data.encode("utf-8")).hexdigest()


def render_html(report: dict) -> str:
    """Printable HTML (Print → Save as PDF). Every value is HTML-escaped."""
    e = lambda v: html.escape(str(v if v is not None else ""))  # noqa: E731
    d = report["decision"]
    rows = "".join(
        f"<tr><td>{e(f['rule_id'])}</td><td>{e(f['severity'])}</td><td>{e(f['weight'])}</td>"
        f"<td>{e(f['explanation'])}<ul>{''.join(f'<li>{e(x)}</li>' for x in f['evidence'])}</ul></td></tr>"
        for f in report["findings"]) or "<tr><td colspan=4>No indicators fired.</td></tr>"
    hops = "".join(f"<tr><td>{e(h['hop'])}</td><td>{e(h['from_host'])}</td><td>{e(h['by_host'])}</td>"
                   f"<td>{e(h['ip'])}</td><td>{e(h['timestamp'])}</td><td>{e(h['delay_seconds'])}</td></tr>"
                   for h in report["timeline"]) or "<tr><td colspan=6>No Received headers.</td></tr>"
    atts = "".join(f"<tr><td>{e(a['filename'])}</td><td>{e(a['detected_type'])}</td><td>{e(a['size_bytes'])}</td>"
                   f"<td class=mono>{e(a['sha256'])}</td><td>{e(', '.join(a['flags']))}</td></tr>"
                   for a in report["attachments"]) or "<tr><td colspan=5>No attachments.</td></tr>"
    links = "".join(f"<li class=mono>{e(l['defanged_url'])} — {e(', '.join(l['features']))}</li>"
                    for l in report["flagged_links"]) or "<li>None</li>"
    notes = "".join(f"<li><b>{e(n['author'])}</b> {e(n['created_at'])}: {e(n['body'])}</li>"
                    for n in report["notes"]) or "<li>None</li>"
    a = report["authentication"]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>MailForensics report {e(report['case_id'])}</title>
<style>
body{{font:14px/1.45 system-ui,Segoe UI,Arial,sans-serif;margin:32px;color:#111}}
h1{{font-size:20px;margin:0 0 4px}} h2{{font-size:16px;margin:24px 0 8px;border-bottom:1px solid #ccc}}
table{{border-collapse:collapse;width:100%}} td,th{{border:1px solid #ccc;padding:4px 6px;vertical-align:top;text-align:left}}
.mono{{font-family:Consolas,monospace;font-size:12px;word-break:break-all}} .v{{font-size:18px;font-weight:700}}
.muted{{color:#555}} ul{{margin:4px 0 0 18px;padding:0}}
</style></head><body>
<h1>MailForensics — Case Report (sanitised)</h1>
<div class=muted>Case {e(report['case_id'])} · exported by {e(report['exported_by'])} at {e(report['exported_at'])}</div>
<h2>Decision</h2>
<p class=v>{e(d['verdict']).upper()} — score {e(d['score'])}/100 · severity {e(d['severity'])}</p>
<p>Thresholds: suspicious ≥ {e(d['thresholds']['suspicious'])}, phishing ≥ {e(d['thresholds']['phishing'])} ·
ruleset v{e(d['ruleset_version'])} · engine {e(d['engine_version'])} · triage: {e(d['triage_status'])}</p>
<p><b>Recommended action:</b> {e(d['recommended_action'])}</p>
<h2>Evidence</h2>
<p>File: {e(report['evidence']['filename'])} ({e(report['evidence']['size_bytes'])} bytes)<br>
SHA-256: <span class=mono>{e(report['evidence']['sha256'])}</span><br>MD5: <span class=mono>{e(report['evidence']['md5'])}</span></p>
<p>Subject: {e(report['summary']['subject'])}<br>From: {e(report['summary']['from'])}<br>Date: {e(report['summary']['date'])}</p>
<h2>Authentication (FR-3)</h2>
<p>SPF: <b>{e(a['spf'])}</b> · DKIM: <b>{e(a['dkim'])}</b> · DMARC: <b>{e(a['dmarc'])}</b> · recorded by {e(a['authserv_id'])}</p>
<h2>Indicators</h2>
<table><tr><th>Rule</th><th>Severity</th><th>Weight</th><th>Explanation and evidence</th></tr>{rows}</table>
<h2>Header timeline (FR-2)</h2>
<table><tr><th>#</th><th>From</th><th>By</th><th>IP</th><th>Time</th><th>Delay (s)</th></tr>{hops}</table>
<h2>Flagged links (FR-4, defanged)</h2><ul>{links}</ul>
<h2>Attachments (FR-5)</h2>
<table><tr><th>Name</th><th>Detected</th><th>Bytes</th><th>SHA-256</th><th>Flags</th></tr>{atts}</table>
<h2>Case notes (FR-6)</h2><ul>{notes}</ul>
<h2>Integrity</h2>
<p>Report SHA-256: <span class=mono>{e(report['report_sha256'])}</span><br>
<span class=muted>Recompute over the JSON export (without this field) to verify the report was not altered.</span></p>
</body></html>"""
