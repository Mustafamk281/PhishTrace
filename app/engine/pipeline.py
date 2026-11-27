"""The analysis pipeline: FR-1 → FR-2 → FR-3 → FR-4 → FR-5, then explainable scoring.

`analyze_eml()` is a pure function of (bytes, filename, ruleset) so every decision can be
reproduced exactly from the stored evidence and the stored ruleset version.
"""
from __future__ import annotations

import time

from ..config import ENGINE_VERSION
from .attachments import analyze_attachments
from .auth_results import analyze_authentication
from .findings import finding, merge
from .rules import RECOMMENDED_ACTIONS, RULE_CATALOGUE, SEVERITY_ORDER
from .timeline import build_timeline
from .upload import evidence_hashes, parse_message, safe_header, validate_upload
from .urls import analyze_urls


def content_findings(plain: str, html_text: str, subject: str, config: dict) -> list[dict]:
    text = " ".join((subject + " " + plain + " " + html_text).lower().split())
    hits = [p for p in config.get("urgency_phrases", []) if p.lower() in text]
    if hits:
        return [finding("CNT-URGENCY", "The message pressures the reader with urgency or asks for credentials.",
                        [f"phrase: '{h}'" for h in hits])]
    return []


def score(findings: list[dict], config: dict) -> dict:
    """Score = sum of weights of distinct, enabled rules (capped at 100). Fully explainable."""
    rules_cfg = config.get("rules", {})
    kept, breakdown, total = [], [], 0
    for f in findings:
        rc = rules_cfg.get(f["rule_id"], {"enabled": True, "weight": RULE_CATALOGUE[f["rule_id"]][3]})
        if not rc.get("enabled", True):
            continue
        f = {**f, "weight": int(rc.get("weight", 0))}
        kept.append(f)
        total += f["weight"]
        breakdown.append({"rule_id": f["rule_id"], "weight": f["weight"]})
    total = min(total, 100)
    th = config["thresholds"]
    verdict = "phishing" if total >= th["phishing"] else "suspicious" if total >= th["suspicious"] else "clean"
    weighted = [f for f in kept if f["weight"] > 0]
    severity = max((f["severity"] for f in weighted), key=lambda s: SEVERITY_ORDER[s], default="info")
    if verdict == "clean" and SEVERITY_ORDER[severity] >= SEVERITY_ORDER["high"]:
        severity = "medium"   # never show a critical-looking badge on a clean verdict
    kept.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], -f["weight"], f["rule_id"]))
    return {"score": total, "verdict": verdict, "severity": severity, "findings": kept,
            "score_breakdown": sorted(breakdown, key=lambda b: -b["weight"])}


def analyze_eml(
    data: bytes,
    filename: str,
    config: dict,
    ruleset_version: int,
    *,
    max_bytes: int,
    max_parts: int = 200,
    max_header_lines: int = 500,
    max_attachments: int = 25,
    max_urls: int = 500,
    extra_findings: list[dict] | None = None,
    include_ml: bool = False
) -> dict:
    started = time.perf_counter()
    validate_upload(filename, data, max_bytes=max_bytes, max_header_lines=max_header_lines)   # FR-1 (reject early)
    hashes = evidence_hashes(data)
    msg, upload_info, f_upload = parse_message(data, max_parts=max_parts)                      # FR-1 parse
    timeline, f_timeline = build_timeline(msg, config)                                          # FR-2
    auth, f_auth = analyze_authentication(msg, config)     
    auth["trust_status"] = "unverified"
    auth["live_verification_performed"] = False                                     # FR-3
    urls, f_urls, (plain, html) = analyze_urls(msg, config, max_urls)                           # FR-4
    attachments, f_att = analyze_attachments(msg, max_attachments)                              # FR-5
    subject = safe_header(msg, "Subject")
    html_text = ""
    if html:
        from bs4 import BeautifulSoup
        html_text = BeautifulSoup(html, "html.parser").get_text(" ")
    f_content = content_findings(plain, html_text, subject, config)

    all_findings = merge(f_upload + f_timeline + f_auth + f_urls + f_att + f_content + (extra_findings or []))
    scored = score(all_findings, config)
    ml_output = {}

    if include_ml:

        from .url_classifier import (
            analyze_ml,
            build_hybrid
        )

        ml_result = analyze_ml(
            plain,
            html,
            max_urls=max_urls
        )

        hybrid_result = build_hybrid(
            scored["verdict"],
            ml_result
        )

        ml_output = {
            "ml": ml_result,
            "hybrid": hybrid_result
        }
    latency = round((time.perf_counter() - started) * 1000, 2)
    to_header = safe_header(msg, "To")
    return {
        "engine_version": ENGINE_VERSION,
        "ruleset_version": ruleset_version,
        "thresholds": dict(config["thresholds"]),
        "score": scored["score"], "verdict": scored["verdict"], "severity": scored["severity"],
        "recommended_action": RECOMMENDED_ACTIONS[scored["verdict"]],
        "evidence": hashes,
        "message_id": safe_header(msg, "Message-ID").strip()[:300],
        "summary": {
            "subject": subject[:300], "from": safe_header(msg, "From")[:300],
            "to_count": len([t for t in to_header.split(",") if t.strip()]) if to_header else 0,
            "date": safe_header(msg, "Date")[:100],
            "message_id_present": bool(safe_header(msg, "Message-ID").strip()),
            "encoded_headers": upload_info["encoded_headers"],
        },
        "findings": scored["findings"],
        "score_breakdown": scored["score_breakdown"],
        "stages": {"upload": upload_info, "timeline": timeline, "authentication": auth,
                   "urls": urls, "attachments": attachments},
        "latency_ms": latency,**ml_output,
    }
