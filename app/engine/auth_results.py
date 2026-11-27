"""FR-3 SPF / DKIM / DMARC result parsing plus sender-identity (impersonation) checks.

We parse recorded authentication claims from uploaded email evidence.
No live DNS lookups or cryptographic signature verification are performed.
The top-most Authentication-Results header is selected for analysis,
but its authenticity is not independently established.
All recorded authentication headers may have been fabricated.
"""
from __future__ import annotations

import re
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr

from .domains import brand_label, has_mixed_script, lookalike_of, registrable_domain, skeleton, to_unicode
from .findings import finding
from .upload import safe_header

METHOD_RE = re.compile(r"\b(spf|dkim|dmarc|arc)\s*=\s*([a-zA-Z]+)([^;]*)", re.I)
PROP_RE = re.compile(r"\b(smtp\.mailfrom|header\.from|header\.d|header\.i|smtp\.helo)\s*=\s*([^\s;]+)", re.I)
RECEIVED_SPF_RE = re.compile(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)
EMAIL_IN_TEXT_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def parse_authentication_results(value: str) -> dict:
    value = " ".join(value.split())
    authserv = value.split(";", 1)[0].strip()
    out: dict = {"authserv_id": authserv[:120]}
    for m in METHOD_RE.finditer(value):
        method, result, rest = m.group(1).lower(), m.group(2).lower(), m.group(3)
        props = {k.lower(): v.strip("<>") for k, v in PROP_RE.findall(rest)}
        out.setdefault(method, {"result": result, **props})
    return out


def _domain_of(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(">").strip() if "@" in addr else ""


def analyze_authentication(msg: EmailMessage, config: dict) -> tuple[dict, list[dict]]:
    findings: list[dict] = []
    protected = config.get("protected_domains", [])

    ar_headers = [str(v) for v in (msg.get_all("Authentication-Results") or [])]
    trusted = parse_authentication_results(ar_headers[0]) if ar_headers else {}
    untrusted = [parse_authentication_results(v).get("authserv_id", "") for v in ar_headers[1:]]

    results = {m: (trusted.get(m) or {}).get("result", "none") for m in ("spf", "dkim", "dmarc")}
    source = "Authentication-Results" if ar_headers else None
    received_spf = safe_header(msg, "Received-SPF")
    if results["spf"] == "none" and received_spf:
        m = RECEIVED_SPF_RE.match(received_spf)
        if m:
            results["spf"] = m.group(1).lower()
            source = source or "Received-SPF"

    ev_ar = f"Authentication-Results: {ar_headers[0][:200]}" if ar_headers else "no Authentication-Results header"
    if not ar_headers and not received_spf:
        findings.append(finding("AUTH-MISSING",
                                "No supported authentication result headers were found. The sender's authenticity remains unverified.",
                                "Authentication-Results and Received-SPF headers absent"))
    if results["spf"] in ("fail", "permerror"):
        findings.append(finding("AUTH-SPF-FAIL",
                                "The recorded SPF result indicates a failure or permanent error. The result has not been independently verified.", ev_ar))
    elif results["spf"] in ("softfail", "neutral"):
        findings.append(finding("AUTH-SPF-SOFTFAIL",
                                f"The recorded SPF result is '{results['spf']}'. This is an unverified authentication claim.", ev_ar))
    if results["dkim"] in ("fail", "permerror"):
        findings.append(finding("AUTH-DKIM-FAIL",
                                "The recorded DKIM result indicates a failure or permanent error. This does not independently establish message alteration or signature forgery.", ev_ar))
    elif results["dkim"] == "none" and (ar_headers or received_spf):
        findings.append(finding("AUTH-DKIM-NONE", "No successful DKIM result is recorded and the selected result is none. The presence and validity of a DKIM signature have not been independently verified.", ev_ar))
    if results["dmarc"] in ("fail", "permerror"):
        findings.append(finding("AUTH-DMARC-FAIL",
                                "The recorded DMARC result indicates a failure or permanent error. Domain alignment has not been independently verified.",
                                ev_ar))

    # ---------------------------------------------------------- sender identity
    from_raw = safe_header(msg, "From")
    display, from_addr = parseaddr(from_raw)
    from_domain = _domain_of(from_addr)
    reply_to = [a for _, a in getaddresses([safe_header(msg, "Reply-To")]) if a]
    return_path = parseaddr(safe_header(msg, "Return-Path"))[1]
    from_reg = registrable_domain(from_domain)

    mismatched_reply = [a for a in reply_to if registrable_domain(_domain_of(a)) not in ("", from_reg)]
    if mismatched_reply:
        findings.append(finding("HDR-REPLYTO-MISMATCH",
                                "Replies would go to a different domain than the visible sender — a common way to "
                                "capture victim responses.",
                                [f"From domain: {from_domain}", *[f"Reply-To: {a}" for a in mismatched_reply]]))
    rp_domain = registrable_domain(_domain_of(return_path))
    if return_path and rp_domain and rp_domain != from_reg:
        findings.append(finding("HDR-RETURNPATH-MISMATCH",
                                "The envelope sender (Return-Path) belongs to a different domain than the From header.",
                                [f"From domain: {from_domain}", f"Return-Path: {return_path}"]))

    from_is_protected = any(from_domain == p or from_domain.endswith("." + p) for p in protected)
    spoof_ev = []
    for p in protected:
        label = brand_label(p)
        if len(label) >= 4 and label in skeleton(display).replace(" ", "") and not from_is_protected:
            spoof_ev.append(f"display name '{display}' names brand '{label}' but address is @{from_domain}")
    for m in EMAIL_IN_TEXT_RE.finditer(display):
        if registrable_domain(m.group(1)) != from_reg:
            spoof_ev.append(f"display name contains address @{m.group(1)} but real sender is @{from_domain}")
    if spoof_ev:
        findings.append(finding("HDR-DISPLAYNAME-SPOOF",
                                "The display name suggests a different, trusted identity than the real sending address.",
                                spoof_ev))

    look = lookalike_of(from_domain, protected)
    if look:
        findings.append(finding("HDR-LOOKALIKE-SENDER",
                                f"The sender domain imitates the protected domain {look[0]}: {look[1]}.",
                                f"From: {from_addr}"))
    if has_mixed_script(display) or has_mixed_script(to_unicode(from_domain)):
        findings.append(finding("HDR-MIXED-SCRIPT",
                                "Latin letters are mixed with Cyrillic/Greek look-alike letters to deceive the reader.",
                                [f"display name: {display}", f"domain: {to_unicode(from_domain)}"]))

    stage = {
        "source": source,
        "spf": results["spf"], "dkim": results["dkim"], "dmarc": results["dmarc"],
        "details": {k: v for k, v in trusted.items() if k in ("spf", "dkim", "dmarc", "arc")},
        "authserv_id": trusted.get("authserv_id"),
        "untrusted_authentication_results": untrusted,
        "from_display_name": display, "from_address": from_addr, "from_domain": from_domain,
        "reply_to": reply_to, "return_path": return_path,
    }
    return stage, findings
