"""FR-2 Header timeline: reconstruct the delivery path from Received headers."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from email.message import EmailMessage
from email.utils import parsedate_to_datetime

from .findings import finding
from .upload import safe_header

FROM_RE = re.compile(r"\bfrom\s+([^\s;()]+)", re.I)
BY_RE = re.compile(r"\bby\s+([^\s;()]+)", re.I)
WITH_RE = re.compile(r"\bwith\s+([A-Za-z0-9-]+)", re.I)
IP_RE = re.compile(r"\[?((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,}:[0-9a-fA-F:]+)\]?")


def _parse_date(text: str) -> datetime | None:
    try:
        dt = parsedate_to_datetime(text.strip())
        return dt if dt and dt.tzinfo else None
    except (TypeError, ValueError, IndexError):
        return None


def _ip_kind(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if any(a in n for n in DOC_NETS if n.version == a.version):
        return "documentation"   # RFC 5737 / 3849 test ranges used by our synthetic fixtures
    if a.is_loopback:
        return "loopback"
    if a.is_private:
        return "private"
    if a.is_reserved:
        return "reserved"
    return "public"


DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def parse_received(value: str) -> dict:
    value = " ".join(value.split())
    body, _, date_part = value.rpartition(";")
    if not body:
        body, date_part = value, ""
    from_m, by_m, with_m = FROM_RE.search(body), BY_RE.search(body), WITH_RE.search(body)
    from_seg = body[from_m.start():by_m.start()] if (from_m and by_m and by_m.start() > from_m.start()) else body
    ip_m = IP_RE.search(from_seg)
    ts = _parse_date(date_part) if date_part else None
    ip = ip_m.group(1) if ip_m else None
    return {
        "from_host": from_m.group(1) if from_m else None,
        "by_host": by_m.group(1) if by_m else None,
        "protocol": with_m.group(1) if with_m else None,
        "ip": ip,
        "ip_kind": _ip_kind(ip) if ip else None,
        "timestamp": ts.isoformat() if ts else None,
        "raw_date": date_part.strip()[:80],
        "_dt": ts,
    }


def build_timeline(msg: EmailMessage, config: dict) -> tuple[dict, list[dict]]:
    findings: list[dict] = []
    raw = [str(v) for v in (msg.get_all("Received") or [])]
    hops = [parse_received(v) for v in reversed(raw)]   # oldest first

    tolerance = config.get("clock_skew_tolerance_seconds", 120)
    max_delay = config.get("max_hop_delay_seconds", 3600)
    anomalies, delays = [], []
    prev = None
    for i, hop in enumerate(hops, 1):
        hop["hop"] = i
        dt = hop.pop("_dt")
        hop["delay_seconds"] = None
        if dt is None:
            hop["note"] = "timestamp missing or unparsable"
        elif prev is not None:
            delta = (dt - prev).total_seconds()
            hop["delay_seconds"] = round(delta)
            if delta < -tolerance:
                anomalies.append(f"hop {i} ({hop['by_host']}) is {abs(round(delta))}s earlier than hop {i - 1}")
            elif delta > max_delay:
                delays.append(f"hop {i} ({hop['by_host']}) waited {round(delta)}s")
        if dt is not None:
            prev = dt

    date_value = safe_header(msg, "Date")
    sent = _parse_date(date_value) if date_value else None
    first_ts = next((h["timestamp"] for h in hops if h["timestamp"]), None)
    if sent and first_ts:
        first_dt = datetime.fromisoformat(first_ts)
        gap = (first_dt - sent).total_seconds()
        if gap < -tolerance:
            anomalies.append(f"Date header ({sent.isoformat()}) is {abs(round(gap))}s after the first relay received it")

    if not raw:
        findings.append(finding("TL-NO-RECEIVED",
                                "The message carries no Received headers, so its delivery path cannot be traced. "
                                "Messages that really travelled through mail servers always have at least one.",
                                "Received headers: 0"))
    if anomalies:
        findings.append(finding("TL-CLOCK-ANOMALY",
                                "Relay timestamps go backwards in time, which suggests forged or injected Received headers.",
                                anomalies))
    if delays:
        findings.append(finding("TL-LONG-DELAY",
                                f"A relay held the message longer than {max_delay}s.", delays))
    if not date_value or sent is None:
        findings.append(finding("HDR-DATE-INVALID", "The Date header is missing or cannot be parsed.",
                                f"Date: {date_value or '(missing)'}"))

    origin = next((h for h in hops if h.get("ip")), None)
    stage = {
        "hop_count": len(hops),
        "hops": hops,
        "sent_date": sent.isoformat() if sent else None,
        "origin_ip": origin["ip"] if origin else None,
        "origin_ip_kind": origin["ip_kind"] if origin else None,
        "total_transit_seconds": (
            round((datetime.fromisoformat(hops[-1]["timestamp"]) - datetime.fromisoformat(first_ts)).total_seconds())
            if hops and first_ts and hops[-1]["timestamp"] else None),
    }
    return stage, findings
