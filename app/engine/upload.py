"""FR-1 Safe EML upload: validate type, size and structure, then parse safely.

The raw bytes are only ever *parsed* — nothing inside the message is executed, rendered
or fetched. Evidence hashes (SHA-256 + MD5) are computed over the exact bytes received.
"""
from __future__ import annotations

import hashlib
import re
from email import policy
from email.errors import HeaderParseError
from email.message import EmailMessage
from email.parser import BytesParser

from ..errors import EmlStructureError, FileEmpty, FileTooLarge, FileTypeError
from .findings import finding

BINARY_SIGNATURES = {
    b"MZ": "Windows executable", b"\x7fELF": "ELF executable", b"PK\x03\x04": "ZIP/Office archive",
    b"%PDF": "PDF document", b"\x89PNG": "PNG image", b"\xff\xd8\xff": "JPEG image",
    b"GIF8": "GIF image", b"Rar!": "RAR archive", b"\xd0\xcf\x11\xe0": "OLE (legacy Office) file",
    b"7z\xbc\xaf": "7-Zip archive", b"\x1f\x8b": "gzip archive",
}
HEADER_LINE_RE = re.compile(rb"^[!-9;-~]+:")          # RFC 5322 field-name then colon
SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
REQUIRED_ANY = ("date", "received", "subject", "message-id")
BENIGN_DEFECTS = {"ObsoleteHeaderDefect"}


def sanitize_filename(name: str) -> str:
    name = (name or "").replace("\\", "/").split("/")[-1]
    name = SAFE_NAME_RE.sub("_", name).strip("._") or "upload.eml"
    return name[:120]


def evidence_hashes(data: bytes) -> dict:
    return {"sha256": hashlib.sha256(data).hexdigest(), "md5": hashlib.md5(data).hexdigest(),
            "size_bytes": len(data)}


def validate_upload(filename: str, data: bytes, *, max_bytes: int, max_header_lines: int = 500) -> None:
    """Reject before processing. Raises AppError subclasses with stable codes."""
    if not (filename or "").lower().endswith(".eml"):
        raise FileTypeError()
    if len(data) == 0:
        raise FileEmpty()
    if len(data) > max_bytes:
        raise FileTooLarge(f"File exceeds the maximum allowed size of {max_bytes // 1024} KiB.")
    for sig, label in BINARY_SIGNATURES.items():
        if data.startswith(sig):
            raise EmlStructureError(f"The file content is a {label}, not an email message.")
    # Header block = everything before the first blank line.
    head = re.split(rb"\r?\n\r?\n", data, maxsplit=1)[0]
    if b"\x00" in head:
        raise EmlStructureError("The header block contains binary (NUL) bytes.")
    lines = head.splitlines()
    if len(lines) > max_header_lines:
        raise EmlStructureError(f"Too many header lines (limit {max_header_lines}).")
    if not lines or not HEADER_LINE_RE.match(lines[0]):
        raise EmlStructureError("The file does not start with an email header.")
    names = {ln.split(b":", 1)[0].strip().lower().decode("ascii", "replace")
             for ln in lines if HEADER_LINE_RE.match(ln)}
    if "from" not in names:
        raise EmlStructureError("Required header 'From' is missing.")
    if not any(n in names for n in REQUIRED_ANY):
        raise EmlStructureError("The message has no Date, Received, Subject or Message-ID header.")


def parse_message(data: bytes, *, max_parts: int = 200) -> tuple[EmailMessage, dict, list[dict]]:
    """Parse with the modern email policy. Returns (message, stage_info, findings)."""
    try:
        msg = BytesParser(policy=policy.default).parsebytes(data)
    except Exception as exc:  # the parser is very tolerant; this is a last resort
        raise EmlStructureError("The message could not be parsed.") from exc

    parts = 0
    defects: list[str] = []
    for part in msg.walk():
        parts += 1
        if parts > max_parts:
            raise EmlStructureError(f"Too many MIME parts (limit {max_parts}).")
        defects += [type(d).__name__ for d in part.defects if type(d).__name__ not in BENIGN_DEFECTS]

    findings: list[dict] = []
    # Raw header lines that are not "Name: value" (and not folded continuations)
    head = re.split(rb"\r?\n\r?\n", data, maxsplit=1)[0]
    bad_lines = [ln.decode("utf-8", "replace")[:80] for ln in head.splitlines()
                 if ln and not ln[:1].isspace() and not HEADER_LINE_RE.match(ln)]
    header_errors: list[str] = []
    for name in set(msg.keys()):
        try:
            for v in msg.get_all(name, []):
                str(v)
                header_defects = getattr(v, "defects", ())
                # ObsoleteHeaderDefect = old-but-legal syntax (e.g. unquoted "Dr. Name"); common in
                # genuine mail, so it is not treated as malformed (avoids a false positive).
                header_errors += [f"{name}: {type(d).__name__}" for d in header_defects
                                  if type(d).__name__ not in BENIGN_DEFECTS]
        except (HeaderParseError, ValueError, IndexError, TypeError) as exc:
            header_errors.append(f"{name}: {type(exc).__name__}")

    if defects or bad_lines or header_errors:
        ev = [f"MIME defect: {d}" for d in sorted(set(defects))]
        ev += [f"Not a valid header line: {b!r}" for b in bad_lines[:5]]
        ev += sorted(set(header_errors))[:10]
        findings.append(finding(
            "HDR-MALFORMED",
            "The message violates RFC 5322 / MIME structure; legitimate mail servers rarely produce this. "
            "Parsing continued safely and the problems are listed as evidence.", ev))

    encoded = sorted({name for name, raw in msg.raw_items() if "=?" in str(raw) and "?=" in str(raw)})
    if encoded:
        findings.append(finding(
            "HDR-ENCODED",
            "Some headers were RFC 2047 encoded; they are shown decoded so the analyst sees the real text.",
            [f"{n} (decoded)" for n in encoded]))

    info = {"mime_parts": parts, "defects": sorted(set(defects)), "invalid_header_lines": bad_lines[:5],
            "header_errors": sorted(set(header_errors))[:10], "encoded_headers": encoded}
    return msg, info, findings


def safe_header(msg: EmailMessage, name: str) -> str:
    try:
        v = msg.get(name)
        return "" if v is None else str(v)[:500]
    except Exception:
        try:
            raw = dict(msg.raw_items()).get(name, "")
            return str(raw)[:500]
        except Exception:
            return ""
