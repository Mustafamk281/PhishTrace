"""FR-5 Attachment hashes. Attachments are decoded in memory, hashed and inspected by their
first bytes only. They are never written to disk, opened, rendered or executed."""
from __future__ import annotations

import hashlib
from email.message import EmailMessage

from ..errors import EmlStructureError
from .findings import finding

RISKY_EXT = {"exe", "scr", "com", "bat", "cmd", "pif", "js", "jse", "vbs", "vbe", "wsf", "wsh", "ps1",
             "msi", "jar", "hta", "lnk", "iso", "img", "dll", "cpl", "reg", "apk", "sh"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppsm"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif",
           "zip", "csv", "odt"} | MACRO_EXT
HTML_EXT = {"html", "htm", "shtml", "xhtml", "svg"}

MAGIC = [
    (b"MZ", "exe", {"exe", "dll", "scr", "com", "cpl", "sys"}),
    (b"\x7fELF", "elf", set()),
    (b"%PDF", "pdf", {"pdf"}),
    (b"PK\x03\x04", "zip", {"zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "jar", "apk", "odt", "dotm", "xltm",
                             "xlam", "ppsm"}),
    (b"\xd0\xcf\x11\xe0", "ole", {"doc", "xls", "ppt", "msi"}),
    (b"\x89PNG", "png", {"png"}),
    (b"\xff\xd8\xff", "jpeg", {"jpg", "jpeg"}),
    (b"GIF8", "gif", {"gif"}),
    (b"{\\rtf", "rtf", {"rtf", "doc"}),
]


def sniff(data: bytes) -> str | None:
    for sig, label, _ in MAGIC:
        if data.startswith(sig):
            return label
    head = data[:512].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<script", b"<svg")):
        return "html"
    return None


def _compatible(detected: str | None, ext: str) -> bool:
    if detected is None:
        return True  # unknown / plain data — no claim either way
    if detected == "html":
        return ext in HTML_EXT
    for _, label, exts in MAGIC:
        if label == detected:
            return ext in exts
    return True


def analyze_attachments(msg: EmailMessage, max_attachments: int = 25) -> tuple[dict, list[dict]]:
    findings: list[dict] = []
    items = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = part.get_content_disposition()
        filename = part.get_filename()
        if disposition != "attachment" and not filename:
            continue
        if len(items) >= max_attachments:
            raise EmlStructureError(f"Too many attachments (limit {max_attachments}).")
        try:
            data = part.get_payload(decode=True) or b""
        except Exception:
            data = b""
        name = (filename or "(unnamed)").strip()[:200]
        lowered = name.lower().rstrip(". ")
        exts = [e for e in lowered.split(".")[1:] if e]
        ext = exts[-1] if exts else ""
        detected = sniff(data)
        flags = []

        if len(exts) >= 2 and exts[-2] in DOC_EXT and (ext in RISKY_EXT or ext in HTML_EXT):
            flags.append("ATT-DOUBLE-EXT")
            findings.append(finding("ATT-DOUBLE-EXT",
                                    f"'{name}' pretends to be a .{exts[-2]} file but really is .{ext}.",
                                    f"{name} sha256={hashlib.sha256(data).hexdigest()}"))
        if ext in RISKY_EXT or detected in ("exe", "elf"):
            flags.append("ATT-RISKY-EXT")
            findings.append(finding("ATT-RISKY-EXT",
                                    f"'{name}' is an executable/script type that can run code when opened.",
                                    f"{name} detected={detected or 'unknown'}"))
        if ext in MACRO_EXT:
            flags.append("ATT-MACRO")
            findings.append(finding("ATT-MACRO", f"'{name}' is a macro-enabled Office document.", name))
        if ext and not _compatible(detected, ext):
            flags.append("ATT-TYPE-MISMATCH")
            findings.append(finding("ATT-TYPE-MISMATCH",
                                    f"'{name}' has extension .{ext} but its content looks like {detected}.",
                                    f"{name}: extension={ext}, magic={detected}"))
        if ext in HTML_EXT or detected == "html":
            flags.append("ATT-HTML")
            findings.append(finding("ATT-HTML",
                                    "HTML attachments open a local web page, often a fake login form.", name))

        items.append({
            "filename": name, "declared_type": part.get_content_type(), "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "md5": hashlib.md5(data).hexdigest(),
            "detected_type": detected, "extension": ext, "flags": flags,
        })
    return {"count": len(items), "items": items}, findings
