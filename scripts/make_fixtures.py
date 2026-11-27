"""Generate the safe, synthetic test fixtures (architecture layer 5).

Safety rules for all fixtures:
* Only reserved domains (*.example, example.com/.net/.org — RFC 2606) and documentation IP
  ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 — RFC 5737) are used.
* "Malicious" attachments are harmless bytes that only *look* like executables (an 'MZ' prefix
  followed by text). Nothing in this folder can run.
* Well-known shortener names (bit.ly) appear only as text; the system never fetches URLs.

Run:  python scripts/make_fixtures.py   (writes fixtures/*.eml and fixtures/corpus/*)
"""
from __future__ import annotations

import base64
import hashlib
import json
import random
from email.message import EmailMessage
from email.utils import format_datetime
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures"
CORPUS = FIX / "corpus"

T0 = datetime(2026, 10, 20, 9, 15, 0, tzinfo=timezone.utc)


def _h(text: str) -> int:
    """Deterministic (unlike hash()) so fixtures are byte-identical on every run."""
    return int(hashlib.sha256(text.encode()).hexdigest()[:12], 16)


def received(frm: str, ip: str, by: str, when: datetime) -> str:
    return f"from {frm} ({frm} [{ip}]) by {by} with ESMTPS id {_h(frm + by) % 10**8:08d}; {format_datetime(when)}"


def base(subject: str, from_: str, to: str = "student@unimail.example", when: datetime = T0,
         hops: list[tuple[str, str, str, int]] | None = None, auth: str | None = None,
         msgid: str | None = None, reply_to: str | None = None, return_path: str | None = None) -> EmailMessage:
    m = EmailMessage()
    if return_path:
        m["Return-Path"] = return_path
    # Received headers: newest first (as real servers prepend them)
    hops = hops or []
    for frm, ip, by, offset in reversed(hops):
        m["Received"] = received(frm, ip, by, when + timedelta(seconds=offset))
    if auth:
        m["Authentication-Results"] = auth
    m["From"] = from_
    m["To"] = to
    if reply_to:
        m["Reply-To"] = reply_to
    m["Subject"] = subject
    m["Date"] = format_datetime(when)
    m["Message-ID"] = msgid or f"<{_h(subject + from_) % 10**12}@{from_.split('@')[-1].strip('>')}>"
    m["MIME-Version"] = "1.0"
    return m


def fix_boundaries(msg: EmailMessage, name: str) -> None:
    """The email library picks random MIME boundaries; fix them so fixtures (and the SHA-256
    evidence hashes quoted in the reports) are byte-identical on every run."""
    for i, part in enumerate(p for p in msg.walk() if p.is_multipart()):
        part.set_boundary(f"mf-boundary-{i}-{_h(name) % 10**10:010d}")


def write(name: str, msg: EmailMessage | bytes, folder: Path = FIX) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    if isinstance(msg, EmailMessage):
        fix_boundaries(msg, name)
    data = msg if isinstance(msg, bytes) else msg.as_bytes()
    (folder / name).write_bytes(data)


LEGIT_HOPS = [("mail-out.securebank.example", "198.51.100.10", "mx1.unimail.example", 2),
              ("mx1.unimail.example", "192.0.2.25", "inbox.unimail.example", 4)]
PASS_AUTH = ("mx1.unimail.example; spf=pass smtp.mailfrom=securebank.example; "
             "dkim=pass header.d=securebank.example; dmarc=pass header.from=securebank.example")


def fixtures() -> None:
    # ---------------------------------------------------------------- T1 legit
    m = base("Your October account statement is ready", "SecureBank <statements@securebank.example>",
             hops=LEGIT_HOPS, auth=PASS_AUTH, return_path="<bounce@securebank.example>",
             msgid="<stmt-2026-10@securebank.example>")
    m.set_content("Dear customer,\n\nYour monthly statement is available in online banking at "
                  "https://www.securebank.example/statements\n\nSecureBank customer care")
    m.add_alternative("<html><body><p>Dear customer,</p><p>Your monthly statement is available in "
                      "<a href=\"https://www.securebank.example/statements\">www.securebank.example/statements</a>.</p>"
                      "<p>SecureBank customer care</p></body></html>", subtype="html")
    write("t1_legit_statement.eml", m)

    m = base("Lab 5 handout attached", "Dr. Ayesha Malik <ayesha.malik@unimail.example>",
             hops=[("smtp.unimail.example", "192.0.2.40", "mx1.unimail.example", 1)],
             auth="mx1.unimail.example; spf=pass smtp.mailfrom=unimail.example; dkim=pass header.d=unimail.example; "
                  "dmarc=pass header.from=unimail.example", return_path="<ayesha.malik@unimail.example>")
    m.set_content("Hi class,\n\nPlease find the Lab 5 handout attached. Submit on the portal: "
                  "https://portal.unimail.example/courses/is-lab\n\nRegards")
    m.add_attachment(b"%PDF-1.4\n% synthetic test pdf\n1 0 obj << >> endobj\ntrailer << >>\n%%EOF\n",
                     maintype="application", subtype="pdf", filename="Lab5_handout.pdf")
    write("t1_legit_with_attachment.eml", m)

    # ---------------------------------------------------------------- T1 phish
    m = base("Unusual sign-in activity on your account", "SecureBank Support <alerts@secur3bank.example>",
             hops=[("vps-17.cheaphost.example", "203.0.113.45", "mx1.unimail.example", 3)],
             auth="mx1.unimail.example; spf=fail smtp.mailfrom=secur3bank.example; dkim=none; "
                  "dmarc=fail header.from=secur3bank.example",
             reply_to="recovery-team@mailbox-drop.example", return_path="<bounce@cheaphost.example>")
    m.set_content("We detected unusual sign-in activity. Verify your account within 24 hours or your "
                  "account will be suspended: http://203.0.113.45/securebank/login")
    m.add_alternative("<html><body><p>We detected <b>unusual sign-in activity</b>.</p>"
                      "<p>Please <a href=\"http://203.0.113.45/securebank/login\">https://www.securebank.example/login</a> "
                      "to verify your account within 24 hours or your account will be suspended.</p>"
                      "<p><a href=\"https://bit.ly/3xSecure\">Contact support</a></p></body></html>", subtype="html")
    write("t1_phish_credential.eml", m)

    m = base("Invoice #88213 overdue - payment required", "Accounts <billing@vendor-payments.example>",
             hops=[("unknown", "203.0.113.77", "mx1.unimail.example", 5)],
             auth="mx1.unimail.example; spf=softfail smtp.mailfrom=vendor-payments.example; dkim=fail "
                  "header.d=vendor-payments.example; dmarc=fail header.from=vendor-payments.example")
    m.set_content("Please review the attached overdue invoice and update your payment details today.")
    m.add_attachment(b"MZ\x90\x00 harmless synthetic test bytes - not a real program", maintype="application",
                     subtype="octet-stream", filename="Invoice_88213.pdf.exe")
    m.add_attachment(b"PK\x03\x04 synthetic docm placeholder", maintype="application",
                     subtype="vnd.ms-word.document.macroEnabled.12", filename="Payment_Form.docm")
    # A ".pdf" whose bytes are actually a ZIP archive (content/extension mismatch).
    m.add_attachment(b"PK\x03\x04 synthetic zip placeholder", maintype="application", subtype="pdf",
                     filename="Remittance.pdf")
    write("t1_phish_attachment.eml", m)

    # ---------------------------------------------------------------- T2 malformed
    raw = (b"Received: from relay.example.net by mx1.unimail.example; Thu, 99 Foo 2026 25:61:00 +0000\r\n"
           b"From: \"Broken Sender\" <broken@relay.example.net\r\n"
           b"To: student@unimail.example\r\n"
           b"This line has no colon and is not a header\r\n"
           b"Subject: =?utf-8?Q?malformed=ZZheaders?=\r\n"
           b"Date: not-a-real-date\r\n"
           b"Content-Type: multipart/mixed; boundary=\"missing-boundary\"\r\n"
           b"\r\n"
           b"Body without the declared MIME boundary.\r\n")
    write("t2_malformed_headers.eml", raw)
    write("t2_not_an_email.eml", b"just some random text\nwith no headers at all\n")
    write("t2_binary_disguised.eml", b"MZ\x90\x00\x03\x00\x00\x00 synthetic test bytes - pretending to be .eml")

    # ---------------------------------------------------------------- T3 encoded
    m = base("Ihr Konto wurde aktualisiert – Bestätigung", "Unimail Notifications <notify@unimail.example>",
             hops=[("smtp.unimail.example", "192.0.2.40", "mx1.unimail.example", 1)],
             auth="mx1.unimail.example; spf=pass smtp.mailfrom=unimail.example; dkim=pass header.d=unimail.example; "
                  "dmarc=pass header.from=unimail.example", return_path="<notify@unimail.example>")
    m.set_content("Hallo,\n\nIhre Einstellungen wurden gespeichert. Grüße aus Lahore — سلام\n"
                  "https://portal.unimail.example/settings\n", charset="utf-8", cte="base64")
    write("t3_legit_encoded_utf8.eml", m)

    # Phishing that hides behind encoding: base64 subject, Cyrillic homoglyph display name,
    # quoted-printable HTML with HTML-entity-obfuscated link text and a punycode host.
    m = base("Urgent action required: confirm your password", "Sеcurеbаnk Security <security@xn--scurbnk-6fg4bd.example>",
             hops=[("mail.xn--scurbnk-6fg4bd.example", "203.0.113.90", "mx1.unimail.example", 2)],
             auth="mx1.unimail.example; spf=fail smtp.mailfrom=xn--scurbnk-6fg4bd.example; dkim=none; "
                  "dmarc=fail header.from=xn--scurbnk-6fg4bd.example")
    m.set_content("Confirm your password now.")
    m.add_alternative("<html><body><p>Urgent action required: confirm your password.</p>"
                      "<a href=\"https://xn--scurbnk-6fg4bd.example/verify\">&#115;&#101;&#99;&#117;&#114;&#101;"
                      "bank.example/verify</a></body></html>", subtype="html", cte="quoted-printable")
    # Force a base64 encoded-word Subject (the library would otherwise write it in plain ASCII).
    enc = "=?UTF-8?B?" + base64.b64encode("Urgent action required: confirm your password".encode()).decode() + "?="
    fix_boundaries(m, "t3_phish_encoded.eml")
    write("t3_phish_encoded.eml", m.as_bytes().replace(
        b"Subject: Urgent action required: confirm your password", b"Subject: " + enc.encode()))

    # ---------------------------------------------------------------- T4 misleading links
    m = base("Shared document: Q4 budget review", "Drive Share <share@docs-share.example>",
             hops=[("out.docs-share.example", "198.51.100.66", "mx1.unimail.example", 2)],
             auth="mx1.unimail.example; spf=pass smtp.mailfrom=docs-share.example; dkim=pass header.d=docs-share.example; "
                  "dmarc=pass header.from=docs-share.example")
    m.set_content("A document was shared with you.")
    m.add_alternative(
        "<html><body><p>A document was shared with you.</p><ul>"
        "<li><a href=\"https://securebank.example.account-verify.login-check.docs-share.example/open\">Open document</a></li>"
        "<li><a href=\"https://www.securebank.example@198.51.100.66/doc\">https://www.securebank.example/doc</a></li>"
        "<li><a href=\"https://unimail-login.example/sso\">portal.unimail.example</a></li>"
        "<li><a href=\"https://tinyurl.com/q4budget\">View in browser</a></li>"
        "<li><a href=\"https://files.docs-share.top/q4.zip\">Download</a></li>"
        "</ul></body></html>", subtype="html")
    write("t4_misleading_links.eml", m)

    # ---------------------------------------------------------------- T5 duplicates
    # Same Message-ID as the T1 statement, but altered body (re-send / tampering scenario).
    m = base("Your October account statement is ready", "SecureBank <statements@securebank.example>",
             hops=LEGIT_HOPS, auth=PASS_AUTH, return_path="<bounce@securebank.example>",
             msgid="<stmt-2026-10@securebank.example>")
    m.set_content("Dear customer,\n\nYour monthly statement is available in online banking at "
                  "https://www.securebank.example/statements\n\n(Resent copy)\nSecureBank customer care")
    write("t5_same_msgid_altered.eml", m)

    # ---------------------------------------------------------------- timeline anomaly
    m = base("Meeting notes", "Hamza Iqbal <hamza@partner.example>",
             hops=[("mail.partner.example", "198.51.100.20", "relay.partner.example", 0),
                   ("relay.partner.example", "198.51.100.21", "mx1.unimail.example", -7200),
                   ("mx1.unimail.example", "192.0.2.25", "inbox.unimail.example", 9000)],
             auth="mx1.unimail.example; spf=pass smtp.mailfrom=partner.example; dkim=pass header.d=partner.example; "
                  "dmarc=pass header.from=partner.example")
    m.set_content("Notes from today's meeting are below.\n- Item 1\n- Item 2\n")
    write("timeline_clock_anomaly.eml", m)

    # HTML attachment credential page (no Received, no auth headers)
    m = base("Voicemail received (0:42)", "Voicemail <noreply@voice-msg.example>")
    m.set_content("You have a new voicemail. Open the attachment to listen.")
    m.add_attachment(b"<!doctype html><html><body><form action='https://collect.voice-msg.example/'>"
                     b"<input name='password'></form></body></html>", maintype="text", subtype="html",
                     filename="voicemail_0042.html")
    write("phish_html_attachment.eml", m)


# ======================================================================= corpus
LEGIT_SENDERS = [("SecureBank", "securebank.example"), ("Unimail IT", "unimail.example"),
                 ("Library", "library.unimail.example"), ("Partner Co", "partner.example"),
                 ("Newsletter", "news.example.org")]
PHISH_DOMAINS = ["secur3bank.example", "securebank-alerts.example", "unimai1.example", "paypa1-billing.example",
                 "micros0ft-support.example", "account-check.example"]


def corpus(n_legit: int = 30, n_phish: int = 30, seed: int = 2026) -> None:
    """Labelled evaluation corpus for FP / FN / latency measurement (scripts/evaluate.py)."""
    rng = random.Random(seed)
    manifest = []
    for i in range(n_legit):
        name, dom = rng.choice(LEGIT_SENDERS)
        when = T0 + timedelta(hours=i)
        m = base(rng.choice(["Weekly update", "Your receipt", "Reminder: class schedule", "Library due date",
                             "Statement available"]) + f" #{i}", f"{name} <info@{dom}>", when=when,
                 hops=[(f"out.{dom}", f"198.51.100.{10 + i}", "mx1.unimail.example", rng.randint(1, 30))],
                 auth=f"mx1.unimail.example; spf=pass smtp.mailfrom={dom}; dkim=pass header.d={dom}; "
                      f"dmarc=pass header.from={dom}", return_path=f"<bounce@{dom}>")
        link = f"https://{dom}/item/{i}"
        m.set_content(f"Hello,\n\nDetails are at {link}\n\nThanks")
        if rng.random() < 0.5:
            m.add_alternative(f"<html><body><p>Hello,</p><p><a href=\"{link}\">{dom}/item/{i}</a></p></body></html>",
                              subtype="html")
        if rng.random() < 0.3:
            m.add_attachment(b"%PDF-1.4 synthetic\n%%EOF", maintype="application", subtype="pdf",
                             filename=f"document_{i}.pdf")
        fname = f"legit_{i:02d}.eml"
        write(fname, m, CORPUS)
        manifest.append({"file": fname, "label": "legit"})

    for i in range(n_phish):
        dom = rng.choice(PHISH_DOMAINS)
        when = T0 + timedelta(hours=i, minutes=30)
        style = i % 5
        spf, dkim, dmarc = rng.choice([("fail", "none", "fail"), ("softfail", "fail", "fail"),
                                       ("pass", "none", "fail"), ("pass", "pass", "pass")])
        auth = (f"mx1.unimail.example; spf={spf} smtp.mailfrom={dom}; dkim={dkim} header.d={dom}; "
                f"dmarc={dmarc} header.from={dom}")
        m = base(rng.choice(["Verify your account", "Unusual sign-in activity", "Payment failed",
                             "Your account has been locked", "Action required"]) + f" #{i}",
                 f"{rng.choice(['SecureBank Support', 'IT Helpdesk', 'Billing Team'])} <alert@{dom}>", when=when,
                 hops=[(f"host{i}.cheap.example", f"203.0.113.{10 + i}", "mx1.unimail.example", rng.randint(1, 60))],
                 auth=auth, reply_to=f"collect{i}@dropbox-mail.example" if rng.random() < 0.5 else None)
        if style == 0:
            m.set_content(f"Verify your account within 24 hours: http://203.0.113.{10 + i}/login")
        elif style == 1:
            m.set_content("Click the secure link.")
            m.add_alternative(f"<a href=\"https://{dom}/verify\">https://www.securebank.example/verify</a>",
                              subtype="html")
        elif style == 2:
            m.set_content("See attached invoice.")
            m.add_attachment(b"MZ synthetic harmless", maintype="application", subtype="octet-stream",
                             filename=f"invoice_{i}.pdf.exe")
        elif style == 3:
            m.set_content(f"Your account has been locked. Restore access: https://bit.ly/x{i}")
        else:
            # a deliberately subtle phish: only a look-alike sender, otherwise clean
            m.set_content(f"Please review the policy update at https://{dom}/policy")
        fname = f"phish_{i:02d}.eml"
        write(fname, m, CORPUS)
        manifest.append({"file": fname, "label": "phishing"})

    # ------------------------------------------------------------------ hard cases
    # Honest edge cases that a header/URL rule engine is EXPECTED to struggle with.
    # They keep the evaluation realistic instead of reporting a meaningless 100%.
    hard = []
    # 1. Business-email-compromise from a genuinely compromised internal account: auth passes, no links.
    m = base("Quick favour", "Dr. Ayesha Malik <ayesha.malik@unimail.example>",
             hops=[("smtp.unimail.example", "192.0.2.40", "mx1.unimail.example", 1)],
             auth="mx1.unimail.example; spf=pass smtp.mailfrom=unimail.example; dkim=pass header.d=unimail.example; "
                  "dmarc=pass header.from=unimail.example")
    m.set_content("Are you free? I need you to buy 5 gift cards for a student event and send me the codes. "
                  "Keep this between us for now.")
    hard.append(("hard_phish_bec_compromised.eml", m, "phishing"))
    # 2. Phish sent through a legitimate bulk-mail service: auth passes for the ESP, link to a
    #    newly registered lookalike-free domain.
    m = base("Your parcel could not be delivered", "Parcel Service <notify@parcel-tracking.example>",
             hops=[("out.bulkmailer.example", "198.51.100.99", "mx1.unimail.example", 2)],
             auth="mx1.unimail.example; spf=pass smtp.mailfrom=bulkmailer.example; dkim=pass header.d=parcel-tracking.example; "
                  "dmarc=pass header.from=parcel-tracking.example")
    m.set_content("Pay the 2.99 redelivery fee: https://parcel-tracking.example/pay")
    hard.append(("hard_phish_clean_infrastructure.eml", m, "phishing"))
    # 3. Legitimate marketing newsletter that uses a URL shortener, plain http tracking and a reply-to helpdesk.
    m = base("Autumn sale - 20% off", "Campus Store <offers@store.unimail.example>",
             hops=[("out.store.unimail.example", "192.0.2.60", "mx1.unimail.example", 2)],
             auth="mx1.unimail.example; spf=pass smtp.mailfrom=store.unimail.example; dkim=pass header.d=unimail.example; "
                  "dmarc=pass header.from=store.unimail.example",
             reply_to="helpdesk@store-support.example")
    m.set_content("Shop now: https://bit.ly/campus-sale  Track: http://track.store.unimail.example/o/123")
    hard.append(("hard_legit_marketing_shortener.eml", m, "legit"))
    # 4. Legitimate internal notice with an account-security wording but a correct link.
    m = base("Password expiry reminder", "Unimail IT <it@unimail.example>",
             hops=[("smtp.unimail.example", "192.0.2.40", "mx1.unimail.example", 1)],
             auth="mx1.unimail.example; spf=pass smtp.mailfrom=unimail.example; dkim=pass header.d=unimail.example; "
                  "dmarc=pass header.from=unimail.example")
    m.set_content("Your password expires soon. Change it within 24 hours at https://portal.unimail.example/password "
                  "(IT will never ask you to confirm your password by email).")
    hard.append(("hard_legit_security_notice.eml", m, "legit"))
    for fname, msg, label in hard:
        write(fname, msg, CORPUS)
        manifest.append({"file": fname, "label": label, "hard_case": True})

    (CORPUS / "manifest.json").write_text(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    fixtures()
    corpus()
    print(f"Fixtures written to {FIX}")
