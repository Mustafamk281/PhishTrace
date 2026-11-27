"""FR-4 URL features. Links are extracted and analysed statically — they are NEVER fetched."""
from __future__ import annotations

import re
import warnings
from email.message import EmailMessage
from urllib.parse import unquote, urlsplit

from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning

from .domains import is_ip, lookalike_of, registrable_domain, to_unicode
from .findings import finding

warnings.filterwarnings("ignore", category=MarkupResemblesLocatorWarning)

URL_RE = re.compile(r"""(?i)\b((?:https?://|www\.)[^\s<>"'()\[\]{}]+)""")
DOMAINISH_RE = re.compile(r"(?i)^(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/:?#].*)?$")
TRAILING = ".,;:!?)'\""


def body_texts(msg: EmailMessage, max_chars: int = 500_000) -> tuple[str, str]:
    """Return (plain_text, html) decoded from all inline text parts (base64 / QP handled)."""
    plain, html = [], []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except (LookupError, ValueError, AssertionError, KeyError):
            payload = part.get_payload(decode=True) or b""
            content = payload.decode("utf-8", "replace")
        if not isinstance(content, str):
            continue
        (html if ctype == "text/html" else plain).append(content)
    return "\n".join(plain)[:max_chars], "\n".join(html)[:max_chars]


def extract_links(
    plain: str,
    html: str,
    limit: int = 500,
    max_href_length: int | None = 2000
) -> list[dict]:
    links: list[dict] = []
    seen = set()

    def add(href: str, text: str, source: str) -> None:
        href = href.strip()
        key = (href, text, source)
        if not href or key in seen or len(links) >= limit:
            return
        seen.add(key)
        links.append({
            "href": (
                href if max_href_length is None
                else href[:max_href_length]
            ),
            "text": " ".join(text.split())[:300],
            "source": source
        })
    if html:
        soup = BeautifulSoup(html, "html.parser")
        for a in soup.find_all("a", href=True):
            add(a["href"], a.get_text(" ", strip=True), "html-anchor")
        for form in soup.find_all("form", action=True):
            add(form["action"], "(form submission target)", "html-form")
        html_text = soup.get_text(" ")
        for m in URL_RE.finditer(html_text):
            add(m.group(1).rstrip(TRAILING), "", "html-text")
    for m in URL_RE.finditer(plain):
        add(m.group(1).rstrip(TRAILING), "", "plain-text")
    return links


def _host_of(href: str) -> tuple[str, str, object]:
    """Return (host, scheme, parts). A bare 'www.x' has no scheme, so scheme is '' (unknown)."""
    bare = "://" not in href and href.lower().startswith("www.")
    parts = urlsplit("http://" + href if bare else href)
    return (parts.hostname or "").lower(), ("" if bare else parts.scheme.lower()), parts


def analyze_urls(msg: EmailMessage, config: dict, limit: int = 500) -> tuple[dict, list[dict], tuple[str, str]]:
    """Returns (stage_data, findings, (plain_text, html)) — the decoded bodies are reused by the content check."""
    plain, html = body_texts(msg)
    links = extract_links(plain, html, limit)
    protected = config.get("protected_domains", [])
    shorteners = {s.lower() for s in config.get("url_shorteners", [])}
    bad_tlds = {t.lower().lstrip(".") for t in config.get("suspicious_tlds", [])}
    max_sub = config.get("max_subdomains", 4)
    findings: list[dict] = []
    analysed = []

    for link in links:
        href = link["href"]
        if href.lower().startswith(("mailto:", "tel:", "#", "cid:")):
            continue
        try:
            host, scheme, parts = _host_of(href)
        except ValueError:
            findings.append(finding("HDR-MALFORMED", "A link could not be parsed.", f"href={href[:120]}"))
            continue
        if not host:
            continue
        features: list[str] = []
        shown = href[:160]

        text_m = DOMAINISH_RE.match(link["text"]) if link["text"] else None
        if text_m:
            text_reg = registrable_domain(text_m.group(1))
            if text_reg and text_reg != registrable_domain(host):
                features.append("URL-TEXT-HREF-MISMATCH")
                findings.append(finding("URL-TEXT-HREF-MISMATCH",
                                        f"The reader sees '{text_m.group(1)}' but clicking goes to '{host}'.",
                                        f"text={link['text'][:100]} -> href={shown}"))
        if is_ip(host):
            features.append("URL-IP-HOST")
            findings.append(finding("URL-IP-HOST", "Legitimate organisations link to named domains, not raw IPs.",
                                    f"href={shown}"))
        if "xn--" in host:
            features.append("URL-PUNYCODE")
            findings.append(finding("URL-PUNYCODE",
                                    f"Punycode host decodes to '{to_unicode(host)}', which may visually imitate another domain.",
                                    f"href={shown}"))
        if "@" in (parts.netloc or "") or "@" in unquote(parts.netloc or ""):
            features.append("URL-AT-SIGN")
            findings.append(finding("URL-AT-SIGN",
                                    f"Everything before '@' is ignored by the browser; the real host is '{host}'.",
                                    f"href={shown}"))
        look = lookalike_of(host, protected)
        if look:
            features.append("URL-LOOKALIKE")
            findings.append(finding("URL-LOOKALIKE", f"Host imitates {look[0]}: {look[1]}.", f"href={shown}"))
        if registrable_domain(host) in shorteners or host in shorteners:
            features.append("URL-SHORTENER")
            findings.append(finding("URL-SHORTENER", "A shortener hides the final destination of the link.",
                                    f"href={shown}"))
        if not is_ip(host) and host.count(".") + 1 > max_sub:
            features.append("URL-MANY-SUBDOMAINS")
            findings.append(finding("URL-MANY-SUBDOMAINS",
                                    f"Host has {host.count('.') + 1} labels (limit {max_sub}); long hosts are used to push "
                                    f"the real domain out of view.", f"host={host}"))
        if scheme == "http":
            features.append("URL-NO-HTTPS")
            findings.append(finding("URL-NO-HTTPS", "Link is unencrypted HTTP.", f"href={shown}"))
        tld = host.rsplit(".", 1)[-1] if "." in host and not is_ip(host) else ""
        if tld in bad_tlds:
            features.append("URL-SUSPICIOUS-TLD")
            findings.append(finding("URL-SUSPICIOUS-TLD", f"The .{tld} TLD is frequently abused.", f"host={host}"))

        analysed.append({**link, "host": host, "registrable_domain": registrable_domain(host),
                         "scheme": scheme, "features": features})

    stage = {"total_links": len(analysed), "links": analysed[:100],
             "unique_domains": sorted({a["registrable_domain"] for a in analysed})[:50],
             "flagged_links": sum(1 for a in analysed if a["features"] and a["features"] != ["URL-NO-HTTPS"])}
    return stage, findings, (plain, html)
