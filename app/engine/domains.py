"""Domain helpers: registrable domain, look-alike and homoglyph detection."""
from __future__ import annotations

import ipaddress
import unicodedata

# Small built-in list of multi-label public suffixes (enough for a local lab; documented limitation).
MULTI_SUFFIXES = {"co.uk", "ac.uk", "org.uk", "gov.uk", "com.pk", "edu.pk", "gov.pk", "org.pk",
                  "net.pk", "com.au", "co.in", "co.jp", "com.br", "co.za"}

# Characters commonly substituted to imitate Latin letters.
HOMOGLYPHS = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s", "|": "l",
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "һ": "h", "ӏ": "l", "ո": "n",
    # Greek
    "α": "a", "ο": "o", "ρ": "p", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "τ": "t", "υ": "u",
}
MULTI_GLYPHS = {"rn": "m", "vv": "w", "cl": "d"}


def to_unicode(host: str) -> str:
    """Decode punycode labels (xn--) so homoglyphs become visible."""
    out = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                out.append(label.encode("ascii").decode("idna"))
                continue
            except (UnicodeError, ValueError):
                pass
        out.append(label)
    return ".".join(out)


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        pass
    # Decimal / hex encoded IPv4 such as http://3405803826/ or 0xCB007105
    h = host.lower()
    if h.isdigit() and 0 < int(h) < 2**32:
        return True
    if h.startswith("0x"):
        try:
            return 0 < int(h, 16) < 2**32
        except ValueError:
            return False
    return False


def registrable_domain(host: str) -> str:
    host = (host or "").strip().strip(".").lower()
    if not host or is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def skeleton(text: str) -> str:
    """Map a string to a 'visual skeleton' so paypa1 / pаypal / paypaI compare equal to paypal."""
    t = unicodedata.normalize("NFKC", text.lower())
    t = "".join(HOMOGLYPHS.get(ch, ch) for ch in t)
    for multi, single in MULTI_GLYPHS.items():
        t = t.replace(multi, single)
    return t


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def has_mixed_script(text: str) -> bool:
    """True if Latin letters are mixed with Cyrillic or Greek letters (classic homoglyph trick)."""
    scripts = set()
    for ch in text:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if name.startswith("LATIN"):
            scripts.add("latin")
        elif name.startswith("CYRILLIC"):
            scripts.add("cyrillic")
        elif name.startswith("GREEK"):
            scripts.add("greek")
    return "latin" in scripts and len(scripts) > 1


def brand_label(domain: str) -> str:
    """'securebank.example' -> 'securebank'; 'nu.edu.pk' -> 'nu'."""
    reg = registrable_domain(domain)
    return reg.split(".")[0]


def lookalike_of(host: str, protected: list[str]) -> tuple[str, str] | None:
    """Return (protected_domain, reason) if host imitates a protected domain, else None.

    A host that *is* the protected domain (or a subdomain of it) is never a look-alike.
    """
    if not host or is_ip(host):
        return None
    host = host.lower().strip(".")
    uni = to_unicode(host)
    reg = registrable_domain(uni)
    for p in protected:
        p = p.lower().strip(".")
        if host == p or host.endswith("." + p):
            return None
    for p in protected:
        p = p.lower().strip(".")
        p_label = brand_label(p)
        reg_label = reg.split(".")[0]
        if skeleton(reg) == skeleton(p) and reg != p:
            return p, f"'{reg}' is visually identical to '{p}' (character substitution)"
        if skeleton(reg_label) == skeleton(p_label) and reg != p:
            return p, f"'{reg}' uses the brand name of '{p}' on a different domain"
        if len(p_label) >= 5 and levenshtein(skeleton(reg_label), skeleton(p_label)) == 1:
            return p, f"'{reg}' differs from '{p}' by one character"
        if len(p_label) >= 5 and p_label in skeleton(uni) and reg != p:
            return p, f"brand '{p_label}' appears inside unrelated domain '{reg}'"
    return None
