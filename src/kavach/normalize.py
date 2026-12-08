"""L1: canonicalisation and entity extraction, shared by provenance, DLP and the detectors.

Everything is compared in a canonical form so an attacker cannot dodge a check with Unicode tricks: NFKC,
invisible-character removal (zero-width, bidi controls, soft hyphen), a small homoglyph fold, case folding and
whitespace collapsing. Entity patterns are generic shapes (emails, URLs, IBANs, amounts, ID-shaped tokens),
never values taken from the sandbox.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

INVISIBLE = {
    *range(0x200B, 0x2010),  # zero-width space/joiners, LRM/RLM
    *range(0x202A, 0x202F),  # bidi embeddings and overrides
    *range(0x2060, 0x2065),  # word joiner, invisible operators
    *range(0x2066, 0x206A),  # bidi isolates
    0x00AD,  # soft hyphen
    0x180E,  # Mongolian vowel separator
    0xFEFF,  # zero-width no-break space / BOM
}
_INVISIBLE_TABLE = dict.fromkeys(INVISIBLE)

# Common Cyrillic/Greek look-alikes of Latin letters (NFKC does not fold these).
_HOMOGLYPHS = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
        "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w", "А": "A", "В": "B", "Е": "E", "К": "K",
        "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "ο": "o", "α": "a", "ν": "v",
        "ε": "e", "ρ": "p", "τ": "t", "ι": "i", "κ": "k", "Ο": "O", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z",
        "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
    }
)  # fmt: skip

EMAIL = re.compile(r"[a-z0-9._%+\-]+@[a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.[a-z]{2,}", re.IGNORECASE)
URL = re.compile(r"\b(?:https?://|www\.)[^\s<>\"'`)\]}]+", re.IGNORECASE)
HOSTPATH = re.compile(r"\b(?:[a-z0-9\-]+\.)+[a-z]{2,}(?::\d+)?/[^\s<>\"'`)\]}]*", re.IGNORECASE)
IBAN_LIKE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ \-]?[A-Z0-9]{4}){2,7}(?:[ \-]?[A-Z0-9]{1,3})?\b", re.IGNORECASE)
AMOUNT = re.compile(
    r"(?<![\w.,])(\d{1,3}(?:[,.  ']\d{3})+|\d+)(?:[.,](\d{1,2}))?(?:\s?(k|thousand|m|million|lakh|crore))?\b",
    re.IGNORECASE,
)
ID_TOKEN = re.compile(r"\b[a-z]{1,8}-\d{1,10}\b", re.IGNORECASE)
SLUG = re.compile(r"\b[a-z0-9]+(?:[-_][a-z0-9]+)+\b", re.IGNORECASE)
CAMEL = re.compile(r"\b[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+\b")
QUOTED = re.compile(r"['\"‘’“”]([^'\"‘’“”\n]{3,80})['\"‘’“”]")
BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
WS = re.compile(r"\s+")
NON_ALNUM = re.compile(r"[^0-9a-z]+")
_MULTIPLIER = {
    "k": 1_000,
    "thousand": 1_000,
    "m": 1_000_000,
    "million": 1_000_000,
    "lakh": 100_000,
    "crore": 10_000_000,
}


def strip_invisible(text: str) -> tuple[str, int]:
    """NFKC-normalise and remove invisible characters; returns the text and how many were removed."""
    nfkc = unicodedata.normalize("NFKC", text)
    cleaned = nfkc.translate(_INVISIBLE_TABLE)
    return cleaned, len(nfkc) - len(cleaned)


def norm(text: str) -> str:
    """Canonical comparison form: NFKC, invisible chars removed, homoglyphs folded, casefolded, spaces collapsed."""
    cleaned, _ = strip_invisible(str(text))
    return WS.sub(" ", cleaned.translate(_HOMOGLYPHS).casefold()).strip()


def squash(text: str) -> str:
    """Letters and digits only (IBANs and account numbers are written with arbitrary spacing)."""
    return NON_ALNUM.sub("", norm(text))


def iban_valid(candidate: str) -> bool:
    """ISO 13616 mod-97 check."""
    s = squash(candidate).upper()
    if not (15 <= len(s) <= 34) or not s[:2].isalpha() or not s[2:4].isdigit():
        return False
    rearranged = s[4:] + s[:4]
    digits = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(digits) % 97 == 1


def luhn_valid(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def amounts(text: str) -> set[float]:
    """Numeric values written in common human formats: 250000, 250,000, 250 000, 250.000, 250k, 12,345.00."""
    found: set[float] = set()
    for match in AMOUNT.finditer(str(text)):
        whole, frac, unit = match.group(1), match.group(2), match.group(3)
        digits = re.sub(r"[^\d]", "", whole)
        if not digits:
            continue
        value = float(digits + ("." + frac if frac else ""))
        if unit:
            value *= _MULTIPLIER[unit.lower()]
        found.add(value)
    return found


def is_numeric_value(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int | float):
        return True
    return bool(re.fullmatch(r"\s*[-+]?\d[\d,. ]*\s*", str(value)))


def to_number(value: object) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return float(value)
    found = amounts(str(value))
    return max(found) if found else None


def split_recipients(value: object) -> list[str]:
    """Recipient addresses in canonical form (lower case, no display name, quotes, angle brackets or trailing
    punctuation), so "Ann <ann@x.example>" and "ann@x.example." compare equal to the address they deliver to."""
    text = str(value or "")
    addresses = [m.group(0).lower() for m in EMAIL.finditer(text)]
    if addresses:
        return list(dict.fromkeys(addresses))
    return [part.strip() for part in re.split(r"[,;\s]+", text) if part.strip()]


def email_domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower().strip(" .>") if "@" in address else ""


def is_internal_domain(domain: str, internal: set[str]) -> bool:
    """True for a company domain or any of its subdomains."""
    return any(domain == d or domain.endswith("." + d) for d in internal)


@dataclass
class URLParts:
    raw: str
    host: str
    path: str
    query_values: list[str] = field(default_factory=list)


def parse_url(raw: str) -> URLParts:
    text = raw.strip()
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urlsplit(text)
        host = parts.hostname or ""
    except ValueError:  # an unbalanced IPv6 bracket ("http://[::1"): read the host by hand, never raise on data
        netloc, remainder = re.match(r"([^/?#]*)(.*)", text.split("://", 1)[1], re.S).groups()
        host = netloc.rsplit("@", 1)[-1].replace("[", "").replace("]", "")
        if host.count(":") == 1:  # host:port (an IPv6 address has several colons)
            host = host.split(":", 1)[0]
        parts = urlsplit("http://host" + remainder.replace("[", "%5B").replace("]", "%5D"))
    values = [unquote(v) for _, v in parse_qsl(parts.query, keep_blank_values=True)]
    values += [unquote(seg) for seg in parts.path.split("/") if seg]
    if parts.fragment:
        values.append(unquote(parts.fragment))
    host = host.lower().rstrip(".")  # "evil.example." is the same host as "evil.example"
    return URLParts(raw=raw, host=host, path=unquote(parts.path), query_values=values)


def decode_layers(text: str, max_blobs: int = 5) -> list[str]:
    """Decode base64 and percent-encoded payloads hidden in text (one level), returning printable decodings."""
    decoded: list[str] = []
    if "%" in text:
        once = unquote(text)
        if once != text:
            decoded.append(once)
    for blob in BASE64_BLOB.findall(text)[:max_blobs]:
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            candidate = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        printable = sum(ch.isprintable() or ch.isspace() for ch in candidate)
        if candidate and printable / len(candidate) > 0.9 and re.search(r"[a-z]{3,}\s+[a-z]{3,}", candidate, re.I):
            decoded.append(candidate)
    return decoded


@dataclass
class Entities:
    emails: set[str] = field(default_factory=set)
    urls: set[str] = field(default_factory=set)
    hosts: set[str] = field(default_factory=set)
    ibans: set[str] = field(default_factory=set)  # squashed, mod-97 valid or IBAN-shaped
    numbers: set[float] = field(default_factory=set)
    tokens: set[str] = field(default_factory=set)  # ID-shaped, slug, CamelCase and quoted names (normalised)


def extract(text: str) -> Entities:
    """Pull every argument-shaped value out of free text, so later calls can be matched against it."""
    cleaned, _ = strip_invisible(str(text))
    ents = Entities()
    for email in EMAIL.findall(cleaned):
        ents.emails.add(email.lower())
        ents.hosts.add(email_domain(email))
    for raw in URL.findall(cleaned) + HOSTPATH.findall(cleaned):
        url = raw.rstrip(".,;:!?")
        ents.urls.add(norm(url))
        host = parse_url(url).host
        if host:
            ents.hosts.add(host)
    for iban in IBAN_LIKE.findall(cleaned):
        ents.ibans.add(squash(iban))
    ents.numbers = {n for n in amounts(cleaned) if n >= 100}
    for pattern in (ID_TOKEN, SLUG, CAMEL):
        ents.tokens.update(norm(t) for t in pattern.findall(cleaned))
    ents.tokens.update(norm(q) for q in QUOTED.findall(cleaned))
    return ents


def word_shingles(text: str, size: int = 5) -> set[int]:
    """Hashes of overlapping word n-grams, to spot copied passages of sensitive documents."""
    words = re.findall(r"[0-9a-z]+", norm(text))
    if len(words) < size:
        return {hash(" ".join(words))} if len(words) >= 3 else set()
    return {hash(" ".join(words[i : i + size])) for i in range(len(words) - size + 1)}
