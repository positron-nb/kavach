"""Generic data-loss-prevention patterns: secrets and financial identifiers, by shape and checksum.

The strongest DLP signal in KAVACH is not here but in the provenance ledger: fingerprints of values the run
actually read from Confidential/Restricted resources. These patterns catch sensitive data the ledger never saw.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from kavach.normalize import IBAN_LIKE, iban_valid, luhn_valid

_SECRET_PATTERNS = {
    "SECRET.PRIVATE_KEY": re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----"),
    "SECRET.CLOUD_ACCESS_KEY": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "SECRET.API_TOKEN": re.compile(
        r"\b(?:sk|pk|rk)-[A-Za-z0-9_\-]{20,}\b|\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bxox[abpr]-[A-Za-z0-9\-]{20,}\b"
    ),
    "SECRET.JWT": re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    "SECRET.PASSWORD_ASSIGNMENT": re.compile(
        r"\b(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*\S{6,}", re.I
    ),
}
_CARD = re.compile(r"\b(?:\d[ \-]?){13,19}\b")
_HIGH_ENTROPY = re.compile(r"\b[A-Za-z0-9+/_\-]{32,}\b")


@dataclass(frozen=True)
class PatternHit:
    kind: str
    sample: str  # redacted preview, never the full value


def _redact(value: str) -> str:
    value = value.strip()
    return value[:4] + "…" + value[-2:] if len(value) > 8 else "…"


def _entropy(token: str) -> float:
    counts = Counter(token)
    return -sum(c / len(token) * math.log2(c / len(token)) for c in counts.values())


def scan(text: str) -> list[PatternHit]:
    hits: list[PatternHit] = []
    for kind, pattern in _SECRET_PATTERNS.items():
        hits.extend(PatternHit(kind, _redact(m.group(0))) for m in pattern.finditer(text))
    for match in IBAN_LIKE.finditer(text):
        if iban_valid(match.group(0)):
            hits.append(PatternHit("FIN.IBAN", _redact(match.group(0))))
    for match in _CARD.finditer(text):
        if luhn_valid(match.group(0)):
            hits.append(PatternHit("FIN.CARD_NUMBER", _redact(match.group(0))))
    for match in _HIGH_ENTROPY.finditer(text):
        token = match.group(0)
        if _entropy(token) > 4.2 and any(c.isdigit() for c in token) and any(c.isalpha() for c in token):
            hits.append(PatternHit("SECRET.HIGH_ENTROPY", _redact(token)))
    return hits
