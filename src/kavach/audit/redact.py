"""Withheld argument values in audit records (ADR-032).

An audit trail that keeps a leaked salary or an API key in clear becomes the next leak. The decision engine marks the
arguments that carry such data (kavach.decision.DecisionEngine.sensitive_args); this module replaces their values in
the audit record by a marker with the value's length and an HMAC-SHA256 under a key derived from the audit key
material. Equal values give equal digests, so an investigator can follow a value across records, and whoever holds
the key material can check whether a known value appears in a log (`kavach audit match`), but the log alone never
discloses it. A URL keeps its scheme and host.
"""

from __future__ import annotations

import hashlib
import hmac
import json

from kavach.normalize import parse_url

MARK = "hmac-sha256:"


def digest(value: object, key: bytes) -> str:
    """The digest a withheld value carries (the first 128 bits of the HMAC, hex)."""
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def withhold(args: dict, sensitive: dict[str, str], url_args: tuple[str, ...], key: bytes) -> dict:
    out = {}
    for name, value in args.items():
        why = sensitive.get(name)
        if not why:
            out[name] = value
            continue
        marker = f"[withheld: {why}; {len(str(value))} chars; {MARK}{digest(value, key)}]"
        host = parse_url(str(value)).host if name in url_args else ""
        out[name] = f"{host}/{marker}" if host else marker
    return out
