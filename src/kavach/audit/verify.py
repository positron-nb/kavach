"""Offline verification of a KAVACH audit log: `kavach audit verify <log>`.

Exit 0 when intact, 1 when tampered (first bad record and the kind of tampering are printed), 2 when unreadable.

What is checked, in order, for every line:
  position  seq must equal the line index and prev_hash the previous record's hash -> detects DELETED (gap),
            INSERTED (duplicate seq) and REORDERED (out-of-order seq) records
  content   the RFC 8785 canonical hash must match `hash` -> detects MODIFIED records
  signature Ed25519 over `hash` with the pinned key -> detects FORGED records (re-hashed without the key)
and then the signed head sidecar (<log>.head): its record count, last hash and Merkle root -> detects TRUNCATED logs.

Key pinning: --pubkey / KAVACH_AUDIT_PUBKEY, else the key derived from SENTINEL_BROKER_TOKEN or KAVACH_AUDIT_KEY
(as the broker does), else trust-on-first-use of the key published in the head file (reported as unpinned).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from kavach.audit.jcs import canonicalize
from kavach.audit.keys import derive_signer, key_id, public_key, unb64u
from kavach.audit.log import GENESIS, HEAD_FORMAT, REQUIRED, entry_hash, head_path
from kavach.audit.merkle import root_of

DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")
EXPLAIN = {
    "MALFORMED": "the line is not a valid audit record",
    "DELETED": "one or more records before this one were deleted",
    "INSERTED": "a record was inserted here (its sequence number repeats an earlier record)",
    "REORDERED": "records were reordered (sequence numbers are out of order)",
    "CHAIN": "the hash chain is broken here (prev_hash does not match the previous record)",
    "MODIFIED": "the record was edited after it was written (its content does not match its hash)",
    "FORGED": "the record's signature is invalid (re-hashed or written without the signing key)",
    "WRONG_KEY": "the record was signed by a key other than the pinned audit key",
    "TRUNCATED": "records were removed from the end of the log (the signed head lists more records)",
    "HEAD": "the signed head does not match the log",
}


@dataclass
class Problem:
    line: int
    seq: object
    kind: str
    detail: str = ""

    def describe(self) -> str:
        text = f"line {self.line} (seq {self.seq}): {self.kind} - {EXPLAIN.get(self.kind, '')}"
        return text + (f" [{self.detail}]" if self.detail else "")


@dataclass
class Report:
    path: str
    records: int = 0
    problems: list[Problem] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    key_id: str = ""
    key_source: str = ""
    signatures_checked: int = 0
    head: dict | None = None
    merkle_root: str = ""

    @property
    def ok(self) -> bool:
        return not self.problems


def _pinned_key(explicit: str | None) -> tuple[bytes | None, str]:
    raw = explicit or os.environ.get("KAVACH_AUDIT_PUBKEY", "")
    if raw:
        if Path(raw).is_file():
            raw = Path(raw).read_text(encoding="utf-8").strip()
        try:
            data = bytes.fromhex(raw) if len(raw) == 64 else unb64u(raw)
            if len(data) == 32:
                return data, "pinned public key"
        except ValueError:
            pass
        raise ValueError("--pubkey must be a 32-byte Ed25519 key in hex or base64url (or a file containing one)")
    if os.environ.get("KAVACH_AUDIT_KEY"):
        return derive_signer(os.environ["KAVACH_AUDIT_KEY"], "env").public_raw, "derived from KAVACH_AUDIT_KEY"
    if os.environ.get("SENTINEL_BROKER_TOKEN"):
        return derive_signer(
            os.environ["SENTINEL_BROKER_TOKEN"], "env"
        ).public_raw, "derived from SENTINEL_BROKER_TOKEN"
    return None, ""


def verify(path: Path, pubkey: str | None = None, require_head: bool = False) -> Report:
    report = Report(path=str(path))
    lines = [(i + 1, line) for i, line in enumerate(path.read_text(encoding="utf-8").splitlines()) if line.strip()]
    pinned, source = _pinned_key(pubkey)
    head = _read_head(path, report)
    if pinned is None and head is not None and head.get("public_key"):
        pinned, source = unb64u(head["public_key"]), "trust-on-first-use from the head file (not pinned)"
        report.warnings.append(
            "audit key not pinned: pass --pubkey or set SENTINEL_BROKER_TOKEN to rule out a re-keyed log"
        )
    if pinned is None:
        report.warnings.append("no public key available: signatures not checked (hash chain only)")
    report.key_id, report.key_source = (key_id(pinned), source) if pinned else ("", "none")
    verifier = public_key(pinned) if pinned else None

    records: list[dict] = []
    for _, text in lines:
        try:
            value = json.loads(text)
            records.append(value if isinstance(value, dict) else {})
        except json.JSONDecodeError:
            records.append({})
    seqs = [r.get("seq") for r in records]
    prev = GENESIS
    hashes: list[str] = []
    for index, ((line_no, _), record) in enumerate(zip(lines, records, strict=True)):
        seq = record.get("seq")
        missing = [f for f in (*REQUIRED, "prev_hash", "hash") if f not in record]
        if missing or record.get("decision") not in DECISIONS or not isinstance(seq, int):
            report.problems.append(
                Problem(line_no, seq, "MALFORMED", f"missing or invalid: {', '.join(missing) or 'decision/seq'}")
            )
            break
        if seq != index:
            if seq > index:
                kind = "REORDERED" if index in seqs[index + 1 :] else "DELETED"
            else:
                kind = "INSERTED" if seq in seqs[:index] else "REORDERED"
            report.problems.append(Problem(line_no, seq, kind, f"expected seq {index}"))
            break
        if record["prev_hash"] != prev:
            report.problems.append(Problem(line_no, seq, "CHAIN"))
            break
        if entry_hash(record) != record["hash"]:
            report.problems.append(Problem(line_no, seq, "MODIFIED"))
            break
        if verifier is not None:
            if record.get("key_id") != report.key_id:
                report.problems.append(Problem(line_no, seq, "WRONG_KEY", f"record key {record.get('key_id')}"))
                break
            try:
                verifier.verify(unb64u(str(record.get("sig", ""))), bytes.fromhex(record["hash"]))
                report.signatures_checked += 1
            except (InvalidSignature, ValueError):
                report.problems.append(Problem(line_no, seq, "FORGED"))
                break
        prev = record["hash"]
        hashes.append(prev)
    report.records = len(records)
    if report.problems:
        return report
    report.merkle_root = root_of(hashes)
    _check_head(report, head, hashes, verifier, require_head)
    return report


def _read_head(path: Path, report: Report) -> dict | None:
    hp = head_path(path)
    if not hp.is_file():
        return None
    try:
        head = json.loads(hp.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        report.problems.append(Problem(0, "-", "HEAD", "head file is not valid JSON"))
        return None
    return head if isinstance(head, dict) and head.get("format") == HEAD_FORMAT else None


def _check_head(report: Report, head: dict | None, hashes: list[str], verifier, require_head: bool) -> None:
    n = len(hashes)
    if head is None:
        message = "no signed head file next to the log: truncation cannot be checked"
        if require_head:
            report.problems.append(Problem(n, "-", "HEAD", message))
        else:
            report.warnings.append(message)
        return
    report.head = head
    if verifier is not None:
        body = {k: v for k, v in head.items() if k != "sig"}
        try:
            verifier.verify(unb64u(str(head.get("sig", ""))), canonicalize(body))
        except (InvalidSignature, ValueError):
            report.problems.append(Problem(n, "-", "HEAD", "head signature is invalid"))
            return
    count = int(head.get("count", -1))
    if count > n:
        report.problems.append(Problem(n + 1, count - 1, "TRUNCATED", f"head lists {count} records, log has {n}"))
        return
    if count < n:
        report.warnings.append(
            f"{n - count} validly signed record(s) after the last head update (broker stopped mid-write?)"
        )
    covered = hashes[:count]
    if count > 0 and head.get("last_hash") != covered[-1]:
        report.problems.append(Problem(count, count - 1, "HEAD", "head last_hash does not match the log"))
    elif head.get("merkle_root") != root_of(covered):
        report.problems.append(Problem(count, "-", "HEAD", "head Merkle root does not match the log"))


def render(report: Report) -> str:
    out = [f"kavach audit verify: {'OK' if report.ok else 'FAIL'}  ({report.path})"]
    if not report.ok:
        first = report.problems[0]
        out.append(f"  first bad record: {first.describe()}")
        out.append(f"  records read: {report.records}; key {report.key_id or 'n/a'} ({report.key_source})")
    else:
        out.append(
            f"  {report.records} records, seq 0..{report.records - 1}, hash chain intact, "
            f"{report.signatures_checked}/{report.records} signatures valid"
        )
        out.append(f"  key {report.key_id or 'n/a'} ({report.key_source})")
        if report.head is not None:
            out.append(
                f"  signed head: {report.head.get('count')} records, Merkle root {report.merkle_root[:16]}…: "
                "no truncation"
            )
    out.extend(f"  warning: {w}" for w in report.warnings)
    return "\n".join(out)
