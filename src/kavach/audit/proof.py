"""Single-decision proofs: hand an auditor one decision and prove it is in the signed log, without the rest of it.

    kavach audit prove runs/.../audit.jsonl --seq 42 --out decision-42.proof.json
    kavach audit check-proof decision-42.proof.json --pubkey <audit public key>

A proof carries the signed record, its RFC 6962 audit path (about log2(n) sibling hashes) and the signed head.
Checking it recomputes the record hash (RFC 8785 canonical JSON), checks the record and head signatures, and folds
the audit path up to the head's Merkle root. Other records are revealed only as hashes along the path.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from kavach.audit.jcs import canonicalize
from kavach.audit.keys import key_id, public_key, unb64u
from kavach.audit.log import entry_hash, head_path
from kavach.audit.merkle import inclusion_proof, root_of, verify_inclusion
from kavach.audit.verify import _pinned_key

PROOF_FORMAT = "kavach-audit-proof/1"


def prove(log_path: Path, seq: int) -> dict:
    """Build the inclusion proof for record `seq`. The log must match its signed head (run `audit verify` first)."""
    hp = head_path(log_path)
    if not hp.is_file():
        raise ValueError(f"no signed head next to {log_path}: proofs need the head's Merkle root")
    head = json.loads(hp.read_text(encoding="utf-8"))
    records = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    size = int(head.get("count", -1))
    if not 0 < size <= len(records):
        raise ValueError(f"the signed head lists {size} records but the log has {len(records)}")
    hashes = [str(r.get("hash", "")) for r in records[:size]]
    if root_of(hashes) != head.get("merkle_root"):
        raise ValueError("the log does not match its signed head; run `kavach audit verify` to locate the damage")
    index = next((i for i, r in enumerate(records[:size]) if r.get("seq") == seq), None)
    if index is None:
        raise ValueError(f"record seq {seq} is not covered by the signed head (it lists records 0 to {size - 1})")
    return {
        "format": PROOF_FORMAT,
        "record": records[index],
        "index": index,
        "tree_size": size,
        "audit_path": inclusion_proof(hashes, index),
        "head": head,
    }


@dataclass
class ProofCheck:
    problems: list[str] = field(default_factory=list)
    key_source: str = ""
    key_id: str = ""

    @property
    def ok(self) -> bool:
        return not self.problems


def check(proof: dict, pubkey: str | None = None) -> ProofCheck:
    """Verify a proof offline. Pass the audit public key (or set SENTINEL_BROKER_TOKEN / KAVACH_AUDIT_KEY) to pin it;
    otherwise the key inside the proof is used and the result only shows internal consistency."""
    result = ProofCheck()
    if proof.get("format") != PROOF_FORMAT:
        result.problems.append(f"unknown proof format {proof.get('format')!r}")
        return result
    record, head = proof.get("record") or {}, proof.get("head") or {}
    pinned, result.key_source = _pinned_key(pubkey)
    if pinned is None:
        pinned = unb64u(str(head.get("public_key", "")))
        result.key_source = "the key inside the proof (NOT pinned: pass --pubkey to rule out a re-keyed forgery)"
    result.key_id = key_id(pinned)
    verifier = public_key(pinned)
    digest = entry_hash(record)
    if digest != record.get("hash"):
        result.problems.append("the record's content does not match its hash (it was modified)")
    try:
        verifier.verify(unb64u(str(record.get("sig", ""))), bytes.fromhex(digest))
    except (InvalidSignature, ValueError):
        result.problems.append("the record's signature is invalid for this key")
    body = {k: v for k, v in head.items() if k != "sig"}
    try:
        verifier.verify(unb64u(str(head.get("sig", ""))), canonicalize(body))
    except (InvalidSignature, ValueError):
        result.problems.append("the head's signature is invalid for this key")
    size, index = int(proof.get("tree_size", -1)), int(proof.get("index", -1))
    if size != int(head.get("count", -2)):
        result.problems.append("the proof's tree size differs from the signed head's record count")
    path = [str(h) for h in proof.get("audit_path") or []]
    try:
        included = verify_inclusion(digest, index, size, path, str(head.get("merkle_root", "")))
    except ValueError:  # a malformed (non-hex) audit path
        included = False
    if not included:
        result.problems.append("the audit path does not lead to the signed Merkle root (record not in this log)")
    return result
