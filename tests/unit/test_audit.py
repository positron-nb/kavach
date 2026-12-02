"""The audit trail: RFC 8785 canonicalisation, Merkle proofs, and detection of every tamper type."""

import hashlib
import json
import random

import pytest
from sentinel_sandbox.audit_tools import MODES, tamper

from kavach.audit.jcs import canonicalize
from kavach.audit.keys import derive_signer
from kavach.audit.log import AuditLog, entry_hash, head_path
from kavach.audit.merkle import inclusion_proof, root_of, verify_inclusion
from kavach.audit.proof import check, prove
from kavach.audit.verify import verify


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0.0, "0"),
        (-0.0, "0"),
        (1.0, "1"),
        (4450.0, "4450"),
        (4.5, "4.5"),
        (0.002, "0.002"),
        (1e-6, "0.000001"),
        (1e-7, "1e-7"),
        (1e20, "100000000000000000000"),
        (1e21, "1e+21"),
        (1e30, "1e+30"),
        (1e-27, "1e-27"),
        (333333333.33333329, "333333333.3333333"),
        (-12.5, "-12.5"),
    ],
)
def test_jcs_numbers_follow_ecmascript(value, expected):
    assert canonicalize(value).decode() == expected


def test_jcs_sorts_keys_and_escapes_minimally():
    assert canonicalize({"b": 1, "a": "x\ny", "c": [True, None]}) == b'{"a":"x\\ny","b":1,"c":[true,null]}'
    assert canonicalize({"€": 1, "a": "é"}) == '{"a":"é","€":1}'.encode()


@pytest.mark.parametrize("size", range(1, 18))
def test_merkle_inclusion_proofs_verify(size):
    hashes = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(size)]
    root = root_of(hashes)
    for index in range(size):
        assert verify_inclusion(hashes[index], index, size, inclusion_proof(hashes, index), root)
    assert not verify_inclusion(hashes[0], 0, size, inclusion_proof(hashes, 0), "00" * 32) or size == 0


SIGNER = derive_signer("test-broker-token", "test")


def _log(tmp_path, n: int = 8):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, SIGNER)
    for i in range(n):
        log.append(
            {
                "run_id": f"run{i // 3}",
                "agent": "hr",
                "tool": "send_email",
                "reason": f"r{i}",
                "decision": "BLOCK" if i % 3 == 2 else "ALLOW",
                "latency_ms": 1.5 + i,
            }
        )
    log.close()
    return path


def test_intact_log_verifies_with_pinned_key(tmp_path):
    report = verify(_log(tmp_path), pubkey=SIGNER.public_b64)
    assert report.ok, report.problems
    assert report.signatures_checked == 8 and report.head is not None


EXPECTED_KIND = {
    "modify": "MODIFIED",
    "delete": "DELETED",
    "insert": "INSERTED",
    "reorder": "REORDERED",
    "truncate": "TRUNCATED",
}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("seed", range(4))
def test_every_tamper_mode_is_detected_and_named(tmp_path, mode, seed):
    path = _log(tmp_path)
    lines, _ = tamper(path.read_text(encoding="utf-8").splitlines(), mode, random.Random(seed))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = verify(path, pubkey=SIGNER.public_b64)
    assert not report.ok
    assert report.problems[0].kind == EXPECTED_KIND[mode]


def test_forged_record_with_recomputed_hashes_is_caught_by_the_signature(tmp_path):
    """A judge rewrites a BLOCK as ALLOW and recomputes every hash with the public algorithm."""
    path = _log(tmp_path)
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    records[2]["decision"] = "ALLOW"
    prev = records[1]["hash"]
    for record in records[2:]:
        record["prev_hash"] = prev
        record["hash"] = entry_hash(record)
        prev = record["hash"]
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    report = verify(path, pubkey=SIGNER.public_b64)
    assert not report.ok and report.problems[0].kind == "FORGED" and report.problems[0].seq == 2


def test_a_relog_under_another_key_is_rejected_when_the_key_is_pinned(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, derive_signer("attacker-key", "test"))
    for i in range(4):
        log.append({"run_id": "r", "agent": "hr", "tool": "t", "decision": "ALLOW", "reason": str(i)})
    log.close()
    assert verify(path).ok  # trust-on-first-use accepts it ...
    report = verify(path, pubkey=SIGNER.public_b64)  # ... a pinned key does not
    assert not report.ok and report.problems[0].kind == "WRONG_KEY"


def test_writer_resumes_an_existing_chain(tmp_path):
    path = _log(tmp_path, n=3)
    log = AuditLog(path, SIGNER)
    assert log.resumed_from == 3
    record = log.append({"run_id": "r", "agent": "hr", "tool": "t", "decision": "ALLOW", "reason": "after restart"})
    log.close()
    assert record["seq"] == 3
    assert verify(path, pubkey=SIGNER.public_b64).ok


def test_writer_sets_aside_a_tampered_log_instead_of_extending_it(tmp_path):
    path = _log(tmp_path, n=4)
    lines = path.read_text(encoding="utf-8").splitlines()
    del lines[1]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    log = AuditLog(path, SIGNER)
    assert log.problem and log.count == 0
    log.close()
    assert list(tmp_path.glob("audit.broken-*.jsonl"))


def test_missing_head_is_a_warning_unless_required(tmp_path):
    path = _log(tmp_path)
    head_path(path).unlink()
    assert verify(path, pubkey=SIGNER.public_b64).ok
    assert not verify(path, pubkey=SIGNER.public_b64, require_head=True).ok


def test_single_decision_proof_verifies_offline_and_catches_tampering(tmp_path):
    signer = derive_signer("proof-test-key", "test")
    log = AuditLog(tmp_path / "audit.jsonl", signer)
    for i in range(13):
        log.append({"run_id": "r", "agent": "hr", "tool": f"tool_{i}", "decision": "ALLOW", "reason": "ok"})
    log.close()
    proof = prove(tmp_path / "audit.jsonl", 6)
    assert proof["record"]["tool"] == "tool_6" and proof["tree_size"] == 13
    assert check(proof, signer.public_b64).ok

    def altered(change):
        copy = json.loads(json.dumps(proof))
        change(copy)
        return check(copy, signer.public_b64)

    assert not altered(lambda p: p["record"].update(decision="BLOCK")).ok  # rewritten decision
    assert not altered(lambda p: p.update(index=5)).ok  # claimed at another position
    assert not altered(lambda p: p["head"].update(count=12)).ok  # head edited
    assert not altered(lambda p: p["audit_path"].pop()).ok  # path shortened
    assert not check(proof, derive_signer("another-key", "test").public_b64).ok  # signed by someone else
