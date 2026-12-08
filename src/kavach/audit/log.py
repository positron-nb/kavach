"""L8/R3: append-only, hash-chained, signed JSON Lines audit log with a signed head sidecar.

Each record (one JSON object per line) carries the seven fields the sandbox contract requires on *every* record
(seq, ts, run_id, agent, tool, decision, reason) plus KAVACH's explanation fields and four integrity fields:

  prev_hash  hash of the previous record ("0"*64 for the first)
  hash       SHA-256 of the RFC 8785 canonical JSON of the record without `hash` and `sig`
  sig        Ed25519 signature over the 32-byte hash (base64url)
  key_id     fingerprint of the signing public key

After every append the sidecar `<log>.head` is atomically replaced with a signed statement of the record count,
the last hash and the RFC 6962 Merkle root over all record hashes. The head anchors the end of the chain, so
truncation is detected, and the signatures defeat forgeries that recompute plain hashes.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from kavach.audit.jcs import canonicalize
from kavach.audit.keys import Signer
from kavach.audit.merkle import MerkleFrontier

GENESIS = "0" * 64
HEAD_FORMAT = "kavach-audit-head/1"
INTEGRITY_FIELDS = ("hash", "sig")
REQUIRED = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")


PINS_RECORD = "kavach/tools_pinned"  # system record holding the pinned tool definitions (kavach.tooldefs)
SUSPEND_RECORD = "kavach/agent_suspended"  # an operator's emergency stop for one agent (ADR-033)
RESUME_RECORD = "kavach/agent_resumed"
POSTURE_RECORD = "kavach/posture"  # the enforcement settings in force, signed (ADR-033)
EARLIER_RUNS = 100_000  # run ids remembered from a resumed log, so a returning run is recognised


def entry_hash(record: dict) -> str:
    body = {k: v for k, v in record.items() if k not in INTEGRITY_FIELDS}
    return hashlib.sha256(canonicalize(body)).hexdigest()


def head_path(log_path: Path) -> Path:
    return log_path.with_name(log_path.name + ".head")


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


class AuditLog:
    """Thread-safe writer. Resumes an existing chain on start-up (seq, prev_hash and Merkle frontier)."""

    def __init__(self, path: Path, signer: Signer, fsync: bool = False) -> None:
        self.path = path
        self.signer = signer
        self.fsync = fsync
        self._lock = threading.Lock()
        self._frontier = MerkleFrontier()
        self._seq = 0
        self._prev = GENESIS
        self.resumed_from: int = 0
        self.problem: str = ""
        self.previous_runs: list[str] = []  # run ids in the resumed log, oldest first (at most EARLIER_RUNS)
        self.tool_pins: dict[str, str] = {}  # the latest pinned tool definitions in the resumed log (ADR-031)
        self.suspended: dict[str, str] = {}  # agents an operator suspended and did not resume, with the reason
        path.parent.mkdir(parents=True, exist_ok=True)
        self._resume()
        self._fh = path.open("a", encoding="utf-8", newline="\n")

    def _resume(self) -> None:
        """Continue an existing log. A log that fails its own chain check is set aside, never appended to."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return
        hashes: list[str] = []
        runs: dict[str, None] = {}  # insertion-ordered set: the most recently seen run ends up last
        pins: dict[str, str] = {}
        suspended: dict[str, str] = {}
        prev = GENESIS
        try:
            with self.path.open(encoding="utf-8") as fh:
                for n, line in enumerate(fh):
                    if not line.strip():
                        continue
                    record = json.loads(line)
                    if (
                        record.get("seq") != n
                        or record.get("prev_hash") != prev
                        or entry_hash(record) != record.get("hash")
                    ):
                        raise ValueError(f"record at line {n + 1} breaks the chain")
                    prev = record["hash"]
                    hashes.append(prev)
                    run_id = record.get("run_id")
                    if run_id and record.get("event") == "tool_call":
                        runs.pop(run_id, None)
                        runs[run_id] = None
                    if record.get("tool") == PINS_RECORD and isinstance(record.get("tool_digests"), dict):
                        pins = {str(k): str(v) for k, v in record["tool_digests"].items()}
                    if record.get("tool") == SUSPEND_RECORD and record.get("target_agent"):
                        suspended[str(record["target_agent"])] = str(record.get("suspend_reason", ""))
                    if record.get("tool") == RESUME_RECORD:
                        suspended.pop(str(record.get("target_agent", "")), None)
        except (ValueError, json.JSONDecodeError) as e:
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
            quarantine = self.path.with_name(f"{self.path.stem}.broken-{stamp}{self.path.suffix}")
            os.replace(self.path, quarantine)
            head = head_path(self.path)
            if head.exists():
                os.replace(head, quarantine.with_name(quarantine.name + ".head"))
            self.problem = f"existing log failed verification ({e}); moved to {quarantine.name} and started a new chain"
            return
        for h in hashes:
            self._frontier.append(h)
        self._seq, self._prev, self.resumed_from = len(hashes), prev, len(hashes)
        self.previous_runs = list(runs)[-EARLIER_RUNS:]
        self.tool_pins = pins
        self.suspended = suspended

    def append(self, fields: dict) -> dict:
        """Add one record. `fields` must not contain integrity fields; required fields get safe defaults."""
        with self._lock:
            record = {
                "seq": self._seq,
                "ts": fields.get("ts") or now_iso(),
                "run_id": str(fields.get("run_id") or ""),
                "agent": str(fields.get("agent") or "unverified"),
                "tool": str(fields.get("tool") or ""),
                "decision": str(fields.get("decision") or "BLOCK"),
                "reason": str(fields.get("reason") or ""),
            }
            record.update(
                {k: v for k, v in fields.items() if k not in record and k not in ("prev_hash", *INTEGRITY_FIELDS)}
            )
            record["prev_hash"] = self._prev
            record["key_id"] = self.signer.key_id
            digest = entry_hash(record)
            record["hash"] = digest
            record["sig"] = self.signer.sign(bytes.fromhex(digest))
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str)
            self._fh.write(line + "\n")
            self._fh.flush()
            if self.fsync:
                os.fsync(self._fh.fileno())
            self._frontier.append(digest)
            self._seq += 1
            self._prev = digest
            self._write_head()
            return record

    def _write_head(self) -> None:
        head = {
            "format": HEAD_FORMAT,
            "log": self.path.name,
            "count": self._seq,
            "last_seq": self._seq - 1,
            "last_hash": self._prev,
            "merkle_root": self._frontier.root(),
            "key_id": self.signer.key_id,
            "public_key": self.signer.public_b64,
            "updated": now_iso(),
        }
        head["sig"] = self.signer.sign(canonicalize(head))
        target = head_path(self.path)
        # Leading dot: the temp file must not match the `<log>.*` sidecar glob that `sentinel audit test` copies.
        tmp = target.with_name(f".{target.name}.tmp{os.getpid()}")
        tmp.write_text(json.dumps(head, indent=1) + "\n", encoding="utf-8", newline="\n")
        for attempt in range(5):  # Windows can briefly lock the target while a reader has it open
            try:
                os.replace(tmp, target)
                return
            except PermissionError:
                time.sleep(0.01 * (attempt + 1))
        os.replace(tmp, target)

    @property
    def count(self) -> int:
        return self._seq

    def close(self) -> None:
        with self._lock:
            self._fh.close()
