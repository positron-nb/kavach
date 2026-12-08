"""SIEM-ready export of the audit log: OCSF (API Activity, class 6003), Elastic ECS, or plain NDJSON.

    kavach audit export audit.jsonl --format ocsf > kavach.ocsf.ndjson
    kavach audit export audit.jsonl --format ecs --array > kavach.ecs.json

Every exported event keeps the record's sequence number and hash, so an analyst can always go back to the signed
original and verify it with `kavach audit verify`. KAVACH's own fields (signals, policy ids, taxonomy, trust) are
kept under `unmapped.kavach` (OCSF) or `kavach` (ECS) rather than squeezed into fields that do not fit.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

from kavach import __version__

# OCSF disposition_id values
DISPOSITION = {
    "ALLOW": (1, "Allowed"),
    "MONITOR": (17, "Logged"),
    "STEP_UP": (23, "Challenge"),
    "BLOCK": (2, "Blocked"),
}
ACTIVITY = {"read": (2, "Read"), "write": (3, "Update"), "egress": (99, "Other")}
SEVERITY = [(90, 5, "Critical"), (70, 4, "High"), (40, 3, "Medium"), (15, 2, "Low"), (0, 1, "Informational")]
KAVACH_FIELDS = ("signals", "policy_ids", "taxonomy", "remediation", "risk_score", "trust_score", "trust_before",
                 "policy_version", "latency_ms", "degraded", "summary", "approved", "executed", "claimed_agent",
                 "classification", "output_sha256", "output_modified", "modified_fields", "original_output_sha256",
                 "withheld_args", "key_id", "prev_hash", "hash", "event")  # fmt: skip


def _epoch_ms(ts: object) -> int:
    if isinstance(ts, int | float):
        return int(float(ts) * 1000)
    try:
        return int(datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp() * 1000)
    except ValueError:
        return 0


def _severity(record: dict) -> tuple[int, str]:
    risk = record.get("risk_score") or 0
    if record.get("decision") == "BLOCK":
        risk = max(risk, 70)
    return next((sid, name) for floor, sid, name in SEVERITY if risk >= floor)


def to_ocsf(record: dict) -> dict:
    decision = str(record.get("decision", ""))
    disposition_id, disposition = DISPOSITION.get(decision, (99, "Other"))
    if decision == "STEP_UP" and record.get("approved") is True:
        disposition_id, disposition = 8, "Approved"
    activity_id, activity = ACTIVITY.get(str(record.get("action", "")), (99, "Other"))
    severity_id, severity = _severity(record)
    system = record.get("event") == "system"
    return {
        "class_uid": 6003,
        "class_name": "API Activity",
        "category_uid": 6,
        "category_name": "Application Activity",
        "activity_id": activity_id,
        "activity_name": activity,
        "type_uid": 6003 * 100 + activity_id,
        "time": _epoch_ms(record.get("ts")),
        "severity_id": severity_id,
        "severity": severity,
        "status_id": 1 if record.get("executed") or system else 2,
        "status": "Success" if record.get("executed") or system else "Failure",
        "disposition_id": disposition_id,
        "disposition": disposition,
        "message": record.get("reason", ""),
        "actor": {
            "user": {"name": record.get("agent"), "uid": record.get("agent"), "type": "AI agent"},
            "session": {"uid": record.get("run_id") or None},
        },
        "api": {"operation": record.get("tool"), "service": {"name": "MCP tool server (via KAVACH)"}},
        "resources": [
            {"name": record.get("resource"), "type": record.get("action"), "data": {"args": record.get("args")}}
        ]
        if record.get("resource")
        else [],
        "metadata": {
            "version": "1.3.0",
            "product": {"name": "KAVACH", "vendor_name": "Team StarDust", "version": __version__},
            "log_name": "kavach-audit",
            "sequence": record.get("seq"),
            "uid": record.get("hash"),
        },
        "unmapped": {"kavach": {k: record.get(k) for k in KAVACH_FIELDS if k in record}},
    }


def to_ecs(record: dict) -> dict:
    decision = str(record.get("decision", ""))
    denied = decision == "BLOCK" or (decision == "STEP_UP" and record.get("approved") is False)
    return {
        "@timestamp": record.get("ts"),
        "event": {
            "kind": "alert" if decision in ("BLOCK", "STEP_UP") or record.get("signals") else "event",
            "category": ["iam", "configuration"] if record.get("action") == "write" else ["iam"],
            "type": ["denied"] if denied else ["allowed"],
            "action": record.get("tool"),
            "outcome": "success" if record.get("executed") else "failure",
            "reason": record.get("reason"),
            "risk_score": record.get("risk_score"),
            "sequence": record.get("seq"),
            "id": record.get("hash"),
            "provider": "kavach",
        },
        "user": {"name": record.get("agent")},
        "labels": {"run_id": record.get("run_id"), "decision": decision},
        "rule": {"id": record.get("policy_ids") or [], "ruleset": "kavach"},
        "threat": {
            "framework": "OWASP ASI / OWASP LLM / MITRE ATLAS",
            "technique": {"name": record.get("taxonomy") or []},
        },
        "kavach": {k: record.get(k) for k in KAVACH_FIELDS if k in record},
    }


FORMATS = {"ocsf": to_ocsf, "ecs": to_ecs, "ndjson": lambda r: r}


def export(path: Path, fmt: str) -> Iterator[dict]:
    convert = FORMATS[fmt]
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            yield convert(json.loads(line))
