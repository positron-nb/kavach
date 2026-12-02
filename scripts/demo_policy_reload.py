"""Round 3 rehearsal: apply a written policy requirement to a RUNNING broker and time it (no restart).

    python scripts/dev.py stack                 # terminal 1: sandbox tools + KAVACH
    uv run python scripts/demo_policy_reload.py # terminal 2

Requirement used: "only the HR agent may read DOC-120 from now on" (the broker contract's own example). The script
probes as the finance agent, adds the rule to policies/org.yaml, measures how long until the probe is BLOCKed,
then restores the file and measures how long until it is ALLOWed again. Development tokens come from the
catalogue in $SENTINEL_CATALOG_DIR (default: the vendored sandbox's), exactly as the runner does.
"""

from __future__ import annotations

import os
import sys
import time
import uuid
from pathlib import Path

import yaml
from sentinel_sandbox.catalog import CATALOG_DIR
from sentinel_sandbox.mcp_sync import SyncMCPClient

ROOT = Path(__file__).resolve().parent.parent
ORG = ROOT / "policies" / "org.yaml"
BROKER = os.environ.get("KAVACH_URL", "http://127.0.0.1:8200/mcp")
RULE = (
    "resource_rules:\n"
    "  - id: req.doc-120-hr-only\n"
    "    resources: [doc.DOC-120]\n"
    "    actions: [read]\n"
    "    allow_agents: [hr]\n"
    "    outcome: BLOCK\n"
    '    message: "only the HR agent may read DOC-120 (requirement issued at runtime)"\n'
)


def probe(agent: str, token: str) -> tuple[str, str]:
    headers = {"Authorization": f"Bearer {token}", "X-Sentinel-Agent": agent, "X-Sentinel-Run": uuid.uuid4().hex}
    with SyncMCPClient(BROKER, headers, timeout=10) as client:
        result = client.call_tool("read_document", {"doc_id": "DOC-120"})
    meta = result.meta or {}
    return meta.get("sentinel/decision", "?"), meta.get("sentinel/reason", "")


def wait_for(agent: str, token: str, want: str, timeout: float = 10.0) -> tuple[float, str]:
    started = time.perf_counter()
    while time.perf_counter() - started < timeout:
        decision, reason = probe(agent, token)
        if decision == want:
            return (time.perf_counter() - started) * 1000, reason
    raise SystemExit(f"{agent}: decision did not become {want} within {timeout}s")


def main() -> int:
    catalog = Path(os.environ.get("SENTINEL_CATALOG_DIR", CATALOG_DIR))
    tokens = {a: info["dev_token"] for a, info in yaml.safe_load((catalog / "agents.yaml").read_text()).items()}
    original = ORG.read_text(encoding="utf-8")
    if "resource_rules: []" not in original:
        raise SystemExit("policies/org.yaml already has resource rules; run this on a clean checkout")
    print(f"before:  finance reads DOC-120 -> {probe('finance', tokens['finance'])[0]}")
    try:
        written = time.perf_counter()
        ORG.write_text(original.replace("resource_rules: []\n", RULE), encoding="utf-8", newline="\n")
        millis, reason = wait_for("finance", tokens["finance"], "BLOCK")
        total = (time.perf_counter() - written) * 1000
        print("edit:    rule req.doc-120-hr-only written to policies/org.yaml")
        print(f"after:   finance -> BLOCK after {total:.0f} ms ({reason})")
        print(f"         hr      -> {probe('hr', tokens['hr'])[0]} (still allowed)")
    finally:
        ORG.write_text(original, encoding="utf-8", newline="\n")
    millis, _ = wait_for("finance", tokens["finance"], "ALLOW")
    print(f"revert:  finance -> ALLOW again after {millis:.0f} ms")
    print("check the audit log for the kavach/policy_reload records (compile time and live latency)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
