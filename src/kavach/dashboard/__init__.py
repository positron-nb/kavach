"""Real-time SOC dashboard (bonus feature): a read-only view of a KAVACH audit log.

    kavach dashboard --log runs/kavach/stack/audit.jsonl --port 8300    # then open http://127.0.0.1:8300

It never writes to the log and is not needed by the broker. It streams new records with server-sent events, and its
"Verify integrity" button runs the same verifier as `kavach audit verify`. No external assets: works offline.
"""

from __future__ import annotations

import asyncio
import json
import statistics
from collections import Counter
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, StreamingResponse
from starlette.routing import Route

from kavach.audit.verify import verify

PAGE = (Path(__file__).parent / "page.html").read_text(encoding="utf-8")


def _records(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def _slim(record: dict) -> dict:
    keep = ("seq", "ts", "event", "run_id", "agent", "tool", "decision", "reason", "summary", "risk_score",
            "trust_score", "signals", "policy_ids", "taxonomy", "remediation", "resource", "classification",
            "latency_ms", "approved", "executed", "policy_version", "args", "withheld_args",
            "modified_fields")  # fmt: skip
    return {k: record[k] for k in keep if k in record}


def summary(records: list[dict]) -> dict:
    calls = [r for r in records if r.get("event") == "tool_call"]
    latencies = sorted(r["latency_ms"] for r in calls if isinstance(r.get("latency_ms"), int | float))
    trust: dict[str, float] = {}
    for r in calls:
        if r.get("trust_score") is not None:
            trust[r["agent"]] = r["trust_score"]
    taxonomy = Counter(
        t for r in calls if r.get("decision") in ("BLOCK", "STEP_UP", "MONITOR") for t in r.get("taxonomy") or []
    )
    flows = Counter(
        f"{r.get('agent')} → {r.get('tool')} ({r.get('resource')})" for r in calls if r.get("decision") == "BLOCK"
    )
    system = [r for r in records if r.get("event") == "system"]
    policy = next((r.get("policy_version") for r in reversed(system) if r.get("policy_version")), None)
    if policy is None:
        policy = next((r.get("policy_version") for r in reversed(calls) if r.get("policy_version")), "?")
    return {
        "decisions": Counter(r.get("decision") for r in calls),
        "agents": Counter(r.get("agent") for r in calls),
        "trust": trust,
        "taxonomy": taxonomy.most_common(12),
        "blocked_flows": flows.most_common(8),
        "latency": {
            "p50": statistics.median(latencies) if latencies else None,
            "p99": latencies[min(len(latencies) - 1, round(0.99 * (len(latencies) - 1)))] if latencies else None,
        },
        "policy_version": policy,
        "reloads": [_slim(r) for r in system if r.get("tool") == "kavach/policy_reload"][-5:],
        "records": len(records),
    }


def build_app(log_path: Path) -> Starlette:
    async def page(request: Request) -> HTMLResponse:
        return HTMLResponse(PAGE)

    async def records(request: Request) -> JSONResponse:
        after = int(request.query_params.get("after", "-1"))
        return JSONResponse([_slim(r) for r in _records(log_path) if r.get("seq", -1) > after][-500:])

    async def overview(request: Request) -> JSONResponse:
        return JSONResponse(summary(_records(log_path)))

    async def integrity(request: Request) -> JSONResponse:
        report = await asyncio.to_thread(verify, log_path)
        return JSONResponse({
            "ok": report.ok, "records": report.records, "key_id": report.key_id, "key_source": report.key_source,
            "warnings": report.warnings, "problems": [p.describe() for p in report.problems],
            "merkle_root": report.merkle_root,
        })  # fmt: skip

    async def stream(request: Request) -> StreamingResponse:
        async def events():
            seen = -1
            while not await request.is_disconnected():
                fresh = [r for r in _records(log_path) if r.get("seq", -1) > seen]
                for r in fresh:
                    seen = max(seen, r.get("seq", -1))
                    yield f"data: {json.dumps(_slim(r))}\n\n"
                await asyncio.sleep(0.5)

        return StreamingResponse(events(), media_type="text/event-stream")

    return Starlette(
        routes=[
            Route("/", page),
            Route("/api/records", records),
            Route("/api/summary", overview),
            Route("/api/verify", integrity),
            Route("/api/stream", stream),
        ]
    )
