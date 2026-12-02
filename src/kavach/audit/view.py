"""Human-readable views of an audit log: one line per decision, or the full explanation of one record."""

from __future__ import annotations

import json
from pathlib import Path

COLOURS = {"ALLOW": "\033[32m", "MONITOR": "\033[33m", "STEP_UP": "\033[35m", "BLOCK": "\033[31m"}
RESET = "\033[0m"


def records(path: Path) -> list[dict]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                out.append({"seq": "?", "decision": "?", "reason": "<unparseable line>"})
    return out


def table(
    path: Path, decision: str | None = None, run: str | None = None, last: int | None = None, colour: bool = False
) -> str:
    rows = [
        r
        for r in records(path)
        if (not decision or r.get("decision") == decision) and (not run or r.get("run_id") == run)
    ]
    if last:
        rows = rows[-last:]
    lines = []
    for r in rows:
        outcome = str(r.get("decision", ""))
        shown = f"{COLOURS.get(outcome, '')}{outcome:<8}{RESET}" if colour else f"{outcome:<8}"
        risk = r.get("risk_score")
        risk_text = "-" if risk is None else str(risk)
        explanation = r.get("summary") or r.get("reason", "")
        lines.append(
            f"#{r.get('seq', '?'):<5} {str(r.get('ts', ''))[:19]:<19} {shown} {str(r.get('agent', '')):<10} "
            f"{str(r.get('tool', '')):<22} risk {risk_text:>3}  {explanation}"
        )
    return "\n".join(lines)


def explain(path: Path, seq: int) -> str:
    for r in records(path):
        if r.get("seq") == seq:
            keep = {k: v for k, v in r.items() if k not in ("hash", "sig", "prev_hash")}
            return json.dumps(keep, indent=2, ensure_ascii=False)
    return f"no record with seq {seq}"
