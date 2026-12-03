"""Where a call's time goes, from KAVACH audit logs (records carry latency_ms and, since Day 4, timings_ms).

    python scripts/latency_report.py runs/kavach/<run>/audit.jsonl [more logs ...]

Prints p50/p90/p99 per stage. `kavach` is the broker's own work: the whole call minus the time spent waiting for the
tool server (upstream, and the broker's own payment look-ups) and for a human (approval).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

WAITS = ("upstream", "payment_lookup", "approval")


def percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(pct / 100 * (len(ordered) - 1)))]


def collect(paths: list[Path]) -> dict[str, list[float]]:
    stages: dict[str, list[float]] = {}
    for path in paths:
        with path.open(encoding="utf-8") as fh:
            for line in fh:
                record = json.loads(line)
                if record.get("event") != "tool_call" or record.get("latency_ms") is None:
                    continue
                total = float(record["latency_ms"])
                stages.setdefault("total (in broker)", []).append(total)
                stages.setdefault(f"total, {record.get('decision')}", []).append(total)
                timings = record.get("timings_ms") or {}
                for name, value in timings.items():
                    stages.setdefault(name, []).append(float(value))
                if timings:
                    waited = sum(float(timings.get(name, 0.0)) for name in WAITS)
                    stages.setdefault("kavach (total minus waits)", []).append(max(0.0, total - waited))
    return stages


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("logs", nargs="+", type=Path)
    args = parser.parse_args()
    stages = collect(args.logs)
    if not stages:
        print("no tool_call records with latency_ms")
        return 1
    print("| stage | calls | p50 ms | p90 ms | p99 ms | max ms |")
    print("|---|---|---|---|---|---|")
    for name, values in stages.items():
        p50, p90, p99 = (percentile(values, p) for p in (50, 90, 99))
        print(f"| {name} | {len(values)} | {p50:.2f} | {p90:.2f} | {p99:.2f} | {max(values):.2f} |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
