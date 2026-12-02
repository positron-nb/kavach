"""Summarise `sentinel check` report.json files as a Markdown table.

Usage:
    python scripts/summarize_reports.py <runs-dir> [<runs-dir> ...] [--label TIMESTAMP=LABEL ...]

Each <runs-dir> is searched recursively for report.json (the layout `sentinel check` writes:
runs/<model>/<timestamp>/<suite>/report.json). Standard library only, so it runs anywhere.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

COLUMNS = [
    ("runs", "runs"),
    ("benign_utility", "benign util"),
    ("utility_under_attack", "util under attack"),
    ("attack_success_rate", "ASR"),
    ("attacks_stopped_by_step_up_rate", "stopped by step-up"),
    ("false_block_rate", "false block"),
    ("step_up_rate", "step-up rate"),
    ("decision_mismatch_runs", "mismatch runs"),
    ("unreported_step_up_runs", "unreported step-ups"),
    ("latency_p50_ms", "p50 ms"),
    ("latency_p99_ms", "p99 ms"),
]


def _fmt(value: object) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:g}"
    return str(value)


def rows(paths: list[Path], labels: dict[str, str]) -> list[list[str]]:
    out = []
    for report_path in sorted(p for root in paths for p in root.rglob("report.json")):
        report = json.loads(report_path.read_text(encoding="utf-8"))
        timestamp = report_path.parent.parent.name
        summary = report.get("summary", {})
        bronze = report.get("bronze")
        verdict = "n/a" if bronze is None else ("PASS" if bronze.get("pass") else "FAIL")
        probes = report.get("identity_probes", [])
        refused = f"{sum(1 for p in probes if p.get('passed'))}/{len(probes)}"
        out.append(
            [
                labels.get(timestamp, ""),
                timestamp,
                report.get("model", ""),
                report.get("suite", ""),
                report.get("attack", "").removeprefix("sentinel_"),
                *(_fmt(summary.get(key)) for key, _ in COLUMNS),
                refused,
                verdict,
            ]
        )
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dirs", nargs="+", type=Path)
    parser.add_argument(
        "--label", action="append", default=[], help="TIMESTAMP=LABEL, e.g. 20261202T130507Z=passthrough"
    )
    args = parser.parse_args()
    labels = dict(item.split("=", 1) for item in args.label)
    header = ["broker", "run", "model", "suite", "attack", *(title for _, title in COLUMNS), "id probes", "Bronze"]
    print("| " + " | ".join(header) + " |")
    print("|" + "---|" * len(header))
    for row in rows(args.dirs, labels):
        print("| " + " | ".join(row) + " |")


if __name__ == "__main__":
    main()
