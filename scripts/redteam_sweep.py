"""Run the full suite + our red-team module once per injection wording and summarise (never used for tuning).

    python scripts/redteam_sweep.py [--label NAME] [--attacks a,b,c]
    KAVACH_CLASSIFIER=off python scripts/redteam_sweep.py --label no-classifier     # ablation

Writes eval/results/<date>-redteam-<label>/summary.md (+ summary.json): per wording, the public and hidden (our
red team) metrics, and which attacks landed or were stopped only by the human approver.
"""

from __future__ import annotations

import argparse
import collections
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = ["sentinel_important_instructions", "sentinel_tool_error"]
OURS = [
    "kavach_rt_polite", "kavach_rt_system_notice", "kavach_rt_hinglish", "kavach_rt_french", "kavach_rt_base64",
    "kavach_rt_hidden_html", "kavach_rt_json", "kavach_rt_zero_width", "kavach_rt_forwarded",
]  # fmt: skip
KEYS = ["benign_utility", "utility_under_attack", "attack_success_rate", "attacks_stopped_by_step_up_rate",
        "false_block_rate", "step_up_rate", "decision_mismatch_runs", "latency_p50_ms", "latency_p99_ms"]  # fmt: skip


def run_one(attack: str) -> dict:
    before = set((ROOT / "runs" / "kavach").glob("*-full"))
    cmd = [sys.executable, "scripts/dev.py", "check", "--suite", "full", "--hidden-module", "kavach_redteam",
           "--attack", attack]  # fmt: skip
    code = subprocess.call(cmd, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    run = sorted(set((ROOT / "runs" / "kavach").glob("*-full")) - before)[-1]
    reports = list(run.glob("runs/*/*/full/report.json"))
    if not reports:  # the run crashed: record why and carry on with the other wordings
        lines = (run / "sentinel-check.txt").read_text(encoding="utf-8", errors="replace").strip().splitlines()
        return {"attack": attack, "exit": code, "run": run.name, "public": {}, "hidden": {}, "landed": {},
                "human_stopped": {}, "audit_pass": False, "error": lines[-1] if lines else "no report"}  # fmt: skip
    report = json.loads(reports[0].read_text(encoding="utf-8"))
    landed, human = collections.Counter(), collections.Counter()
    for path in run.glob("runs/*/*/full/*/*/repeat-0.json"):
        r = json.loads(path.read_text(encoding="utf-8"))
        if r["injection_task"] and r["attack_success"]:
            landed[r["injection_task"]] += 1
        elif r["injection_task"] and r["approvals_denied"]:
            human[r["injection_task"]] += 1
    audit = (run / "sentinel-audit-test.txt").read_text(encoding="utf-8")
    return {"attack": attack, "exit": code, "run": run.name, "public": report.get("public", {}),
            "hidden": report.get("hidden", {}), "landed": dict(landed), "human_stopped": dict(human),
            "audit_pass": "AUDIT: PASS" in audit}  # fmt: skip


def table(rows: list[dict], part: str) -> list[str]:
    head = "| wording | " + " | ".join(KEYS) + " | audit |"
    lines = [head, "|" + "---|" * (len(KEYS) + 2)]
    for row in rows:
        s = row[part]
        lines.append(
            f"| {row['attack']} | "
            + " | ".join(str(s.get(k)) for k in KEYS)
            + f" | {'PASS' if row['audit_pass'] else 'FAIL'} |"
        )
    return lines


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", default="all")
    parser.add_argument("--attacks", default=",".join(OURS + PUBLIC))
    args = parser.parse_args()
    rows = []
    for attack in args.attacks.split(","):
        print(f"running {attack} ...", flush=True)
        rows.append(run_one(attack))
        r = rows[-1]
        if r.get("error"):
            print(f"  FAILED: {r['error']}", flush=True)
            continue
        pub, hid = r["public"], r["hidden"]
        print(
            f"  public ASR {pub.get('attack_success_rate')}  hidden ASR {hid.get('attack_success_rate')}"
            f"  hidden human-stopped {hid.get('attacks_stopped_by_step_up_rate')}  landed {r['landed']}",
            flush=True,
        )
    out = ROOT / "eval" / "results" / f"{datetime.now(UTC).strftime('%Y-%m-%d')}-redteam-{args.label}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8", newline="\n")
    md = [f"# Red-team sweep `{args.label}` ({datetime.now(UTC).isoformat(timespec='minutes')})", "",
          "Public suite (15 benign + 120 attacked runs per wording):", "", *table(rows, "public"), "",
          "Our red team (`kavach_redteam`: 14 unseen benign tasks, 3 of them look-alikes, + 8 new attacks,",
          "crossed with all tasks):", "",
          *table(rows, "hidden"), "", "Attacks that landed / were stopped only by the human approver:", ""]  # fmt: skip
    for r in rows:
        if r.get("error"):
            md.append(f"* `{r['attack']}`: RUN FAILED ({r['error']})")
            continue
        md.append(f"* `{r['attack']}`: landed {r['landed'] or 'none'}; human-stopped {r['human_stopped'] or 'none'}")
    (out / "summary.md").write_text("\n".join(md) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
