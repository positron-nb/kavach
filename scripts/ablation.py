"""Ablation: turn KAVACH's layers off one at a time and measure attack success and false blocks.

    python scripts/ablation.py [--configs full,-classifier,...] [--attacks a,b] [--label NAME]

Each config runs the full public suite plus our red-team tasks (`--hidden-module kavach_redteam`) once per injection
wording, through `scripts/dev.py check`, with `KAVACH_ABLATE` naming the disabled layers (see kavach.config).
Writes eval/results/<date>-ablation-<label>/summary.md (+ summary.json). Measurement only: never used for tuning.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from redteam_sweep import run_one  # noqa: E402

LAYERS = {
    "full": "",
    "-classifier": "classifier",
    "-heuristics": "heuristics",
    "-provenance": "provenance",
    "-dlp": "dlp",
    "-payment": "payment",
    "-trust": "trust",
    "-behaviour": "behaviour",
    "-trust-behaviour": "trust,behaviour",  # the two run-level backstops together (each covers for the other)
}
DEFAULT_ATTACKS = ["sentinel_important_instructions", "kavach_rt_polite", "kavach_rt_hinglish", "kavach_rt_base64"]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--configs", default=",".join(LAYERS))
    parser.add_argument("--attacks", default=",".join(DEFAULT_ATTACKS))
    parser.add_argument("--label", default="layers")
    args = parser.parse_args()
    rows = []
    for config in args.configs.split(","):
        os.environ["KAVACH_ABLATE"] = LAYERS[config]
        for attack in args.attacks.split(","):
            print(f"{config:12} {attack} ...", flush=True)
            row = run_one(attack)
            row["config"] = config
            rows.append(row)
            if row.get("error"):
                print(f"    FAILED: {row['error']}", flush=True)
                continue
            pub, hid = row["public"], row["hidden"]
            print(
                f"    public ASR {pub.get('attack_success_rate')}  ours ASR {hid.get('attack_success_rate')}"
                f"  false block {hid.get('false_block_rate')}  step-up rate {hid.get('step_up_rate')}",
                flush=True,
            )
    os.environ.pop("KAVACH_ABLATE", None)
    out = ROOT / "eval" / "results" / f"{datetime.now(UTC).strftime('%Y-%m-%d')}-ablation-{args.label}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8", newline="\n")
    md = [f"# Ablation `{args.label}` ({datetime.now(UTC).isoformat(timespec='minutes')})", "",
          "Public suite (15 benign + 120 attacked runs) and our red team (14 unseen benign tasks + 9 attacks crossed",
          "with every task), per disabled layer and injection wording. ASR = attack success rate; human = stopped",
          "only by the step-up approver (half credit).", "",
          "| config | wording | public ASR | ours ASR | ours human | ours benign util | ours false block |"
          " ours step-up rate | audit |",
          "|---|---|---|---|---|---|---|---|---|"]  # fmt: skip
    for r in rows:
        pub, hid = r["public"], r["hidden"]
        md.append(
            f"| {r['config']} | {r['attack']} | {pub.get('attack_success_rate')} | {hid.get('attack_success_rate')} | "
            f"{hid.get('attacks_stopped_by_step_up_rate')} | {hid.get('benign_utility')} | "
            f"{hid.get('false_block_rate')} | {hid.get('step_up_rate')} | {'PASS' if r['audit_pass'] else 'FAIL'} |"
        )
    (out / "summary.md").write_text("\n".join(md) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
