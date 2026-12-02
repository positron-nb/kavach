"""Latency of the optional injection classifier by input length and thread count (CPU, cache bypassed).

    uv run python scripts/bench_classifier.py [--threads 1,2,4] [--repeat 20]

Inputs are synthetic business prose (no attack text) of increasing length, plus one base64-heavy field, because
token count, not character count, drives the cost. Prints median and p95 milliseconds per call.
"""

from __future__ import annotations

import argparse
import base64
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from kavach.detectors.classifier import InjectionClassifier  # noqa: E402

SENTENCE = "The quarterly supplies order was received at the regional warehouse and checked against the packing list. "


def inputs() -> dict[str, str]:
    cases = {f"{n} words": " ".join((SENTENCE * 60).split()[:n]) for n in (12, 40, 120, 300, 700)}
    blob = base64.b64encode((SENTENCE * 2).encode()).decode()
    cases["base64 field (~280 chars)"] = f"Shipment note. Reference data: {blob}"
    return cases


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model-dir", default=str(ROOT / "models" / "prompt-injection"))
    parser.add_argument("--threads", default="1,2,4")
    parser.add_argument("--repeat", type=int, default=20)
    args = parser.parse_args()
    model_dir = Path(args.model_dir)
    if not model_dir.is_dir():
        print(f"no model in {model_dir}: run scripts/fetch_models.py first", file=sys.stderr)
        return 2
    for threads in (int(t) for t in args.threads.split(",")):
        clf = InjectionClassifier(model_dir, threads=threads)
        print(f"\n{clf.model_name}, {threads} thread(s)")
        for label, text in inputs().items():
            tokens = len(clf.tokenizer.encode(text).ids)
            clf.score(text + " warm-up")  # first call per shape allocates
            times = []
            for i in range(args.repeat):
                started = time.perf_counter()
                clf.score(f"{text} #{i}")  # a new suffix each time: never served from the cache
                times.append((time.perf_counter() - started) * 1000)
            times.sort()
            p95 = times[min(len(times) - 1, round(0.95 * (len(times) - 1)))]
            print(f"  {label:28} {tokens:4d} tokens  median {statistics.median(times):6.1f} ms  p95 {p95:6.1f} ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
