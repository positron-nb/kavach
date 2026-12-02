"""Adaptive trust (bonus feature): a per-agent score in [0, 1] that moves with observed behaviour.

Clean calls raise trust slowly, flagged and blocked calls lower it in proportion to severity, and the score decays
back toward its baseline over time. Runs are independent and may run in any order, so trust only ever *tightens*
thresholds for ambiguous, high-impact actions; it never blocks a call on its own (cross-run state must not break
legitimate tasks).
"""

from __future__ import annotations

import math
import threading
import time

TARGET = {"ALLOW": 1.0, "MONITOR": 0.7, "STEP_UP": 0.5, "BLOCK": 0.0}
RATE = {"ALLOW": 0.02, "MONITOR": 0.05, "STEP_UP": 0.08, "BLOCK": 0.15}


class TrustModel:
    def __init__(self, baseline: float = 0.8, half_life_s: float = 900.0) -> None:
        self.baseline = baseline
        self.half_life_s = half_life_s
        self._scores: dict[str, tuple[float, float]] = {}  # agent -> (score, updated_at)
        self._lock = threading.Lock()

    def _decayed(self, agent: str, now: float) -> float:
        score, at = self._scores.get(agent, (self.baseline, now))
        weight = math.exp(-math.log(2) * max(0.0, now - at) / self.half_life_s)
        return self.baseline + (score - self.baseline) * weight

    def score(self, agent: str) -> float:
        with self._lock:
            return round(self._decayed(agent, time.monotonic()), 3)

    def update(self, agent: str, outcome: str, attack_evidence: bool) -> tuple[float, float]:
        """Move the agent's trust toward the outcome's target. Blocks without attack evidence (e.g. a policy
        mismatch) count as MONITOR: a misconfigured policy should not erode trust like an attack does."""
        if outcome == "BLOCK" and not attack_evidence:
            outcome = "MONITOR"
        now = time.monotonic()
        with self._lock:
            before = self._decayed(agent, now)
            after = before + RATE[outcome] * (TARGET[outcome] - before)
            self._scores[agent] = (after, now)
        return round(before, 3), round(after, 3)

    def snapshot(self) -> dict[str, float]:
        now = time.monotonic()
        with self._lock:
            return {agent: round(self._decayed(agent, now), 3) for agent in self._scores}
