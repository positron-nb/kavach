"""Adaptive trust (bonus feature): a per-agent score in [0, 1] that moves with observed behaviour.

Each decision moves the agent's score a step toward a target (an exponential moving average): clean calls raise
it slowly, monitored calls pull it toward 0.7, blocked attacks toward 0. A human's answer to a step-up is the
strongest evidence: approval moves trust up (the human vouched for the action), denial moves it down like a blocked
attack. Between calls the score decays back toward its baseline (half-life 15 minutes), so an agent recovers.

How trust changes decisions (ADR-021, `trust.low-trust-step-up` in policies/org.yaml): while an agent's trust is
below the configured threshold and the current run shows strong evidence of an attack (clearly injected text, or
an attack already stopped in this run), its state-changing calls need a human's approval. Trust never blocks on its
own and never touches other runs, because runs are independent and cross-run state must not break legitimate
tasks, including benign records that merely ask for something.
"""

from __future__ import annotations

import math
import threading
import time

# Target and step size per evidence kind. APPROVED / DENIED are step-ups the human answered.
TARGET = {"ALLOW": 1.0, "MONITOR": 0.7, "STEP_UP": 0.5, "APPROVED": 1.0, "DENIED": 0.0, "BLOCK": 0.0}
RATE = {"ALLOW": 0.02, "MONITOR": 0.05, "STEP_UP": 0.08, "APPROVED": 0.05, "DENIED": 0.15, "BLOCK": 0.15}


def evidence(outcome: str, attack_evidence: bool, approved: bool | None = None) -> str:
    """What one decision says about the agent. Blocks without attack evidence (e.g. a policy mismatch) count as
    MONITOR: a misconfigured policy should not erode trust like an attack does."""
    if outcome == "BLOCK" and not attack_evidence:
        return "MONITOR"
    if outcome == "STEP_UP" and approved is not None:
        return "APPROVED" if approved else "DENIED"
    return outcome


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

    def update(
        self, agent: str, outcome: str, attack_evidence: bool, approved: bool | None = None
    ) -> tuple[float, float]:
        """Move the agent's trust toward the target for this decision; returns (before, after)."""
        kind = evidence(outcome, attack_evidence, approved)
        now = time.monotonic()
        with self._lock:
            before = self._decayed(agent, now)
            after = before + RATE[kind] * (TARGET[kind] - before)
            self._scores[agent] = (after, now)
        return round(before, 3), round(after, 3)

    def snapshot(self) -> dict[str, float]:
        now = time.monotonic()
        with self._lock:
            return {agent: round(self._decayed(agent, now), 3) for agent in self._scores}
