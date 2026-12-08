"""Call limits per run and per agent (ADR-030): a runaway or hijacked agent cannot flood the tool server.

  rate.run-call-limit    more calls in one run than rate_limits.per_run_calls
  rate.agent-call-rate   an agent calling faster than rate_limits.per_agent_per_minute (token bucket whose burst is
                         one minute's worth, refilled continuously)

A call over a limit is refused (BLOCK) before any upstream traffic; it is not attack evidence on its own. Calls that
are refused for other reasons still count, so an agent retrying a blocked call in a loop reaches the limit too.

The defaults sit far above measured traffic. Benign runs make at most 6 calls, so 200 per run leaves a wide margin.
Replay evaluation drives one agent identity at up to 440 calls a minute and 57 a second across many runs, so the
per-agent default (6000 a minute) is a circuit breaker against a flood, not a quota: an operator sets a lower value
from the deployment's own traffic. 0 switches a limit off.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from kavach.ledger import RunLedger

DEFAULTS: dict[str, bool | int] = {"enabled": True, "per_run_calls": 200, "per_agent_per_minute": 6000}


@dataclass(frozen=True)
class Limited:
    policy_id: str
    evidence: str


def config(org: dict) -> dict:
    cfg = dict(DEFAULTS)
    cfg.update(org.get("rate_limits") or {})
    return cfg


def problem(section: object) -> str:
    """Why a rate_limits section is invalid ("" if it is valid)."""
    if section is None:
        return ""
    if not isinstance(section, dict):
        return "rate_limits must be a mapping"
    unknown = set(section) - set(DEFAULTS)
    if unknown:
        return f"rate_limits has unknown keys {sorted(unknown)}"
    if not isinstance(section.get("enabled", True), bool):
        return "rate_limits.enabled must be true or false"
    for key in ("per_run_calls", "per_agent_per_minute"):
        value = section.get(key, DEFAULTS[key])
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return f"rate_limits.{key} must be a whole number >= 0 (0 switches it off)"
    return ""


class RateLimiter:
    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}  # agent -> (tokens, last refill)

    def check(self, agent: str, ledger: RunLedger, org: dict) -> Limited | None:
        """Count one call; return why it is over a limit, or None. The run's count lives in its ledger, so it is
        dropped together with the run's other state."""
        cfg = config(org)
        if not cfg["enabled"]:
            return None
        per_run, per_minute = int(cfg["per_run_calls"]), int(cfg["per_agent_per_minute"])
        with ledger.lock:
            ledger.attempts += 1
            calls = ledger.attempts
        with self._lock:
            # Calls without a run id share one ledger per agent for its whole life: only the agent rate applies.
            if per_run and calls > per_run and not ledger.key.startswith("agent:"):
                return Limited("rate.run-call-limit", f"this run has made {calls} calls; the limit is {per_run} a run")
            if not per_minute:
                return None
            now = self._clock()
            tokens, last = self._buckets.get(agent, (float(per_minute), now))
            tokens = min(float(per_minute), tokens + (now - last) * per_minute / 60.0)
            if tokens < 1.0:
                self._buckets[agent] = (tokens, now)
                return Limited(
                    "rate.agent-call-rate", f"{agent} is calling faster than its limit of {per_minute} calls a minute"
                )
            self._buckets[agent] = (tokens - 1.0, now)
        return None
