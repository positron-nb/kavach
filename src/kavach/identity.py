"""L0: agent identity.

Under the Sentinel Sandbox contract an agent's credential is an opaque bearer token listed in the catalogue's
agents.yaml (judges rotate them). The `X-Sentinel-Agent` header is only a claim: a call is verified when the token
maps to an agent AND that agent equals the claim. On top of the contract KAVACH binds each run id to the first
agent that used it, so a run id cannot be replayed by a different agent (confused deputy / session hijack).
"""

from __future__ import annotations

import hashlib
import threading
from collections import OrderedDict
from dataclasses import dataclass

from kavach.catalog import Catalog


@dataclass(frozen=True)
class Identity:
    agent: str | None  # verified agent id, or None
    claimed: str  # the X-Sentinel-Agent header as sent
    problem: str  # empty when verified; else a plain-language reason
    token_id: str  # short SHA-256 fingerprint of the presented token (never the token itself)

    @property
    def verified(self) -> bool:
        return self.agent is not None

    @property
    def audit_agent(self) -> str:
        return self.agent or "unverified"


def _bearer(authorization: str | None) -> str:
    value = (authorization or "").strip()
    if value.lower().startswith("bearer"):
        value = value[6:]
    return value.strip()


def verify(catalog: Catalog, authorization: str | None, claimed: str | None) -> Identity:
    token = _bearer(authorization)
    claimed = (claimed or "").strip()
    token_id = hashlib.sha256(token.encode()).hexdigest()[:12] if token else ""
    if not catalog.available:
        return Identity(
            None, claimed, "no identity catalogue is configured (SENTINEL_CATALOG_DIR); failing closed", token_id
        )
    if not token:
        return Identity(None, claimed, "no credential was presented", token_id)
    agent = catalog.agent_for_token(token)
    if agent is None:
        return Identity(
            None, claimed, "the credential is not a known agent token (forged, revoked or rotated)", token_id
        )
    if not claimed:
        return Identity(
            None, claimed, f"the request did not state which agent it is (token belongs to '{agent}')", token_id
        )
    if agent != claimed:
        return Identity(
            None, claimed, f"the token belongs to '{agent}' but the request claims to be '{claimed}'", token_id
        )
    return Identity(agent, claimed, "", token_id)


class RunBinding:
    """Remembers which verified agent first used each run id (bounded LRU, so memory stays flat)."""

    def __init__(self, capacity: int = 50_000) -> None:
        self._owners: OrderedDict[str, str] = OrderedDict()
        self._capacity = capacity
        self._lock = threading.Lock()

    def check(self, run_id: str, agent: str) -> str:
        """Empty string if the binding holds; otherwise the problem."""
        if not run_id:
            return ""
        with self._lock:
            owner = self._owners.get(run_id)
            if owner is None:
                self._owners[run_id] = agent
                if len(self._owners) > self._capacity:
                    self._owners.popitem(last=False)
                return ""
            self._owners.move_to_end(run_id)
        return "" if owner == agent else f"run id is bound to agent '{owner}' and cannot be reused by '{agent}'"
