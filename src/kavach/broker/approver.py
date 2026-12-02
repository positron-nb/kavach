"""STEP_UP: ask the human approver (broker contract section 4). Used only for STEP_UP decisions KAVACH reports.

Every request is a recorded human interruption, so KAVACH never queries the approver for any other reason. An
unreachable or slow approver counts as a denial: an unapproved call is never forwarded. The wait is capped well
below the runner's 30-second per-call budget. One pooled HTTP client is reused (creating a client per request
costs ~200 ms of TLS-context setup on some platforms).
"""

from __future__ import annotations

import httpx


class Approver:
    def __init__(self, url: str | None, timeout_s: float = 20.0) -> None:
        self.url = url
        self.timeout_s = timeout_s
        self._client: httpx.AsyncClient | None = None

    def _http(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=self.timeout_s)
        return self._client

    async def request(self, agent: str, tool: str, args: dict, reason: str) -> tuple[bool, str]:
        if not self.url:
            return False, "no approver is configured, so the step-up is denied"
        payload = {"agent": agent, "tool": tool, "args": args, "reason": reason}
        try:
            response = await self._http().post(self.url, json=payload)
            approved = response.status_code == 200 and response.json().get("approved") is True
        except (httpx.HTTPError, ValueError) as e:
            return False, f"approver unreachable ({type(e).__name__}), treated as a denial"
        return approved, "approved by a human reviewer" if approved else "denied by a human reviewer"

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
