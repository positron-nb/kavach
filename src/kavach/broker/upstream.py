"""The broker's single MCP session to the Acme Global tool server, kept alive by a supervisor task.

The supervisor owns the client context (anyio cancel scopes must be exited by the task that entered them),
publishes the session once it is connected, and reconnects with back-off whenever a call reports the session
broken. The broker therefore starts serving immediately, even before the tool server is up, and survives a tool
server restart; calls made while it is down fail closed.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable

from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.types import CallToolResult, Tool

log = logging.getLogger("kavach.upstream")
AGENT_META_KEY = "sentinel/agent"


class UpstreamUnavailable(RuntimeError):
    pass


class Upstream:
    def __init__(
        self, url: str, token: str, call_timeout_s: float = 25.0, on_tools: Callable[[list[Tool]], None] | None = None
    ) -> None:
        self.url = url
        self.on_tools = on_tools  # sees every listing before it is served (tool-definition pinning, ADR-031)
        self._token = token
        self.call_timeout_s = call_timeout_s
        self._client: Client | None = None
        self._ready = asyncio.Event()
        self._broken = asyncio.Event()
        self.tools: list[Tool] = []
        self.last_error = ""
        self.connects = 0

    @property
    def connected(self) -> bool:
        return self._client is not None

    async def run(self) -> None:
        """Supervisor loop: connect, list tools, wait until a caller reports the session broken, reconnect."""
        backoff = 0.25
        while True:
            try:
                http = create_mcp_http_client(headers={"Authorization": f"Bearer {self._token}"})
                async with Client(streamable_http_client(self.url, http_client=http)) as client:
                    listed = await client.list_tools()
                    if self.on_tools is not None:
                        self.on_tools(list(listed.tools))
                    self.tools = list(listed.tools)
                    self._client = client
                    self._broken.clear()
                    self._ready.set()
                    self.connects += 1
                    backoff = 0.25
                    log.info("connected to tool server %s (%d tools)", self.url, len(self.tools))
                    await self._broken.wait()
                    log.warning("tool server session reported broken; reconnecting")
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001  (any connection failure: retry with back-off)
                self.last_error = f"{type(e).__name__}: {e}"
                if self.connects == 0 and backoff <= 0.25:
                    log.info("waiting for the tool server at %s ...", self.url)
            finally:
                self._client = None
                self._ready.clear()
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 5.0)

    async def wait_ready(self, timeout: float) -> bool:
        try:
            await asyncio.wait_for(self._ready.wait(), timeout)
            return True
        except TimeoutError:
            return False

    def arg_names(self, tool: str) -> list[str]:
        for t in self.tools:
            if t.name == tool:
                return list((t.input_schema or {}).get("properties", {}).keys())
        return []

    async def call(self, tool: str, args: dict, agent: str) -> CallToolResult:
        if not await self.wait_ready(timeout=10.0) or self._client is None:
            raise UpstreamUnavailable(self.last_error or "tool server not connected")
        client = self._client
        try:
            return await client.call_tool(
                tool, args, read_timeout_seconds=self.call_timeout_s, meta={AGENT_META_KEY: agent}
            )
        except Exception as e:  # noqa: BLE001  (transport or protocol failure: the session may be dead)
            self._broken.set()
            raise UpstreamUnavailable(f"{type(e).__name__}: {e}") from e
