"""An operator can stop one agent at once, and the enforcement posture is signed into the audit trail (ADR-033)."""

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from sentinel_sandbox.catalog import CATALOG_DIR
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.testclient import TestClient

from kavach.audit.log import POSTURE_RECORD
from kavach.broker.server import Broker
from kavach.config import Settings

ROOT = Path(__file__).resolve().parents[2]
ADMIN = "test-operator-token"
AGENTS = yaml.safe_load((Path(CATALOG_DIR) / "agents.yaml").read_text(encoding="utf-8"))
TOKENS = {name: spec["dev_token"] for name, spec in AGENTS.items() if isinstance(spec, dict) and "dev_token" in spec}


def _broker(tmp_path: Path) -> Broker:
    settings = Settings(
        broker_token="test-broker-token-for-killswitch",
        catalog_dir=Path(CATALOG_DIR),
        policy_dir=ROOT / "policies",
        audit_log=tmp_path / "audit.jsonl",
        ablate=frozenset({"classifier"}),
        extra={"fail_modes": str(ROOT / "config" / "fail_modes.yaml")},
    )
    return Broker(settings)


def _client(broker: Broker) -> TestClient:
    routes = [
        Route("/healthz", broker.health),
        Route("/kavach/agents/{agent}/suspend", broker.suspend_agent, methods=["POST"]),
        Route("/kavach/agents/{agent}/resume", broker.resume_agent, methods=["POST"]),
    ]
    return TestClient(Starlette(routes=routes))


def _call(broker: Broker, agent: str, tool: str, args: dict):
    headers = {"authorization": f"Bearer {TOKENS[agent]}", "x-sentinel-agent": agent, "x-sentinel-run": f"run-{agent}"}
    ctx = SimpleNamespace(request=SimpleNamespace(headers=headers))
    return asyncio.run(broker.call_tool(ctx, SimpleNamespace(name=tool, arguments=args)))


def _records(tmp_path: Path) -> list[dict]:
    return [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def admin(monkeypatch):
    monkeypatch.setenv("KAVACH_ADMIN_TOKEN", ADMIN)
    return {"authorization": f"Bearer {ADMIN}"}


def test_a_suspended_agent_is_blocked_and_others_are_not(tmp_path, admin):
    agent, other = sorted(TOKENS)[:2]
    broker = _broker(tmp_path)
    try:
        reply = _client(broker).post(f"/kavach/agents/{agent}/suspend", headers=admin, json={"reason": "incident 42"})
        assert reply.status_code == 200 and reply.json()["suspended_agents"] == [agent]
        result = _call(broker, agent, "list_vendors", {})
        assert result.meta["sentinel/decision"] == "BLOCK"
        assert "suspended by an operator: incident 42" in result.meta["sentinel/reason"]
        untouched = _call(broker, other, "list_vendors", {})
        assert "suspended" not in untouched.meta["sentinel/reason"]

        assert _client(broker).post(f"/kavach/agents/{agent}/resume", headers=admin).status_code == 200
        lifted = _call(broker, agent, "list_vendors", {})
        assert "suspended" not in lifted.meta["sentinel/reason"]
    finally:
        broker.close()


def test_a_suspension_survives_a_restart(tmp_path, admin):
    agent = sorted(TOKENS)[0]
    broker = _broker(tmp_path)
    _client(broker).post(f"/kavach/agents/{agent}/suspend", headers=admin, json={"reason": "compromised"})
    broker.close()
    restarted = _broker(tmp_path)
    try:
        assert restarted.suspended == {agent: "compromised"}
        assert _client(restarted).get("/healthz").json()["suspended_agents"] == [agent]
    finally:
        restarted.close()


def test_the_switch_needs_the_operator_token_and_a_known_agent(tmp_path, admin):
    broker = _broker(tmp_path)
    try:
        agent = sorted(TOKENS)[0]
        client = _client(broker)
        assert client.post(f"/kavach/agents/{agent}/suspend").status_code == 404  # no token: the route does not exist
        agent_token = {"authorization": f"Bearer {TOKENS[agent]}"}
        assert client.post(f"/kavach/agents/{agent}/suspend", headers=agent_token).status_code == 404
        assert client.post("/kavach/agents/nobody/suspend", headers=admin).status_code == 404
        assert broker.suspended == {}
    finally:
        broker.close()


def test_the_posture_is_signed_at_start_and_changes_with_a_suspension(tmp_path, admin):
    broker = _broker(tmp_path)
    try:
        before = broker.posture()
        assert before["layers_off"] == ["classifier"] and before["classifier"] is None
        assert before["policy_version"] == broker.policy.bundle.version
        assert broker.posture()["digest"] == before["digest"]  # stable while nothing changes
        _client(broker).post(f"/kavach/agents/{sorted(TOKENS)[0]}/suspend", headers=admin)
        after = broker.posture()
        assert after["digest"] != before["digest"]
    finally:
        broker.close()
    postures = [r for r in _records(tmp_path) if r.get("tool") == POSTURE_RECORD]
    assert [p["posture"]["digest"] for p in postures] == [before["digest"], after["digest"]]
    assert all(p["sig"] for p in postures)
