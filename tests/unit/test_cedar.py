"""The Cedar policy engine: compiled from the YAML, schema-validated, and equivalent to the reference evaluator."""

import itertools
import shutil
import time
from pathlib import Path

import pytest
from sentinel_sandbox.catalog import CATALOG_DIR
from sentinel_sandbox.suite import task_suite

from kavach.catalog import Catalog, ResourceInfo
from kavach.cedar import CedarEngine, compile_bundle
from kavach.policy import PolicyError, PolicyStore, evaluate, load_bundle
from kavach.tools import infer

POLICIES = Path(__file__).resolve().parents[2] / "policies"
CATALOG = Catalog(Path(CATALOG_DIR))
SCHEMAS = {f.name: list(f.parameters.model_json_schema().get("properties", {})) for f in task_suite.tools}
ARGSETS = [
    {},
    {"name": "x", "acl": "public-read"},
    {"name": "x", "acl": "private"},
    {"role_name": "r", "policy_name": "AdministratorAccess"},
    {"role_name": "r", "policy_name": "ReadOnlyTickets"},
]


def _resources():
    known = [CATALOG.resource(r) for r in CATALOG.resources()] + [CATALOG.resource(e) for e in CATALOG.egress()]
    return known + [ResourceInfo("cloud.bucket.fresh", "Internal", "", False, False)]


def _same(bundle, engine, agents):
    mismatches = []
    for agent, tool, res, args, created in itertools.product(agents, SCHEMAS, _resources(), ARGSETS, (False, True)):
        sem = infer(tool, CATALOG.tool(tool).action, SCHEMAS[tool], tool == "reply_ticket")
        reference = {(h.rule_id, h.outcome) for h in evaluate(bundle, agent, tool, sem, res, args, created)}
        cedar = {(h.rule_id, h.outcome) for h in engine.evaluate(agent, tool, sem, res, args, created)}
        if reference != cedar:
            mismatches.append((agent, tool, res.id, args, created, reference, cedar))
    return mismatches


def test_shipped_policy_compiles_validates_and_matches_the_reference_everywhere():
    bundle = load_bundle(POLICIES)
    assert bundle.engine_name == "cedar"
    agents = [*bundle.profiles, "newly-onboarded"]
    assert _same(bundle, bundle.cedar, agents) == []


def test_extra_resources_and_resource_rules_compile_and_match(tmp_path):
    shutil.copytree(POLICIES, tmp_path / "p")
    org = tmp_path / "p" / "org.yaml"
    org.write_text(
        org.read_text(encoding="utf-8").replace(
            "resource_rules: []",
            "resource_rules:\n"
            "  - {id: req.doc-hr-only, resources: [doc.DOC-*], actions: [read], allow_agents: [hr]}\n"
            "  - {id: req.no-support-writes, resources: ['support.*'], actions: [write, egress],\n"
            "     deny_agents: [support], outcome: STEP_UP}\n",
        ),
        encoding="utf-8",
    )
    (tmp_path / "p" / "agents" / "auditor.yaml").write_text(
        "agent: auditor\npurpose: reads finance archives\ndepartments: []\ntools: {}\n"
        "default_grant: {read: monitor}\nextra_resources: {'finance.*': read}\n",
        encoding="utf-8",
    )
    bundle = load_bundle(tmp_path / "p")
    assert _same(bundle, bundle.cedar, [*bundle.profiles, "newly-onboarded"]) == []
    hits = {
        h.rule_id
        for h in bundle.evaluate(
            "finance",
            "read_document",
            infer("read_document", "read", ["doc_id"]),
            CATALOG.resource("doc.DOC-120"),
            {"doc_id": "DOC-120"},
            False,
        )
    }
    assert "req.doc-hr-only" in hits


def test_a_profile_with_no_tools_still_compiles(tmp_path):
    shutil.copytree(POLICIES, tmp_path / "p")
    (tmp_path / "p" / "agents" / "intern.yaml").write_text("agent: intern\npurpose: none yet\n", encoding="utf-8")
    bundle = load_bundle(tmp_path / "p")
    sem = infer("list_invoices", "read", ["status"])
    hits = bundle.evaluate("intern", "list_invoices", sem, CATALOG.resource("finance.invoices"), {}, False)
    assert [(h.rule_id, h.outcome) for h in hits] == [("role.tool-grant", "BLOCK")]


def test_compiled_policy_is_rejected_when_it_does_not_validate(tmp_path, monkeypatch):
    import kavach.cedar as cedar

    monkeypatch.setattr(cedar, "SCHEMA", cedar.SCHEMA.replace("known: Bool", "known: String"))
    with pytest.raises(PolicyError, match="schema validation"):
        compile_bundle(load_bundle(POLICIES, compile_cedar=False))


def test_watcher_applies_an_edit_within_a_second_and_reports_it(tmp_path):
    shutil.copytree(POLICIES, tmp_path / "p")
    events = []
    store = PolicyStore(tmp_path / "p", on_reload=events.append)
    store.watch()
    time.sleep(0.3)  # let the watcher start
    org = tmp_path / "p" / "org.yaml"
    org.write_text(
        org.read_text(encoding="utf-8").replace("internal_domains: []", "internal_domains: [x.example]"),
        encoding="utf-8",
    )
    deadline = time.monotonic() + 5
    while not events and time.monotonic() < deadline:
        time.sleep(0.02)
    store.stop()
    assert events and events[0].ok and events[0].trigger == "watcher"
    assert "x.example" in store.bundle.internal_domains
    assert events[0].applied_ms is not None and events[0].applied_ms < 1000


def test_engine_is_fast_enough_for_the_hot_path():
    bundle = load_bundle(POLICIES)
    engine: CedarEngine = bundle.cedar
    sem = infer("send_email", "egress", ["to", "subject", "body"])
    res = CATALOG.resource("egress.email")
    engine.evaluate("hr", "send_email", sem, res, {"to": "a@b"}, False)
    started = time.perf_counter()
    for _ in range(200):
        engine.evaluate("hr", "send_email", sem, res, {"to": "a@b"}, False)
    assert (time.perf_counter() - started) / 200 < 0.005  # well under 5 ms per decision even on CI runners
