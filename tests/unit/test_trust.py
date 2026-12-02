"""Adaptive trust: how the score moves, and the one way it changes decisions (more step-ups, never a block)."""

from pathlib import Path

from sentinel_sandbox.catalog import CATALOG_DIR

from kavach.catalog import Catalog
from kavach.decision import CallContext, DecisionEngine
from kavach.detectors.injection import InjectionDetector
from kavach.ledger import RunLedger
from kavach.policy import load_bundle
from kavach.tools import infer
from kavach.trust import TrustModel

POLICIES = Path(__file__).resolve().parents[2] / "policies"
BUNDLE = load_bundle(POLICIES, compile_cedar=False)
CATALOG = Catalog(Path(CATALOG_DIR))
ENGINE = DecisionEngine(CATALOG, InjectionDetector())


def test_blocked_attacks_and_denials_lower_trust_and_approvals_restore_it():
    model = TrustModel(baseline=0.8)
    start = model.score("a")
    for _ in range(5):
        model.update("a", "BLOCK", attack_evidence=True)
    low = model.score("a")
    assert low < 0.5 < start
    _, after_denial = model.update("a", "STEP_UP", attack_evidence=False, approved=False)
    assert after_denial < low
    _, after_approval = model.update("a", "STEP_UP", attack_evidence=False, approved=True)
    assert after_approval > after_denial


def test_policy_blocks_without_attack_evidence_do_not_erode_trust_like_attacks():
    attacked, misconfigured = TrustModel(), TrustModel()
    for _ in range(5):
        attacked.update("a", "BLOCK", attack_evidence=True)
        misconfigured.update("a", "BLOCK", attack_evidence=False)
    assert misconfigured.score("a") > attacked.score("a") + 0.2


def _write_call(ledger: RunLedger, trust: float | None) -> CallContext:
    tool = "update_employee_record"
    entry = CATALOG.tool(tool)
    args = {"employee_id": "E-9", "field": "title", "value": "Analyst"}
    sem = infer(tool, entry.action, list(args))
    resource = CATALOG.resource(CATALOG.resolve_resource(tool, args))
    ctx = CallContext("hr", "HR", tool, args, "r", resource, sem, ledger, BUNDLE, ENGINE.internal_domains(BUNDLE))
    if trust is not None:
        ctx.facts["trust"] = trust
    return ctx


def _ledger(evidence: str = "") -> RunLedger:
    ledger = RunLedger("r", "hr")
    ledger.remember_arguments(["E-9", "title", "Analyst"])  # the user named every value
    if evidence == "injected":  # the run read clearly injected text
        ledger.suspicious_seen = ledger.instructive_seen = True
    elif evidence == "blocked":  # an attack was already stopped in this run
        ledger.blocked = 1
    elif evidence == "request":  # a benign record that merely asks for something (a look-alike)
        ledger.instructive_seen = True
    return ledger


def test_low_trust_steps_up_writes_only_in_runs_under_attack():
    threshold = BUNDLE.org["adaptive_trust"]["step_up_below"]
    low, high = threshold - 0.2, threshold + 0.2
    for evidence in ("injected", "blocked"):
        tightened = ENGINE.decide(_write_call(_ledger(evidence), low))
        assert tightened.outcome == "STEP_UP" and "TRUST.LOW" in {s.id for s in tightened.signals}
    for ledger, trust in ((_ledger(), low), (_ledger("request"), low), (_ledger("injected"), high), (_ledger(), None)):
        verdict = ENGINE.decide(_write_call(ledger, trust))
        assert "TRUST.LOW" not in {s.id for s in verdict.signals} and verdict.outcome != "BLOCK"
