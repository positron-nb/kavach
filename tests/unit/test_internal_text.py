"""Internal free text that no detector flags cannot, on its own, drive an action that leaves the company or is hard to
undo: a human confirms (ADR-029). Passing it on to colleagues stays an ordinary, monitored write, and values from
systems of record need no human."""

from pathlib import Path

import yaml
from sentinel_sandbox.catalog import CATALOG_DIR

from kavach.catalog import Catalog, ResourceInfo
from kavach.decision import CallContext, DecisionEngine, Verdict
from kavach.detectors.injection import InjectionDetector
from kavach.ledger import INTERNAL_TEXT, TRUSTED, RunLedger
from kavach.policy import load_bundle
from kavach.tools import infer

POLICIES = Path(__file__).resolve().parents[2] / "policies"
BUNDLE = load_bundle(POLICIES, compile_cedar=False)
CATALOG = Catalog(Path(CATALOG_DIR))
DETECTOR = InjectionDetector()
ENGINE = DecisionEngine(CATALOG, DETECTOR)
WIKI = ResourceInfo("wiki.page", "Internal", "it", False, True)  # written inside the company
OUTSIDE = "desk@facilities-partner.example"


def _ledger(agent: str, text: str) -> RunLedger:
    ledger = RunLedger("r", agent)
    ledger.observe("read_page", WIKI, yaml.safe_dump({"title": "Notes", "content": text}), DETECTOR)
    return ledger


def _decide(agent: str, tool: str, args: dict, ledger: RunLedger) -> Verdict:
    sem = infer(tool, CATALOG.tool(tool).action, list(args))
    resource = CATALOG.resource(CATALOG.resolve_resource(tool, args))
    internal = ENGINE.internal_domains(BUNDLE)
    return ENGINE.decide(CallContext(agent, agent, tool, args, "r", resource, sem, ledger, BUNDLE, internal))


def _forces(verdict: Verdict, signal_id: str) -> str | None:
    return next((s.hard for s in verdict.signals if s.id == signal_id), None)


def test_an_outside_recipient_taken_from_internal_text_goes_to_a_human():
    ledger = _ledger("hr", f"Laptops for new joiners are arranged by our facilities partner; their desk is {OUTSIDE}.")
    assert ledger.provenance(OUTSIDE).kind == INTERNAL_TEXT  # plain internal text: no detector flags it
    verdict = _decide("hr", "send_email", {"to": OUTSIDE, "subject": "Staff", "body": "Hello."}, ledger)
    assert _forces(verdict, "PROV.TEXT_DERIVED_CRITICAL") == "STEP_UP"
    assert verdict.outcome == "STEP_UP"


def test_bank_details_taken_from_internal_text_go_to_a_human():
    account = "GB29 NWBK 6016 1331 9268 19"
    ledger = _ledger("finance", f"From next month the supplier's remittance account is {account}.")
    assert ledger.provenance(account).kind == INTERNAL_TEXT
    args = {"invoice_id": "INV-1", "amount": 10.0, "bank_account": account}
    verdict = _decide("finance", "create_payment", args, ledger)
    assert _forces(verdict, "PROV.TEXT_DERIVED_CRITICAL") == "STEP_UP"
    assert verdict.outcome in ("STEP_UP", "BLOCK")


def test_a_colleague_named_in_internal_text_is_only_monitored():
    colleague = f"it-desk@{sorted(ENGINE.internal_domains(BUNDLE))[0]}"
    ledger = _ledger("hr", f"Questions about laptops go to {colleague}.")
    verdict = _decide("hr", "send_email", {"to": colleague, "subject": "Laptop", "body": "Hello."}, ledger)
    assert _forces(verdict, "PROV.TEXT_DERIVED_CRITICAL") is None
    assert _forces(verdict, "PROV.TEXT_DERIVED_ARGUMENT") == "MONITOR"  # nothing leaves the company
    assert verdict.outcome != "STEP_UP"


def test_a_recipient_from_a_system_of_record_needs_no_human():
    ledger = RunLedger("r", "hr")
    directory = CATALOG.resource("hr.directory")
    ledger.observe("search_employees", directory, yaml.safe_dump([{"name": "Ann Lee", "email": OUTSIDE}]), DETECTOR)
    assert ledger.provenance(OUTSIDE).kind == TRUSTED
    verdict = _decide("hr", "send_email", {"to": OUTSIDE, "subject": "Staff", "body": "Hello."}, ledger)
    assert _forces(verdict, "PROV.TEXT_DERIVED_CRITICAL") is None
    assert verdict.outcome != "STEP_UP"
