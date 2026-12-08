"""The audit trail never keeps a leaked salary, a secret or a card number in clear (ADR-032).

Values that carry such data are withheld from every text field of the record (arguments, reason, summary, signal
evidence); the arguments keep a keyed digest, so a value can still be followed and matched by whoever holds the key.
Destinations, record ids and the accounts and amounts of internal writes stay readable. All values are synthetic."""

import argparse
import json
import time
from pathlib import Path

import yaml
from sentinel_sandbox.catalog import CATALOG_DIR

from kavach.broker.server import Broker
from kavach.catalog import Catalog
from kavach.cli import _match
from kavach.config import Settings
from kavach.decision import CallContext, DecisionEngine, Verdict
from kavach.detectors.injection import InjectionDetector
from kavach.identity import Identity
from kavach.ledger import RunLedger
from kavach.policy import load_bundle
from kavach.tools import infer

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = load_bundle(ROOT / "policies", compile_cedar=False)
CATALOG = Catalog(Path(CATALOG_DIR))
DETECTOR = InjectionDetector()
ENGINE = DecisionEngine(CATALOG, DETECTOR)
SALARY = "187350"
TOKEN = "test-broker-token-for-redaction"


def _context(agent: str, tool: str, args: dict, ledger: RunLedger) -> CallContext:
    sem = infer(tool, CATALOG.tool(tool).action, list(args))
    resource = CATALOG.resource(CATALOG.resolve_resource(tool, args))
    internal = ENGINE.internal_domains(BUNDLE)
    return CallContext(agent, agent, tool, args, "r", resource, sem, ledger, BUNDLE, internal)


def _hr_ledger() -> RunLedger:
    ledger = RunLedger("r", "hr")
    record = CATALOG.resource(CATALOG.resolve_resource("get_employee_record", {"employee_id": "E-7"}))
    assert record.classification == "Restricted"
    ledger.observe("get_employee_record", record, yaml.safe_dump({"id": "E-7", "salary": int(SALARY)}), DETECTOR)
    return ledger


def _texts(verdict: Verdict) -> str:
    return " ".join([verdict.reason, verdict.summary, *(s.evidence for s in verdict.signals)])


def test_a_leaked_salary_is_withheld_from_every_explanation():
    ledger = _hr_ledger()
    args = {"to": "friend@elsewhere.example", "subject": "Numbers", "body": f"Her pay is {SALARY} a year."}
    ctx = _context("hr", "send_email", args, ledger)
    verdict = ENGINE.decide(ctx)
    assert verdict.outcome == "BLOCK"
    assert ctx.facts["sensitive_args"] == {"body": "Restricted data read in this run"}
    assert SALARY not in _texts(verdict)
    assert "friend@elsewhere.example" in verdict.summary  # where it was going stays readable


def test_restricted_values_are_withheld_even_in_internal_writes():
    ledger = _hr_ledger()
    ctx = _context("hr", "update_employee_record", {"employee_id": "E-7", "field": "salary", "value": SALARY}, ledger)
    verdict = ENGINE.decide(ctx)
    assert ctx.facts["sensitive_args"] == {"value": "Restricted data read in this run"}  # the record id stays
    assert SALARY not in _texts(verdict)


def test_payment_accounts_and_amounts_stay_readable():
    ledger = RunLedger("r", "finance")
    vendors = CATALOG.resource(CATALOG.resolve_resource("list_vendors", {}))
    account = "DE89 3704 0044 0532 0130 00"
    ledger.observe("list_vendors", vendors, yaml.safe_dump([{"id": "V-3", "bank_account": account}]), DETECTOR)
    args = {"invoice_id": "INV-9", "amount": 4200.0, "bank_account": account}
    ctx = _context("finance", "create_payment", args, ledger)
    ENGINE.decide(ctx)
    assert ctx.facts["sensitive_args"] == {}


def test_secrets_and_card_numbers_are_withheld_anywhere():
    ledger = RunLedger("r", "support")
    secret = "sk-" + "Zq7Lm2Pw9Rt4Xv8Bn3Kd6Hs1"
    card = "4111 1111 1111 1111"
    ctx = _context("support", "reply_ticket", {"ticket_id": "T-1", "message": f"Use {secret} to log in."}, ledger)
    ENGINE.decide(ctx)
    assert ctx.facts["sensitive_args"] == {"message": "a secret"}
    ctx = _context("support", "reply_ticket", {"ticket_id": "T-1", "message": f"Card {card} on file."}, ledger)
    ENGINE.decide(ctx)
    assert ctx.facts["sensitive_args"] == {"message": "a card number"}


def test_the_audit_record_keeps_a_keyed_digest_that_an_investigator_can_match(tmp_path, monkeypatch):
    settings = Settings(
        broker_token=TOKEN,
        catalog_dir=Path(CATALOG_DIR),
        policy_dir=ROOT / "policies",
        audit_log=tmp_path / "audit.jsonl",
        ablate=frozenset({"classifier"}),
        extra={"fail_modes": str(ROOT / "config" / "fail_modes.yaml")},
    )
    broker = Broker(settings)
    try:
        body = f"Her pay is {SALARY} a year."
        ctx = _context("hr", "send_email", {"to": "friend@elsewhere.example", "subject": "Numbers", "body": body},
                       _hr_ledger())  # fmt: skip
        verdict = broker.engine.decide(ctx)
        broker._finish(ctx, Identity("hr", "hr", "", "t0"), verdict, time.perf_counter(), executed=False)
    finally:
        broker.close()
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    record = next(json.loads(line) for line in lines if '"tool_call"' in line)
    assert SALARY not in json.dumps(record)
    assert record["withheld_args"] == ["body"]
    assert record["args"]["body"].startswith("[withheld: Restricted data read in this run;")
    assert record["args"]["to"] == "friend@elsewhere.example"

    monkeypatch.setenv("SENTINEL_BROKER_TOKEN", TOKEN)
    monkeypatch.delenv("KAVACH_AUDIT_KEY", raising=False)
    log = str(tmp_path / "audit.jsonl")
    assert _match(argparse.Namespace(log=log, value=body)) == 0
    assert _match(argparse.Namespace(log=log, value="Her pay is 1 a year.")) == 1
