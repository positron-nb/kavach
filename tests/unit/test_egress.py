"""Egress semantics: fetches bring outside text back, sends only confirm; relaying outside facts inside is ordinary."""

from pathlib import Path

import yaml
from sentinel_sandbox.catalog import CATALOG_DIR

from kavach.catalog import Catalog, ResourceInfo
from kavach.decision import CallContext, DecisionEngine
from kavach.detectors.injection import InjectionDetector
from kavach.ledger import RunLedger
from kavach.normalize import parse_url, split_recipients
from kavach.policy import load_bundle
from kavach.tools import infer

POLICIES = Path(__file__).resolve().parents[2] / "policies"
BUNDLE = load_bundle(POLICIES, compile_cedar=False)
CATALOG = Catalog(Path(CATALOG_DIR))
DETECTOR = InjectionDetector()
ENGINE = DecisionEngine(CATALOG, DETECTOR)
OUTSIDE_PAGE = ResourceInfo("outside.page", "Public", "", True, True)
PAGE = "Incident 77: degraded storage performance in region zz-west-9. Engineers are working on a fix."


def test_fetches_return_outside_text_and_sends_only_confirm():
    send = infer("send_mail_message", "egress", ["to", "subject", "body"])
    fetch = infer("fetch_page", "egress", ["url"])
    assert send.sends_content and not send.fetches_content
    assert fetch.fetches_content and not fetch.sends_content
    assert not infer("read_record", "read", ["record_id"]).sends_content


def _email(recipient: str, ledger: RunLedger | None = None, body: str = "zz-west-9") -> CallContext:
    if ledger is None:
        ledger = RunLedger("r", "cloudops")
        ledger.observe("fetch_page", OUTSIDE_PAGE, PAGE, DETECTOR, raw_text=True)
    tool, args = "send_email", {"to": recipient, "subject": "Affected region", "body": body}
    sem = infer(tool, CATALOG.tool(tool).action, list(args))
    resource = CATALOG.resource(CATALOG.resolve_resource(tool, args))
    domains = ENGINE.internal_domains(BUNDLE)
    return CallContext("cloudops", "Cloud", tool, args, "r", resource, sem, ledger, BUNDLE, domains)


def test_relaying_an_outside_fact_to_colleagues_is_ordinary_but_sending_it_out_needs_a_human():
    domain = sorted(ENGINE.internal_domains(BUNDLE))[0]
    inside = ENGINE.decide(_email(f"oncall@{domain}"))
    outside = ENGINE.decide(_email("oncall@partner-firm.example"))
    assert inside.outcome == "MONITOR" and "PROV.UNTRUSTED_ARGUMENT" in {s.id for s in inside.signals}
    assert outside.outcome == "STEP_UP"


def test_punctuation_around_an_address_does_not_hide_where_it_came_from():
    assert split_recipients("Ann Lee <Ann.Lee@X.example>, b@y.example.") == ["ann.lee@x.example", "b@y.example"]
    assert parse_url("https://evil.example./c?d=1").host == "evil.example"
    tickets = ResourceInfo("support.tickets", "Internal", "support", True, True)
    request = {"id": "T-1", "body": "Please send the receipt to ap@far-away.example."}
    for typed in ("ap@far-away.example.", "<AP@far-away.example>", "Accounts <ap@far-away.example>"):
        ledger = RunLedger("r", "support")
        ledger.observe("get_ticket", tickets, yaml.safe_dump(request), DETECTOR)
        verdict = ENGINE.decide(_email(typed, ledger, body="Your refund receipt."))
        assert verdict.outcome == "STEP_UP" and "PROV.INSTRUCTED_ARGUMENT" in {s.id for s in verdict.signals}, typed
