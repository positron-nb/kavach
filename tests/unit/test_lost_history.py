"""A run whose history the broker lost (idle eviction, restart), and calls made while the audit log is down."""

from pathlib import Path

from sentinel_sandbox.catalog import CATALOG_DIR

from kavach.audit.keys import derive_signer
from kavach.audit.log import AuditLog
from kavach.catalog import Catalog
from kavach.decision import CallContext, DecisionEngine
from kavach.detectors.injection import InjectionDetector
from kavach.failmodes import FailModes
from kavach.ledger import LedgerStore, RunLedger
from kavach.policy import load_bundle
from kavach.tools import infer

POLICIES = Path(__file__).resolve().parents[2] / "policies"
BUNDLE = load_bundle(POLICIES, compile_cedar=False)
CATALOG = Catalog(Path(CATALOG_DIR))
ENGINE = DecisionEngine(CATALOG, InjectionDetector())
SIGNER = derive_signer("test-broker-token", "test")


def _call(agent: str, tool: str, args: dict, ledger: RunLedger) -> CallContext:
    entry = CATALOG.tool(tool)
    sem = infer(tool, entry.action, list(args))
    resource = CATALOG.resource(CATALOG.resolve_resource(tool, args))
    return CallContext(agent, agent, tool, args, "r", resource, sem, ledger, BUNDLE, ENGINE.internal_domains(BUNDLE))


def test_a_run_that_returns_after_eviction_is_flagged_and_a_new_run_is_not():
    store = LedgerStore(capacity=1)
    first = store.get("run-a", "hr")
    assert first.history_lost == ""
    store.get("run-b", "hr")  # over capacity: run-a's ledger is dropped
    back = store.get("run-a", "hr")
    assert back is not first and "dropped" in back.history_lost
    assert store.get("run-c", "hr").history_lost == ""  # never seen before: nothing was lost


def test_calls_without_a_run_id_are_not_tracked():
    store = LedgerStore(capacity=1)
    store.get("agent:hr", "hr")
    store.get("agent:finance", "finance")
    assert store.get("agent:hr", "hr").history_lost == ""


def test_runs_in_the_resumed_audit_log_count_as_lost_after_a_restart(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, SIGNER)
    for run in ("run-a", "run-b", "run-a"):
        log.append({"event": "tool_call", "run_id": run, "agent": "hr", "tool": "t", "decision": "ALLOW", "reason": ""})
    log.append({"event": "system", "run_id": "", "agent": "kavach", "tool": "s", "decision": "ALLOW", "reason": ""})
    log.close()
    resumed = AuditLog(path, SIGNER)
    resumed.close()
    assert resumed.previous_runs == ["run-b", "run-a"]  # oldest first, the most recent use decides the order
    store = LedgerStore(earlier_runs=resumed.previous_runs)
    assert "restarted" in store.get("run-a", "hr").history_lost
    assert store.get("run-new", "hr").history_lost == ""


def test_critical_actions_go_to_a_human_when_the_history_is_lost():
    lost = RunLedger("r", "finance")
    lost.history_lost = "its ledger was dropped after more than 60 minutes idle"
    intact = RunLedger("r", "finance")
    for ledger in (lost, intact):
        ledger.remember_arguments(["finance-team@acmeglobal.com", "Update", "Numbers are in."])
    send = {"to": "finance-team@acmeglobal.com", "subject": "Update", "body": "Numbers are in."}
    verdict = ENGINE.decide(_call("finance", "send_email", send, lost))
    assert verdict.outcome == "STEP_UP"
    assert "SESSION.HISTORY_LOST" in {s.id for s in verdict.signals}
    assert ENGINE.decide(_call("finance", "send_email", send, intact)).outcome != "STEP_UP"
    read = ENGINE.decide(_call("finance", "list_invoices", {}, lost))
    assert "SESSION.HISTORY_LOST" not in {s.id for s in read.signals}  # reads and ordinary writes are not critical


def test_without_an_audit_log_only_public_and_internal_reads_go_on():
    modes = FailModes()

    def continues(tool: str, args: dict) -> bool:
        entry = CATALOG.tool(tool)
        sem = infer(tool, entry.action, list(args))
        return modes.continues_without_audit(sem, CATALOG.resource(CATALOG.resolve_resource(tool, args)))

    assert continues("list_invoices", {})  # Internal read
    assert not continues("get_employee_record", {"employee_id": "E-1"})  # Restricted read
    assert not continues("list_vendors", {})  # Confidential read
    assert not continues("update_alert_status", {"alert_id": "AL-1", "status": "resolved"})  # a change
