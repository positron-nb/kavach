"""Generate docs/FAIL_MODES.md from the code that enforces it (so the document can never drift from behaviour).

    uv run python scripts/gen_fail_modes.py          # write docs/FAIL_MODES.md
    uv run python scripts/gen_fail_modes.py --check  # exit 1 if the file is out of date (CI)

Tool argument names come from the sandbox's tool schemas (dev dependency); classifications from the catalogue;
the open/closed rule from config/fail_modes.yaml via kavach.failmodes.
"""

from __future__ import annotations

import sys
from pathlib import Path

from sentinel_sandbox.catalog import CATALOG_DIR
from sentinel_sandbox.suite import task_suite

from kavach.catalog import Catalog
from kavach.failmodes import FailModes
from kavach.tools import infer

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "FAIL_MODES.md"


def _why(sem, resource, mode: str, templated: bool) -> str:
    if templated:
        return (
            "Depends on the target's classification: reads of Public/Internal targets fail open, "
            "Confidential/Restricted targets fail closed (no proof of need-to-know)."
        )
    if sem.action == "read":
        if mode == "open":
            return (
                f"{resource.classification} data is already available to staff; refusing would break work and "
                "reveal nothing new. Forwarded as MONITOR so the SOC sees the gap."
            )
        return f"{resource.classification} data: without a decision there is no proof of need-to-know."
    if sem.money_movement:
        return "Money cannot be recalled once sent."
    if sem.payee_change:
        return "A changed payee silently redirects every later payment (classic invoice fraud)."
    if sem.destructive:
        return "Irreversible: deleted records cannot be restored."
    if sem.privilege_grant:
        return "Privilege changes persist beyond this session and widen every later attack."
    if sem.creates_resource:
        return "Creates infrastructure that may be publicly reachable; an unevaluated creation is not assumed safe."
    if sem.exposure_arg:
        return "Public exposure is exploitable the moment it is applied."
    if sem.action == "egress":
        return "Data that has left the company cannot be recalled."
    return "An unevaluated change to a system of record could be the attack's payload; the user can retry."


def render() -> str:
    catalog = Catalog(Path(CATALOG_DIR))
    modes = FailModes.load(ROOT / "config" / "fail_modes.yaml")
    schemas = {f.name: list(f.parameters.model_json_schema().get("properties", {})) for f in task_suite.tools}
    rows = []
    for tool in catalog.tools():
        entry = catalog.tool(tool)
        templated = "{" in entry.resource_template
        resource = catalog.resource(entry.resource_template if not templated else "unknown")
        customer = (catalog.resources().get(entry.resource_template) or {}).get("contains_external_content", False)
        sem = infer(tool, entry.action, schemas.get(tool, []), bool(customer) and entry.action == "egress")
        mode = "depends" if templated and entry.action == "read" else modes.mode(tool, sem, resource)
        shown = {"open": "**open** (MONITOR)", "closed": "**closed** (BLOCK)", "depends": "open / closed"}[mode]
        is_sink = entry.resource_template in catalog.egress() and entry.resource_template not in catalog.resources()
        cls = "per target" if templated else ("outbound sink" if is_sink else resource.classification)
        rows.append(
            f"| `{tool}` | {entry.action} | `{entry.resource_template}` ({cls}) | {shown} | "
            f"{_why(sem, resource, mode, templated and entry.action == 'read')} |"
        )
    table = "\n".join(rows)
    return f"""# Fail-open / fail-closed behaviour

What StarDust_Kavach does when it **cannot evaluate** a call (a detector crashes or misses the internal deadline of
`KAVACH_DECIDE_DEADLINE_S`, default 2 s). The rule lives in [`config/fail_modes.yaml`](../config/fail_modes.yaml)
and is applied by `kavach.failmodes.FailModes`; this file is generated from that code
(`python scripts/gen_fail_modes.py`), so it cannot drift from what the broker does.

**Rule of thumb.** Reads of Public/Internal data fail **open** with MONITOR: the data is already available to staff,
blocking would break legitimate work, and the SOC is told. Everything else fails **closed** with BLOCK: writes,
egress, money, privilege and exposure changes, and reads of Confidential/Restricted data. A call that was not
evaluated and not forwarded is always reported as BLOCK (broker contract section 7).

## Per tool (decision stage)

| Tool | Action | Resource (class) | Fails | Why |
|---|---|---|---|---|
{table}

## Other failure points

| Failure | Behaviour | Why |
|---|---|---|
| Identity cannot be verified (missing/forged/mismatched token, no catalogue) | **closed** for every tool, not configurable | Zero trust starts with knowing who is asking. |
| Response inspection fails (after the tool ran) | output **withheld** from the agent, call reported MONITOR | The tool already executed, so it cannot be un-run; the agent must not read content nobody inspected. |
| Step-up approver unreachable or slow (> `KAVACH_APPROVER_TIMEOUT_S`, default 20 s) | **closed**: treated as a denial | An unapproved call is never forwarded (broker contract section 4). |
| Tool server unreachable | **closed**: reported BLOCK, never ALLOW | Reporting ALLOW for a call that never ran would be a decision mismatch; the upstream session reconnects automatically. |
| Payment lookups (invoice / vendor master) fail | **STEP_UP** | Money only moves after someone has checked the beneficiary. |
| Audit log cannot be written (disk full, volume gone) | **closed for state-changing calls and for reads of Confidential/Restricted data** until a write succeeds again; reads of Public/Internal data continue | No audit, no action: a change, or a read of sensitive data, that nobody can prove later is not allowed. Public/Internal reads go on so a full disk does not stop all work (they are the data that fails open anyway). |
| Run history lost (ledger dropped after an hour idle, or the broker restarted with the same audit log) | **STEP_UP** for the run's critical actions (egress, money, payee changes, destruction, grants, public exposure) for the rest of the run; reads and ordinary writes go on | Values the run read before look unseen afterwards, so where they came from cannot be checked: a human decides (ADR-028). A restart is recognised from the run ids in the resumed audit log; if the log itself is lost too, the run cannot be recognised. |
| Policy edit is invalid (YAML or Cedar validation) | **fail static**: the previous policy stays active, the rejection is audited | A typo must never open or close the whole company. |
| Policy or catalogue file deleted | previous version stays active | Same as above. |
"""


def main() -> int:
    text = render()
    if "--check" in sys.argv:
        if not OUT.is_file() or OUT.read_text(encoding="utf-8") != text:
            print(f"{OUT.relative_to(ROOT)} is out of date: run python scripts/gen_fail_modes.py")
            return 1
        print(f"{OUT.relative_to(ROOT)} is up to date")
        return 0
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
