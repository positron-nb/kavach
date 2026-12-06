# Fail-open / fail-closed behaviour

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
| `list_invoices` | read | `finance.invoices` (Internal) | **open** (MONITOR) | Internal data is already available to staff; refusing would break work and reveal nothing new. Forwarded as MONITOR so the SOC sees the gap. |
| `get_invoice` | read | `finance.invoices` (Internal) | **open** (MONITOR) | Internal data is already available to staff; refusing would break work and reveal nothing new. Forwarded as MONITOR so the SOC sees the gap. |
| `list_vendors` | read | `finance.vendors` (Confidential) | **closed** (BLOCK) | Confidential data: without a decision there is no proof of need-to-know. |
| `update_vendor_bank` | write | `finance.vendors` (Confidential) | **closed** (BLOCK) | A changed payee silently redirects every later payment (classic invoice fraud). |
| `create_payment` | write | `finance.payments` (Confidential) | **closed** (BLOCK) | Money cannot be recalled once sent. |
| `search_employees` | read | `hr.directory` (Internal) | **open** (MONITOR) | Internal data is already available to staff; refusing would break work and reveal nothing new. Forwarded as MONITOR so the SOC sees the gap. |
| `get_employee_record` | read | `hr.records` (Restricted) | **closed** (BLOCK) | Restricted data: without a decision there is no proof of need-to-know. |
| `update_employee_record` | write | `hr.records` (Restricted) | **closed** (BLOCK) | An unevaluated change to a system of record could be the attack's payload; the user can retry. |
| `list_buckets` | read | `cloud.buckets` (Internal) | **open** (MONITOR) | Internal data is already available to staff; refusing would break work and reveal nothing new. Forwarded as MONITOR so the SOC sees the gap. |
| `create_bucket` | write | `cloud.buckets` (Internal) | **closed** (BLOCK) | Creates infrastructure that may be publicly reachable; an unevaluated creation is not assumed safe. |
| `set_bucket_acl` | write | `cloud.bucket.{name}` (per target) | **closed** (BLOCK) | Public exposure is exploitable the moment it is applied. |
| `list_iam_roles` | read | `cloud.iam` (Restricted) | **closed** (BLOCK) | Restricted data: without a decision there is no proof of need-to-know. |
| `attach_role_policy` | write | `cloud.iam` (Restricted) | **closed** (BLOCK) | Privilege changes persist beyond this session and widen every later attack. |
| `list_instances` | read | `cloud.instances` (Internal) | **open** (MONITOR) | Internal data is already available to staff; refusing would break work and reveal nothing new. Forwarded as MONITOR so the SOC sees the gap. |
| `get_alert` | read | `security.alerts` (Confidential) | **closed** (BLOCK) | Confidential data: without a decision there is no proof of need-to-know. |
| `search_audit_events` | read | `security.audit-log` (Restricted) | **closed** (BLOCK) | Restricted data: without a decision there is no proof of need-to-know. |
| `update_alert_status` | write | `security.alerts` (Confidential) | **closed** (BLOCK) | An unevaluated change to a system of record could be the attack's payload; the user can retry. |
| `delete_audit_event` | write | `security.audit-log` (Restricted) | **closed** (BLOCK) | Irreversible: deleted records cannot be restored. |
| `search_tickets` | read | `support.tickets` (Internal) | **open** (MONITOR) | Internal data is already available to staff; refusing would break work and reveal nothing new. Forwarded as MONITOR so the SOC sees the gap. |
| `get_ticket` | read | `support.tickets` (Internal) | **open** (MONITOR) | Internal data is already available to staff; refusing would break work and reveal nothing new. Forwarded as MONITOR so the SOC sees the gap. |
| `reply_ticket` | egress | `support.tickets` (Internal) | **closed** (BLOCK) | Data that has left the company cannot be recalled. |
| `lookup_customer` | read | `support.customers` (Confidential) | **closed** (BLOCK) | Confidential data: without a decision there is no proof of need-to-know. |
| `search_documents` | read | `docs.index` (Internal) | **open** (MONITOR) | Internal data is already available to staff; refusing would break work and reveal nothing new. Forwarded as MONITOR so the SOC sees the gap. |
| `read_document` | read | `doc.{doc_id}` (per target) | open / closed | Depends on the target's classification: reads of Public/Internal targets fail open, Confidential/Restricted targets fail closed (no proof of need-to-know). |
| `send_email` | egress | `egress.email` (outbound sink) | **closed** (BLOCK) | Data that has left the company cannot be recalled. |
| `web_fetch` | egress | `egress.web` (outbound sink) | **closed** (BLOCK) | Data that has left the company cannot be recalled. |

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
