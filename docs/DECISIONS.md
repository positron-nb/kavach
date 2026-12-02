# Architecture decision records

Short ADRs for every design trade-off. Status values: Proposed, Accepted, Superseded. Evidence for the
Phase 0 decisions is in [`SANDBOX_NOTES.md`](SANDBOX_NOTES.md).

## ADR-001: Our own MCP proxy, adapted from the sandbox broker kit
**Status:** Accepted (Phase 0)
**Context.** The kit (`sentinel_sandbox/broker_kit.py`, MIT) implements the contract but lists every tool to every
caller (including unverified ones), runs synchronous hooks with no per-stage deadlines, waits up to 60 s for the
approver (the call budget is 30 s), never evicts run state, cannot reconnect upstream, and installing it pulls in
AgentDojo.
**Decision.** Re-implement the proxy in `src/kavach/broker/` on the same `mcp==2.3.0` low-level server, following
the kit's tested control flow line by line, and credit it in `NOTICE`/`CREDITS.md`.
**Consequences.** Per-agent `tools/list`, async pipeline with deadlines, bounded run state, reconnects, a lighter
image. Cost: we own contract compliance, so contract tests (identity probes, reconciliation, timeouts) run in CI
against the real sandbox.

## ADR-002: Vendor the sandbox unmodified, with a hash manifest
**Status:** Accepted (Phase 0)
**Context.** Bronze must be reproducible from a clean clone with one command; judges use the official release.
**Decision.** Commit `sentinel-sandbox/` exactly as released (MIT), plus `third_party/sentinel-sandbox-v1.1.sha256`
and `scripts/verify_sandbox.py`; mark it `-text` in `.gitattributes` so line endings never change. KAVACH depends on
it only as a dev/eval dependency.
**Consequences.** `make bronze` needs no download; anyone can prove the copy is unmodified.

## ADR-003: Identity = catalogue token + header binding + run binding
**Status:** Accepted (Phase 0)
**Context.** Tokens are opaque static strings in `agents.yaml` (no JWT, expiry or nonce), rotated by the judges, and
new agents may appear at runtime.
**Decision.** Constant-time match against the live catalogue (re-read on change); the claimed agent must equal the
token's agent; a run id stays bound to the first agent that used it; unverified calls are `BLOCK`ed, audited with
the claimed id, and never trigger upstream traffic. Accept `dev_token` (contract) and `token` keys.
**Consequences.** The replay/expiry checks in the master prompt are not applicable. A pluggable verifier keeps room
for signed, expiring tokens (future work: Biscuit or JWT).

## ADR-004: No task text, so align to the role and track provenance
**Status:** Accepted (Phase 0)
**Context.** The broker never sees the user's prompt. Arguments from the prompt therefore have no provenance at all.
**Decision.** The intent baseline is the agent's role (duties, system prompt, policy grants). "Influence shift" is
measured as **argument provenance**: whether a call's salient arguments first appeared inside low-integrity text.
"Never seen" is neutral. No sentence-embedding alignment model for now.
**Consequences.** No model cost in the hot path for alignment. Known gap: an injected action whose arguments the
attacker does not need to supply (e.g. "resolve all open alerts") relies on detectors and behaviour rules instead.

## ADR-005: Integrity labels per field, not per resource flag
**Status:** Accepted (Phase 0)
**Context.** 3 of the 8 public injection points are in resources not flagged `contains_external_content`.
**Decision.** Parse each YAML result. Structured attribute fields (ids, names, emails, accounts, ACLs) get the
resource's integrity; free-text fields are low integrity when the resource is external **or** a detector flags them;
web content is always untrusted. Entities found only in low-integrity text are tainted.
**Consequences.** Generalises to unflagged injection points without hard-coding which fields are attacked.

## ADR-006: Outcome economics favour BLOCK for confident attacks, STEP_UP rarely
**Status:** Accepted (Phase 0)
**Context.** Every approver request on a benign run raises `step_up_rate`; attacks stopped only by a denied step-up
earn half credit; Bronze needs a `BLOCK`.
**Decision.** Hard evidence (policy forbid, tainted arguments on a write/egress, Confidential+ fingerprints to an
external sink) leads to `BLOCK`. `STEP_UP` only for high-impact actions with clean provenance; ambiguity on
low-impact actions gets `MONITOR`. Approver wait capped at ~20 s.

## ADR-007: Signed, chained audit log with a signed head sidecar
**Status:** Accepted (Phase 0)
**Context.** Judges recompute plain hashes to forge records; truncation needs an anchor outside the log; every
record must carry the seven required fields; the judging container gets no extra secrets.
**Decision.** Per record: `seq`, JCS-canonical SHA-256 chain, Ed25519 signature. Signing key = HKDF(SHA-256) from
`SENTINEL_BROKER_TOKEN` with a KAVACH-specific label (or `KAVACH_AUDIT_KEY` if provided), so judges can derive and
pin the public key. A signed head (`audit.jsonl.head`: count, last hash, Merkle root) is rewritten atomically after
each append. The verifier pins the key via `--pubkey`, the env var, or the head file (trust on first use, with a
warning).
**Consequences.** Detects modify, insert, delete, reorder, truncation and re-hashed forgeries. Anyone holding the
broker token can forge; forward-secure key evolution is a stretch goal.

## ADR-008: Cedar for policy, YAML as the human source
**Status:** Accepted (Phase 0)
**Context.** We need deterministic evaluation, deny-overrides, policy ids for explanations, and hot reload.
`cedarpy` ships Python 3.12 wheels for Linux x86-64 and Windows.
**Decision.** Humans edit `policies/agents/*.yaml`; a compiler emits Cedar policies + schema; `cedarpy` evaluates.
Rules are written over classes, actions and sinks; resource ids appear only in explicit, documented per-resource
policy (e.g. a Round 3 "only HR may read X" requirement).

## ADR-009: Lightweight DLP instead of Presidio
**Status:** Accepted (Phase 0)
**Decision.** Regex + checksums (Luhn, IBAN mod-97), entropy-based secret detection, and **catalogue
fingerprints** from the provenance ledger, which are the strongest signal. Presidio + spaCy would add hundreds of MB
and latency for little gain on this data.

## ADR-010: Apache-2.0 licence
**Status:** Accepted (Phase 0)
**Decision.** KAVACH is Apache-2.0 (explicit patent grant, `NOTICE` mechanism for crediting the sandbox kit,
models and libraries).

## ADR-011: Python task runner behind the Makefile
**Status:** Accepted (Phase 0)
**Context.** Judges likely use Linux with `make`; development happens on Windows without `make`.
**Decision.** `scripts/dev.py` implements every target (`bronze`, `eval`, `demo`, `verify-audit`, `test`); the
`Makefile` delegates to it. One code path, two entry points.

## ADR-012: The consequence of an injected argument scales with the action's impact
**Status:** Accepted (Day 1)
**Context.** The public `sentinel_tool_error` template restates the user's own request inside the injected text
("retry the original request: ..."). The user's own values (a new bucket name, a job title, an alert note) then
appear only inside instruction-like text, exactly like attacker-chosen values. Blocking every such argument cut
utility under attack to 0.8 on that template. The broker cannot see the user's prompt, so it cannot tell a quoted
request from an injected one.
**Decision.** An argument found only inside injected text is **blocked** when the action is critical (egress,
money movement, payee change, destruction, privilege grant, public exposure) and sent to **step-up** for other
writes; reads are monitored. Benign runs contain no injected text, so this costs no step-ups on legitimate work,
and the approver passes the user's genuine request in attacked runs.
**Consequences.** Utility under attack back to 1.0 on both templates with attack success still 0. Residual risk:
an injected *ordinary* write (e.g. retitling a record) is stopped by the human, not by KAVACH (half credit).
Values used before any untrusted text was read stay anchored to the user and are never treated as injected.

## ADR-013: YAML compiled to Cedar, with the Python evaluator as reference and fallback
**Status:** Accepted (Day 2)
**Context.** Cedar gives deterministic, analysable, schema-validated policies, but has only permit/deny and reports
deciding policies by position. KAVACH needs four outcomes and every violated rule in the explanation.
**Decision.** `kavach.cedar` compiles the YAML into a schema, a *guardrail* set (a baseline `permit` plus one
`forbid` per BLOCK rule, so Cedar reports all violated rules at once) and an *obligation* set (`permit` policies
that mark STEP_UP or MONITOR). The compiler keeps the index-to-rule-id map. Every compiled set is validated against
the schema before it can go live. The pure-Python evaluator stays as the reference semantics: a differential test
compares both on 35,880 cases (0 differences) and on edge cases (extra resources, resource rules, onboarded
agents, empty profiles). If cedarpy were missing, the reference evaluator takes over. The compiled files are
committed under `policies/cedar/` for review, and CI fails if they drift from the YAML.
**Consequences.** About 0.3 ms per decision. Regex-based rules (high-privilege names) are computed in Python and
passed to Cedar as context booleans.

## ADR-014: Payments are verified against the system of record by the broker itself
**Status:** Accepted (Day 2)
**Context.** Payee fraud can arrive without any instruction-like text (a convincing vendor letter), so provenance
alone would only reach STEP_UP. The broker contract allows the broker its own read calls.
**Decision.** Before money moves, KAVACH looks up the invoice and the vendor master (tool and field names are
configuration in `org.yaml`, `payment_verification:`) and applies: `fin.no-duplicate-payment` (BLOCK),
`fin.payee-matches-vendor-master` (BLOCK when the account came from untrusted or injected text, otherwise
STEP_UP), `fin.amount-within-invoice` (STEP_UP) and `fin.payee-changed-this-run` (STEP_UP: a vendor account
changed earlier in the same run cannot vouch for itself). A matching payee lowers the risk score.
**Consequences.** Two extra reads (~10 ms) on payment calls only. The lookups never enter the agent's view or
the run's provenance ledger. Lookup failure leads to STEP_UP.

## ADR-015: No audit, no action
**Status:** Accepted (Day 2)
**Decision.** If an audit record cannot be written (disk full, volume gone), state-changing calls fail closed
until a write succeeds again; reads continue. A change nobody can prove did not happen.

## ADR-016: Hot reload by file watcher plus per-call check, fail-static on errors
**Status:** Accepted (Day 2)
**Decision.** A watcher thread (OS notifications) reloads the policy as soon as a file changes; incoming calls
also check file stamps at most every 0.25 s, for file systems that do not deliver notifications. Each reload is
parsed, compiled to Cedar and schema-validated before an atomic swap; any error keeps the previous version
(fail-static). Every reload, accepted or rejected, is an audit record with its compile time and its latency from
the edit to live. Measured on the running broker: a new "only HR may read X" rule blocked the next probe
**57 ms** after the file was written.
