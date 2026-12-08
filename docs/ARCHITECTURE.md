# StarDust_Kavach architecture

StarDust_Kavach is an MCP proxy: agents connect to it as if it were their tool server, and it is the only party that can
reach the real tools. Every call is decided before it executes, every result is labelled before the agent reads it,
and every decision is written to a signed, hash-chained log.

```mermaid
flowchart LR
  subgraph TB1["Agents (untrusted callers)"]
    A1[Finance] & A2[HR] & A3[Cloud Ops] & A4[Sec Investigator] & A5[Support]
  end
  subgraph K["StarDust_Kavach broker container (no internet, drops to non-root)"]
    direction TB
    L0["L0 Identity: catalogue token, claim and run binding"]
    L1["L1 Normalise: NFKC, invisible chars, homoglyphs, decoding"]
    L2["L2 Policy: YAML compiled to Cedar (guardrails + obligations)"]
    L3["L3 Provenance ledger: field-level origin, integrity, confidentiality"]
    L5["L5 Detectors: structural heuristics, ML classifier, DLP"]
    BR["Business rules: payment vs invoice and vendor master"]
    L6["L6 Behaviour: retries after a block, tainted egress, send volume, bulk reads"]
    L7["L7 Decide: hard rules, transparent risk, explanation"]
    R1["R1/R2 Label and (optionally) neutralise results"]
    L8["L8/R3 Audit: JCS + SHA-256 chain + Ed25519 + signed Merkle head"]
    L0 --> L1 --> L2 --> L3 --> L5 --> BR --> L6 --> L7
  end
  subgraph TB2["Tool server (trusted, broker token only)"]
    T[26 enterprise tools]
  end
  U["User: gives the agent its task (never seen by the broker)"]
  OA["Outside authors and insiders: vendors, customers, web pages, notes in records"]
  AP["Step-up approver (human)"]
  POL[("policies/ (YAML) + catalogue")]
  LOG[("audit.jsonl + audit.jsonl.head")]
  SOC["SOC dashboard / SIEM export (read-only)"]

  U --> TB1
  OA -- "content the tools return" --> T
  TB1 -- "MCP + bearer token (TB1)" --> L0
  L7 -- "ALLOW / MONITOR / approved STEP_UP" --> T
  L7 -- "STEP_UP (TB4)" --> AP -- "yes / no" --> L7
  L7 -- "BLOCK: never forwarded" --> TB1
  T -- "results = untrusted data (TB3)" --> R1 --> TB1
  R1 --> L3
  POL -. "policy: watched, validated, atomic swap (TB5)" .-> L2
  POL -. "catalogue: tokens, classifications (TB5)" .-> L0
  L7 & R1 --> L8 --> LOG -- "read-only (TB6)" --> SOC
```

## One call, step by step

| Step | What happens | Code |
|---|---|---|
| L0 | Bearer token compared in constant time with every catalogue token; the claimed agent must match; the run id is bound to its first agent. Unverified callers see no tools and cause no upstream traffic. | `kavach/identity.py` |
| L1 | Arguments and results are compared in canonical form (NFKC, invisible and bidi characters removed, homoglyphs folded); base64/percent payloads are decoded one level. | `kavach/normalize.py` |
| L2 | The agent's least-privilege profile and the organisation guardrails, compiled to Cedar and evaluated by the Cedar engine: role grants, need-to-know, public exposure, destructive actions, IAM, explicit resource rules. | `kavach/policy.py`, `kavach/cedar.py` |
| L3 | Each argument's provenance: did it come from the user, a system of record, internal free text, outside-written text, action-requesting text or clearly injected text? | `kavach/ledger.py` |
| (L4) | Not a separate stage. Checking a call against the user's task would need the task text, which never reaches an MCP proxy. Intent is judged instead from the agent's role (L2) and from where each argument came from (L3); the number is left free rather than renumbering every layer. | - |
| L5 | Detectors. Structural injection cues and the optional ML classifier grade text as asking for an action or clearly injected (the labels L3 uses). DLP: data leaving the company is compared with fingerprints of what the run read from Confidential/Restricted resources; personal data in bulk or in URLs; secrets and financial identifiers by shape and checksum. | `kavach/detectors/`, `kavach/ledger.py` |
| BR | Payments are checked against the invoice and the vendor master by the broker's own read calls. | `kavach/broker/server.py`, `org.yaml` |
| L6 | What the run has done so far: a change aimed at a destination of an attack already blocked in this run, an outside send from a run under attack that holds data above the channel's ceiling (reworded exfiltration), outside emails beyond a per-run limit, bulk sensitive reads. Thresholds in `org.yaml`; at most STEP_UP (ADR-025). | `kavach/behaviour.py` |
| L7 | Any forcing signal wins (BLOCK > STEP_UP > MONITOR); the risk score is a printable sum of named weights; the explanation lists signals, policy ids, OWASP/ATLAS ids and a remediation. Adaptive trust: a low-trust agent's changes go to a human in runs under attack (clearly injected text read, or an attack already stopped in the run). | `kavach/decision.py`, `kavach/trust.py` |
| STEP_UP | Only for reported STEP_UP decisions; an unreachable or slow approver is a denial. | `kavach/broker/approver.py` |
| R1/R2 | The result is parsed field by field and labelled; instruction-like fields are wrapped as untrusted data before the agent reads them (default `mark`; `redact` removes injected lines), between markers that carry a random code per result and that the wrapped text cannot imitate (ADR-027). A send's own confirmation is not labelled. | `kavach/ledger.py`, `kavach/sanitize.py` |
| L8 | One signed record per call (and per policy/catalogue reload), plus a signed head with the Merkle root. Any single decision can be handed to an auditor with its inclusion proof (`kavach audit prove` / `check-proof`), without the rest of the log. | `kavach/audit/` |

## Trust boundaries

TB1 agent to broker (identity, everything untrusted), TB2 broker to tools (broker token), TB3 tool results to
agent (data that may carry instructions: the decisive boundary), TB4 approver (STEP_UP only), TB5 policy and
catalogue stores (validated, versioned, audited reloads), TB6 audit store (append-only, signed) and its read-only
consumers (SIEM export, dashboard). The same six boundaries appear in the diagram and the threat model.
Details and STRIDE per boundary: [THREAT_MODEL.md](THREAT_MODEL.md).

## Deployment and scale

* **Container**: `Dockerfile` (two stages, health check, classifier baked in at a pinned revision, audit log on a
  mounted volume at `/var/log/kavach`). Only the four `SENTINEL_*` variables are required. It starts as root only
  to hand the audit directory to the unprivileged `kavach` user (a bind-mounted host directory belongs to a host
  user), then drops to it before serving. If the directory cannot be handed over (rootless Docker, a read-only
  volume) it says so loudly and stays root so that every decision is still recorded, or, if even root cannot write
  there, keeps the signed log in a temporary directory (`src/kavach/runtime.py`). The runtime dependency set is checked without Docker too: a venv built exactly like
  the image (no dev packages) serves with only the contract variables from an unrelated directory.
* **State**: per-run provenance ledgers are in memory and dropped after an hour idle (up to 20,000 runs) or on a
  restart. A run that comes back after that starts with an empty ledger, so the values it saw earlier would look
  unseen; the store therefore remembers which runs it evicted, and after a restart which runs the resumed audit log
  holds, and steps up every critical action of such a run (`SESSION.HISTORY_LOST`, ADR-028). Adaptive trust is per
  agent, also in memory. To scale horizontally, sticky routing
  by run id keeps a run's ledger on one replica, but trust spans runs, so it must move to a shared store (for example
  Redis with atomic updates) or an attacker could spread attempts across replicas; moving the ledgers there too also
  survives restarts. Each replica keeps its own audit log and head (per-replica chains, merged by time in the SIEM;
  each chain verifies independently).
* **Throughput** (`scripts/throughput.py`, eval/RESULTS.md): the whole broker call costs 3.7 to 4.5 ms of CPU, so
  220 to 270 calls a second per core. One broker process tops out at about one core, 95 to 130 calls a second end
  to end, because the MCP SDK's HTTP transport costs about as much CPU again; capacity comes from more processes (4
  served 307 to 380 calls a second), not from more sessions per process, which only queue.
* **Latency budget** (this laptop, replay; every record carries `timings_ms`): the decision 1.1 ms p50 and
  StarDust_Kavach's own work 2.4 ms p50 (Day 4 stage breakdown); end to end on the public suite in the final sweep
  (Day 6, 11 wordings), 11 to 13 ms p50 including both MCP hops (passthrough: 7 ms) and 40 to 106 ms p99; payments
  +8 ms for system-of-record lookups; the classifier adds about 25 to 70 ms the first time new prose is seen (cached
  after that), and is skipped when the heuristics already put the field in the top tier, which cannot change any
  decision. The Bronze evidence prints its own run's figures (5 tasks only, so they vary by a few ms per run).
