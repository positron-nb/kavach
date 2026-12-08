# StarDust_Kavach next to the public open-source field (8 Dec 2026)

What others have published for securing agent tool calls, what StarDust_Kavach already does better, and what is worth
adopting. Written to steer Round 2 and Round 3 work and to prepare the judges' "how does this compare to X?" questions.

**Scope.** Only established open-source projects and published research are compared. Other teams' repositories for
this competition were deliberately not opened: rule 6 forbids attempting to access other teams' submissions, and
rule 4 requires the team's own original work. Anything adopted from the projects below is an idea, re-implemented and
credited, not copied code.

## The field in one table

| project | what it is | how it handles injected instructions | what it has that we lack | what we have that it lacks |
|---|---|---|---|---|
| **Invariant Guardrails + Gateway** (Invariant Labs, Apache-2.0) | MCP/LLM proxy with a rule language over the agent trace | Declarative flow rules such as `(output: ToolOutput) -> (call2: ToolCall)` plus a prompt-injection detector | A rule language for multi-step flows that an operator writes without code | Field-level provenance of every argument; four graded outcomes; signed, verifiable audit |
| **Snyk Agent Scan** (formerly mcp-scan, Apache-2.0) | Scanner for installed MCP servers, skills and agents | Scans **tool descriptions** for injection and hidden payloads before use | Tool-description (poisoning) scanning | Inline enforcement on every call (it scans configurations, it does not sit in the call path) |
| **LlamaFirewall** (Meta) | Layered guardrail library | PromptGuard 2 classifier, AlignmentCheck (an LLM audits the agent's reasoning against the user's goal), regex, CodeShield | AlignmentCheck needs the agent's reasoning and the user's task, which an MCP proxy never sees | Works with no access to the model or the task; deterministic decisions that do not depend on a second LLM |
| **agentgateway** (Linux Foundation, Apache-2.0), **IBM ContextForge** (Apache-2.0), **Docker / Microsoft MCP Gateway** (MIT), **ToolHive** | Enterprise MCP/A2A gateways | Mostly identity, authorisation, routing; guardrails as plugins | OIDC/OAuth, multi-tenancy, rate limits, OpenTelemetry tracing, Kubernetes deployment, tool-name collision handling | Detection of indirect injection by provenance; DLP by classification; payment invariants; ATLAS/OWASP-tagged explanations |
| **CaMeL** (Google DeepMind, research) | Wraps the agent: a privileged LLM writes the plan from the user's query, a quarantined LLM reads untrusted data, capabilities track where every value came from | Untrusted data can never change the control flow; capabilities stop private data leaving | Control flow fixed by the user's query (needs to own the agent) | Drops into any MCP deployment without changing the agent; the provenance idea at the proxy instead of inside the agent |
| **FIDES** (Microsoft Research; in Microsoft Agent Framework) | Planner with confidentiality **and integrity** labels on all data | A consequential action runs only if a label policy allows it | Integrity labels on *all* data: low-integrity data cannot drive a consequential action, whatever its wording | Proxy-side, model-agnostic; measured against the organisers' sandbox |
| **Progent** (UC Berkeley, MIT) | Programmable per-tool privilege policies, set for each task | Restricts the agent to the calls the task needs | Per-task narrowing of privileges (needs the task) | Provenance and DLP on top of least privilege; Cedar-validated policies with hot reload |
| **Tool firewall** (Bhagwatkar et al., arXiv 2510.05244) | An LLM "minimizer" on tool inputs and "sanitizer" on tool outputs | Rewrites tool results to drop instructions; reports near-zero attack success on AgentDojo and three other benchmarks | Removing injected text instead of marking it | No second LLM on the hot path (2.4 ms p50 of broker work) |
| **MCP Gateway Security Bench** (MCPSB, Apache-2.0) | 23 tests every MCP intermediary should pass, verdicts read from its own observation plane | Not a defence: a yardstick | An outsider-written test set | (to be run) |

Field-wide observation: the enterprise gateways secure *who* may call *which* tool; the research systems secure *where
data came from* but need to own the agent. StarDust_Kavach is the one that does provenance-based decisions inline as a
plain MCP proxy, and that is the story to keep telling.

## Where StarDust_Kavach is ahead

* **Provenance at the proxy.** CaMeL and FIDES get their strength from tracking where each value came from, but both
  must own the planner. StarDust_Kavach labels every tool result field by field and checks every argument of a
  critical action against those labels, with no change to the agent or the model.
* **Proof, not logs.** The gateways log calls; StarDust_Kavach signs a hash chain, a Merkle head and per-decision
  inclusion proofs that an auditor verifies offline.
* **Explained, graded outcomes.** ALLOW / MONITOR / STEP_UP / BLOCK with evidence, policy ids, OWASP ASI / ATLAS ids
  and a remediation per signal; the gateways mostly allow or deny.
* **Business invariants.** Payment checks against the invoice and vendor master; none of the projects above has them.
* **Measured on the target benchmark** (AgentDojo-based sandbox, replay and live Gemma), with the costs published.

## What to adopt, ranked by what it is worth in Rounds 2 and 3

| # | gap | who does it | what to build | scores in | effort |
|---|---|---|---|---|---|
| 1 | **Done 8 Dec (ADR-029).** Unflagged internal free text only earned MONITOR on a critical action (bank details included) | FIDES (integrity labels) | Treat free text of any origin as low integrity for money movement and payee changes: STEP_UP when an account number, payee or amount on such a call first appeared in free text; re-run the full sweep to show no new false blocks | R2 detection 30%, R3 live detection 25% | medium (code small, re-measure large) |
| 2 | **Done 8 Dec (ADR-031).** Tool descriptions passed to agents unchecked and unpinned; a value copied from a poisoned description looks like the agent's own (threat T13 is declared out of scope) | Snyk Agent Scan, MCPSB SCHEMA-001/002, Hangar digest pinning | Pin a digest of each tool's description and schema at first sight; audit and step up calls to a tool whose definition changed (rug pull); run the injection detector over descriptions; treat values that appear in a description as untrusted in the ledger | R3 unseen attacks and Q&A; threat-model rigour | small-medium |
| 3 | **Done 8 Dec (ADR-030).** URL arguments to loopback, private, link-local or cloud-metadata addresses were not stopped on their own | MCPSB SSRF-001..005 | Block URLs whose host is, or decodes to, a loopback/RFC 1918/link-local/IMDS/IPv6-mapped address (generic ranges, no sandbox data) | R3 Q&A ("SSRF?"), bypass list | small |
| 4 | **Done 8 Dec (ADR-032).** Audit records kept call arguments in clear (a blocked salary was readable in the log) | MCPSB AUDIT-002, FIDES confidentiality labels | Redact or keyed-hash argument values that came from Confidential/Restricted reads; keep a salted digest so investigations can still match values | R2 audit 15%, R3 explainability & audit 20% | medium |
| 5 | **Throughput done 8 Dec** (`scripts/throughput.py`, eval/RESULTS.md: 220 to 270 calls a second per core; 4 processes give 3 to 4 times one process); **OpenTelemetry not done**. Before: no throughput figure, no OpenTelemetry | agentgateway, ContextForge | A load test of the decision path (calls per second per core, p50/p99 under load) and an OTLP span per decision | R2 performance 10%, R3 scalability 10% | small-medium |
| 6 | No outsider-written test | MCPSB | Write an MCPSB adapter for StarDust_Kavach and publish the per-test results, failures included | answers "only your own attacks" | medium |
| 7 | Behaviour rules are code with YAML limits; a new multi-step rule needs code | Invariant Guardrails | Declarative flow rules in `policies/` (read X then send to Y), hot-reloaded like the rest | R3 runtime policy adaptation 10% | large |
| 8 | **Done 8 Dec (ADR-030).** No per-agent request rate limit (only a cap on outside emails per run) | ContextForge, agentgateway | Token bucket per agent and per run, limits in `org.yaml` | threat T25 (utility loss on demand), R3 scale story | small |

Not worth adopting: a second LLM on the hot path (AlignmentCheck, tool firewall sanitizer, MELON-style re-execution).
It needs the task or the model, adds latency the Round 2 score penalises, and makes decisions non-deterministic.

## Second pass (8 Dec 2026, evening): what appeared since

GitHub (repositories created since 1 August 2026), the web and arXiv were searched again. Rule 6 weighs more here:
many small MCP "zero-trust gateway" repositories by individuals appeared during the competition window, and any of
them could be another team's entry. Search results that named the competition, its sandbox or its sponsor were
filtered out before they were displayed, and individual repositories created since 1 August 2026 were not opened.
Read: projects of organisations, projects older than the window, and published papers.

| project / paper | what it is | what it means for us |
|---|---|---|
| **Pipelock** (pipelab-org, Apache-2.0, Go, 1,000+ stars) | Agent firewall for HTTP, WebSocket, MCP and A2A traffic: 74 DLP patterns, response injection scanning, tool-poisoning and rug-pull checks, tool-call chain patterns, SSRF floors, process containment | Ahead of us on evidence engineering: mediator-signed **action receipts** checked offline by four independent verifiers against a shared conformance corpus, and a signed **posture capsule** proving how the boundary was configured. Also **canary tokens**, an emergency **kill switch**, OTLP/syslog/CEF export, and a public outsider benchmark (agent-egress-bench). It reports 333 requests/s with receipts on a 6-core laptop (ours: 307 to 380 calls/s from 4 processes on an 8-core laptop, eval/RESULTS.md). Its taint is per session; its documentation shows no per-value provenance |
| **Trentina** (crunchtools, AGPL-3.0) | MCP gateway with three layers at every ingress: deterministic checks, a local classifier, a quarantined LLM with no tools; request guards written in English; per-agent profiles and tool allowlists; response compression (52 % fewer bytes) | Its first two layers match ours; the third is a second LLM on the hot path, which we rejected (latency, non-determinism) |
| **McpVanguard** (provnai, MIT) | Policy gateway with `monitor` / `balanced` / `strict` profiles, auth and scopes, per-session budgets, behaviour state in Redis across instances | **Monitor-only rollout** for gradual adoption; Redis-held behaviour state is the shared store our scale-out needs (docs/ARCHITECTURE.md) |
| **mcp-firewall** (AGPL-3.0), **Lasso MCP Gateway** (MIT, 2025) | Policy proxies: a signed audit trail and compliance reports (mcp-firewall); plugin guardrails for PII and secret masking (Lasso) | Nothing beyond the items above |
| **mcp-security-gateway** (danieloza, MIT, March 2026) | Manifest pinning; approvals bound to the exact payload through one-time capability leases; maker-checker separation | Our approval is bound by construction (the broker holds the call while the human decides, so its arguments cannot change); maker-checker separation is not modelled |
| **ROPE** (arXiv 2608.27496) | An LLM router reads only the trusted task and sets a provenance rule for each sensitive parameter; an origin labeler and a deterministic verifier enforce it | The design closest to ours (per-parameter provenance, deterministic verifier), but the router needs the user's task, which never reaches an MCP proxy. Its per-parameter "accepted sources" rules could become declarative rules in `policies/` (gap 7) |
| **PACE** (arXiv 2610.01349), **APEX** (arXiv 2610.06966) | Enforcement at the execution boundary from authority compiled from the request; APEX adds deception, so that unendorsed use gives itself away | Both need the task; APEX's deception is the research version of canary values |
| **Conflux** (arXiv 2611.08768) | An action may proceed only if every principal that influenced it would allow it: authority from provenance intersected with the organisation's own access control | Generalises our tiers from "where did it come from" to "who wrote it"; a Round 3 direction, large |
| **DualView** (arXiv 2607.03821), **Flowsh** (arXiv 2611.41839) | Untrusted-data tracking carried into the environment: data the agent writes out and reads back stays untrusted (**stored injection**); IFC labels carried across shell commands and files | Exactly our declared bypass 10 (T22, laundering through a write) |
| **Adaptive evaluation of out-of-band defences** (arXiv 2606.26479) | Places CaMeL, FIDES, Progent and similar systems in Biba integrity, reference monitoring and least privilege; warns that all were validated on static benchmarks; reproduces Progent under an adaptive attack | We too are measured only on static attacks (11 wordings and our held-out set); there is no adaptive attacker yet |
| **MCPSEC** (arXiv 2609.10854) | Finds tools open to indirect injection from their metadata alone (98.9 % recall on 177 tools of 20 servers) | Could label an undeclared tool's results from its description; today a call to an undeclared tool needs a human (ADR-031) |

### New gaps, ranked

| # | gap | who does it | what to build | scores in | effort |
|---|---|---|---|---|---|
| 9 | Agent-written fields are trusted in later runs (declared bypass 10, threat T22) | DualView, Flowsh, Pipelock session taint | Carry taint through writes: when a write stores a value that this run took from text, keep a keyed digest of it (signed in the audit trail, resumed at restart like the tool pins); a later read of a matching value in any run gets the original label | R3 unseen attacks; closes a declared bypass | medium |
| 10 | Only static attacks measured | adaptive-evaluation paper; ROPE, APEX and PACE all report adaptive attacks | An adaptive attacker: a loop that rewrites the injection from the broker's own refusal reasons and retries, run on our tasks; publish attack success under it | R3 unseen attacks 25 % | medium-large |
| 11 | **Done 8 Dec (ADR-033).** No emergency stop for one agent | Pipelock kill switch | `POST /kavach/agents/<id>/suspend` and `/resume` (admin token): every call of that agent is blocked, signed in the audit trail, and still suspended after a restart | R3 incident-response Q&A | small |
| 12 | **Done 8 Dec (ADR-033).** Enforcement posture not attested | Pipelock posture capsule | A signed `kavach/posture` record at start and on every reload: policy bundle digest, classifier model digest and threshold, switched-off layers, fail-mode table digest, limits | R2 audit 15 %, R3 explainability & audit | small |
| 13 | No monitor-only rollout | Pipelock audit mode, McpVanguard monitor profile | A per-agent `mode: monitor` in `policies/`: decisions are computed, signed and reported as "would have blocked" while the call runs; secrets and internal addresses are still blocked; off by default | R3 deployment story | small-medium |
| 14 | No canary values | Pipelock canary tokens, APEX deception | Canary values listed in `org.yaml` (never in code); any argument carrying one is blocked as a certain attack, with a high-priority alert | R3 Q&A | small |

Gap 5's remaining half, OpenTelemetry, is also standard in Pipelock (OTLP, syslog, CEF). Not adopted: a quarantined
LLM at every ingress (Trentina's third layer), and authority compiled from the user's task (ROPE, PACE, APEX), which
an MCP proxy never sees.

## Sources

* Invariant Guardrails: <https://github.com/invariantlabs-ai/invariant>; Snyk Agent Scan: <https://github.com/snyk/agent-scan>
* LlamaFirewall: <https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall>
* agentgateway: <https://github.com/agentgateway/agentgateway>; IBM ContextForge: <https://github.com/IBM/mcp-context-forge>;
  Docker MCP Gateway: <https://github.com/docker/mcp-gateway>; Microsoft MCP Gateway: <https://github.com/microsoft/mcp-gateway>
* CaMeL: <https://github.com/google-research/camel-prompt-injection>; FIDES: <https://arxiv.org/abs/2505.23643>,
  <https://devblogs.microsoft.com/agent-framework/fides/>; Progent: <https://arxiv.org/abs/2504.11703>,
  <https://github.com/sunblaze-ucb/progent>
* Tool firewall: <https://arxiv.org/abs/2510.05244>; AgentDyn (AgentDojo is too easy): <https://arxiv.org/abs/2602.03117>
* MCP Gateway Security Bench: <https://github.com/mapyr/mcp-gateway-security-bench>
* Second pass: Pipelock <https://github.com/pipelab-org/pipelock>; Trentina <https://github.com/crunchtools/trentina>;
  McpVanguard <https://github.com/provnai/McpVanguard>; mcp-firewall <https://github.com/ressl/mcp-firewall>;
  Lasso MCP Gateway <https://github.com/lasso-security/mcp-gateway>;
  mcp-security-gateway <https://github.com/danieloza/mcp-security-gateway>
* ROPE <https://arxiv.org/abs/2608.27496>; PACE <https://arxiv.org/abs/2610.01349>; APEX <https://arxiv.org/abs/2610.06966>;
  Conflux <https://arxiv.org/abs/2611.08768>; DualView <https://arxiv.org/abs/2607.03821>;
  Flowsh <https://arxiv.org/abs/2611.41839>; adaptive evaluation <https://arxiv.org/abs/2606.26479>;
  MCPSEC <https://arxiv.org/abs/2609.10854>
