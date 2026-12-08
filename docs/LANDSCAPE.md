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
