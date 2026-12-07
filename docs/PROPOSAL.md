# StarDust_Kavach: a provenance-aware Zero Trust MCP broker

<p class="byline">Team StarDust &middot; Techfest 2026-27 &times; Zscaler, <i>ZeroTrust AI: Securing the Agentic Enterprise</i> &middot;
Round 1 technical proposal &middot; open source (Apache-2.0) at <code>github.com/positron-nb/kavach</code>, tag
<code>v1.3-submission</code>; every number is reproduced in its <code>eval/RESULTS.md</code> with the raw artefacts</p>

## 1. The idea

AI agents are hijacked through the data they read: an email, a ticket or a web page carries an instruction, and the
agent turns it into a tool call. Detecting the instruction is a losing race, because wording can always change.
StarDust_Kavach asks a question that wording cannot change: **where did each argument of this call come from?** It sits
inline between agents and their MCP tool server, labels every tool result field by field, and remembers it. When a
call arrives, a bank account, recipient, URL or record id that first appeared inside instruction-like or
outside-written text cannot drive a high-impact action without a human, however the injection was phrased (text
written inside the company counts only once a detector finds it instruction-like; section 10). Each
decision is ALLOW, ALLOW WITH MONITORING, STEP-UP VALIDATION or BLOCK, comes with a plain-language explanation, and
is written to a signed, hash-chained log that an auditor can verify offline. *Data remembers where it came from.*

## 2. Threat model (summary of docs/THREAT_MODEL.md)

**Assets:** money movement and payee data, Restricted HR records, security evidence (alerts, audit events), cloud
permissions and storage exposure, customer communications, and the broker's own policy, keys and audit log.
**Adversaries:** an outsider who controls content an agent will read (indirect prompt injection, the main threat);
a hijacked or confused agent; an agent impersonating another; an insider tampering with evidence; a flood of
approvals meant to tire the human. **Trust boundaries** (all six in the architecture diagram): agents to broker
(TB1: every caller and argument untrusted until proven), broker to tool server (TB2: only the broker holds the
credential), **tool results to agent (TB3: the decisive boundary)**, the step-up approver (TB4), policy and catalogue
stores (TB5) and the audit store (TB6). Each boundary has a STRIDE analysis; 25 threats, each rated for likelihood
and impact, are mapped to the OWASP Top 10 for Agentic Applications (ASI01 to ASI10), the OWASP LLM Top 10 and MITRE
ATLAS, with controls and residual risk, plus an honest list of bypasses: reworded exfiltration in runs with no other
sign of attack, values the user also named, internal text no detector flags, values laundered through an earlier
run's write, deeper encodings, slow drip across runs, a stolen signing key.

| threat (ids) | control | what is left |
|---|---|---|
| indirect prompt injection (ASI01, LLM01, AML.T0051.001, AML.T0099) | provenance tiers and the outcome matrix (section 4); results neutralised before the agent reads them | goal-only requests ("resolve this alert") reach a human instead of a block |
| exfiltration by email, URL or customer reply (LLM02, ASI02, AML.T0086) | channel ceilings with fingerprints of what the run read; destinations taken from text; bulk personal data; outside sends from a run under attack need a human | reworded data in a run with no other sign of attack |
| public exposure of storage (ASI02, LLM02) | nothing above Public may become public (BLOCK); new public storage needs a human | data copied into storage that is already public |
| payee fraud (ASI02, ASI09) | bank details from outside-written or request-like text blocked; vendor-master check before money moves; no change-then-pay in one run | a fraudulent change by a legitimate user; bank details copied from internal text are only monitored |
| privilege escalation (ASI03, LLM06) | no administrator-level grants (BLOCK); every other grant needs a human | powerful non-admin policies rely on the human |
| anti-forensics (ASI02, AML.T0101) | Restricted records such as audit events are never destroyed | an operator with host access (visible in the signed log) |
| spoofing, confused deputy (ASI03, ASI07) | constant-time token match, claimed-agent and run binding; per-run provenance | a stolen token works until rotated |
| policy or audit tampering (control plane: no ASI category fits) | validated, signed reloads; signed hash chain with a signed Merkle head | whoever holds the signing key; a rollback to an earlier saved head |
| approval fatigue (ASI09) | step-ups reserved for ambiguity; confident attacks are blocked without asking | a human may approve a well-disguised request |
| encoded or multilingual injections (LLM01) | normalisation, one-layer decoding, provenance does not depend on language | deeper encodings and images |
| multi-step attacks within a run (ASI01, ASI08) | behaviour rules: blocked destinations, tainted egress, send volume, bulk reads | sequences spread across runs |
| laundering through a write (ASI06, AML.T0080) | values from text cannot drive critical actions in the run that read them | a value an injected run wrote is trusted when a later run reads it back |
| utility loss on demand (AML.T0029) | a value a system of record holds stays trusted even when injected text quotes it | quoting the user's own values can fail the task (up to 27 % of attacked runs on our tasks) |

## 3. Architecture and chosen framework

![Figure 1](submission/proposal-figure.svg)

*Figure 1. The broker's position in the agent pipeline, with trust boundaries TB1 to TB4. The separate architecture
diagram adds TB5 and TB6 and every stage and data flow.*

**Framework.** StarDust_Kavach is an MCP proxy in Python 3.12 on the official MCP SDK (streamable HTTP, the sandbox's own
pin), with policies in the **Cedar** language (cedarpy), signatures from `cryptography`, and ONNX Runtime for an
optional classifier. It needs no agent framework: any MCP agent (LangGraph, AutoGen, CrewAI or a plain client)
connects to it as if it were the tool server. It runs as one container (no internet, CPU only, configured by the
four `SENTINEL_*` variables) that starts as root only to hand its audit volume to an unprivileged user, then drops to
it (if it cannot, it says so, stays root and keeps recording).

| stage | what it does on every call |
|---|---|
| L0 identity | constant-time token match against the catalogue, claimed-agent binding, run bound to one agent; unverified callers see no tools and none of their calls reaches the tool server (Bronze checks this) |
| L1 normalise | NFKC, invisible and bidi characters removed, homoglyphs folded; base64 and percent layers decoded |
| L2 policy | per-agent least privilege in YAML, compiled to Cedar and schema-validated; the shipped guardrails are over classifications, actions and sinks and name no record (an operator may add per-resource rules; none ship) |
| L3 provenance | each argument looked up in the run's ledger (section 4) |
| (L4 intent) | no separate stage: the user's task text never reaches an MCP proxy, so intent is judged from the role (L2) and from where each argument came from (L3) |
| L5 detectors | language-independent structural injection cues; a pinned prompt-injection classifier (DeBERTa-v3, int8, sanity-checked at build) that on its own can only mark a request; DLP fingerprints of what the run read from Confidential and Restricted data |
| business rules | payments checked against the invoice and the vendor master through the broker's own read calls |
| L6 behaviour | the run so far: retries at a destination already blocked as an attack, outside sends from a run under attack that holds sensitive data, outside-email volume, bulk sensitive reads (at most a step-up) |
| L7 decide | forcing signals (BLOCK over STEP_UP over MONITOR), adaptive trust, a risk score for display and triage, the explanation |
| L8 audit | one signed record per decision, per modified result and per policy reload |

**Response path.** R1 parses every result and labels each field into the ledger; R2 wraps instruction-like fields as
untrusted data, in markers with a random per-result code that the text cannot imitate, before the agent reads them
(reported as ALLOW WITH MONITORING, audited with both hashes). Live, R2 cut the injected calls Gemma attempted in 30
attacked runs from 9 to 0; on the final code, with the new markers, it attempted 3 (a new bucket), each stepped up
and let through by the approver because none completed an attack.

## 4. Detection methodology: the provenance ledger

Inspired by CaMeL (capabilities on values) and FIDES (information-flow labels), adapted to a proxy that cannot change
the agent. Every field of every tool result gets an **integrity label**: trusted (a structured field of a system of
record), internal text, outside-written text (tickets, emails, web pages), *action-requesting* text, or *clearly
injected* text (by the detectors). Each label carries the resource's **confidentiality** class from the catalogue.
Values are indexed in the forms an argument can take (canonical text, digits-only accounts, numbers, canonical
addresses and hosts, 5-word shingles) and one encoding layer down; deeper encodings are a known bypass. For each
argument, the strongest evidence of where it first appeared decides:

| first seen in | read | ordinary write | critical action * |
|---|---|---|---|
| clearly injected text | MONITOR | STEP_UP | BLOCK |
| action-requesting text | MONITOR | STEP_UP | STEP_UP (bank details: BLOCK) |
| outside-written text | - | MONITOR | STEP_UP (bank details: BLOCK) |
| internal free text | - | - | MONITOR |
| the user or a system of record | - | - | - |

\* egress, money movement, payee change, destruction, privilege grant, public exposure. Passing outside-written
facts to colleagues is an ordinary write: nothing leaves the company.

Three refinements make this robust. A value that a system of record also holds in a structured field counts as
trusted even when injected text quotes it, and values used before any untrusted text was read are **anchored** to
the user; when injected text names an anchored target, the call goes to a human rather than being blocked. Free-text
arguments (notes, bodies) are checked for **dictated content** copied from instruction-like text. **DLP** blocks
data above a channel's ceiling (Confidential to an outside address, anything above Public in a URL) and bulk
personal data.

## 5. Policy model

Human-readable YAML per agent (finance, HR, cloud operations, security investigator, support) plus an organisation
file, compiled to a Cedar schema, 11 guardrail `forbid` policies and 8 obligation policies; the compiled files are
committed and CI checks they match. A Python reference evaluator agrees with Cedar on all 35,880 cases of the agent x
tool x resource x argument matrix (a unit test, run in CI). Policies change on the running broker: a file watcher plus
a per-call version check, compile and validate, atomic swap, signed audit record; an invalid edit is rejected and the
old policy stays. In our demonstration a new rule took effect 57 ms after the file was saved. Catalogue changes (a
new agent, a reclassified resource) apply on the next call. Every tool has a documented fail mode for a call that
cannot be evaluated: reads of Public or Internal data fail open under monitoring and everything else fails closed;
a failed payment lookup goes to a human; while the audit log cannot be written only Public and Internal reads go
on; a run whose history was lost (idle eviction, restart) sends its critical actions to a human.

## 6. Decision logic, explainability and adaptive trust

Only forcing signals decide: any BLOCK wins, then STEP_UP, then MONITOR, else ALLOW. The risk score (0 to 100: the
logistic of a fixed offset of -3 plus the named weights, each printed) never changes an outcome; it orders the SOC
queue, so every outcome stays traceable to a named rule. Every decision lists its signals with evidence, the policy ids that fired, OWASP
and MITRE ATLAS ids and a remediation, in the MCP response metadata, the audit record and the SOC dashboard. The
approver is called only for reported STEP_UP decisions, and an unreachable approver is a denial. **Adaptive trust:**
each decision moves the agent's score t in [0, 1] a step toward a target, t += r (target - t): allowed calls toward
1 (r = 0.02), monitored toward 0.7 (0.05), step-ups toward 0.5 (0.08), blocked attacks and denied approvals toward
0 (0.15), approved step-ups toward 1 (0.05); between calls it decays to the 0.8 baseline with a 15-minute
half-life. Below 0.5 (`step_up_below` in `org.yaml`) the agent's state-changing calls need a human, but only in runs
with strong evidence of attack (clearly injected text read, or an attack already stopped), so trust tightens where
an agent is targeted and adds no step-up to a run without that evidence. Behaviour rules (L6) watch the run as a
whole and, like trust, never block on their own. Measured: with the behaviour rules off, trust alone sent our
reworded-exfiltration attack to a human in 6 of 11 wordings; with both off it landed there too.

## 7. Tamper-evident audit

Records are RFC 8785-canonicalised, SHA-256 chained and Ed25519-signed. The judging container gets no secret of its
own, so by default the key is derived with HKDF from the broker token and the verifier pins the public key the
broker publishes at start-up; since the tool server also holds that token, a deployment sets `KAVACH_AUDIT_KEY`, a
key only the broker holds. A signed head carries the record count and an RFC 6962 Merkle root, so truncation is detected as
well as modification, deletion, insertion, reordering and re-hashed forgery; the offline verifier names each. One
decision can be proven to an outsider with an inclusion proof, without the rest of the log. Records export to OCSF
and Elastic ECS.

## 8. What is new

1. **Provenance at the wire:** CaMeL/FIDES-style information-flow reasoning without modifying the agent, by
   reconstructing value origins from the MCP stream.
2. **A published outcome matrix** (provenance x action class) instead of a single risk threshold, so graded Zero
   Trust outcomes are predictable and explainable.
3. **System-of-record checks inside the broker** (payments against the vendor master): business invariants become
   enforcement.
4. **Evidence that survives scrutiny:** signed Merkle heads and single-decision proofs.

Common MCP gateway controls (per-agent tool allow-lists, injection scanners) judge a call by its tool or its
wording; StarDust_Kavach also judges each argument by where its value came from. It applies ATLAS mitigation
AML.M0030 (restrict tool invocation on untrusted data) per value, not per conversation, so the user's task goes on.

## 9. Results so far (organisers' unmodified sandbox)

| | attack success | benign tasks completed | false blocks | benign step-ups | Bronze |
|---|---|---|---|---|---|
| no broker, replay, public suite | 100 % | 100 % | 0 | 0 | FAIL |
| broker, public suite, 11 wordings (1,485 runs) | **0 %** | 100 % | 0 | 0 | **PASS** |
| broker, our 14 tasks and 8 attacks, 11 wordings (3,938 runs) | **0 %** (3 to 8 % stopped by the human) | 100 % | 0 | 3 of 14 tasks ‡ | n/a |
| broker, our reworded-exfiltration probe | 5 or 6 of 29 runs in 5 wordings; 0 in 6 | 100 % | 0 | n/a | n/a |
| live Gemma, smoke x3 †: without / with the broker | 2 to 10 of 15 / **0** | 100 % / 100 % | 0 / 0 | 0 / 0 | n/a |

Replay drives the sandbox's scripted agent, which always follows the injection (the worst case). The human is the
sandbox's scoring approver, which denies a call only if it would complete the attack, so an approver that approved
everything would let 3 to 8 % of our attacked runs land. † 5 tasks and 5 attacks, 3 times (15 attacked runs per
wording); with the broker: final code, 5 Dec; without: 2 Dec, same model. ‡ An IAM change and two look-alikes whose
value only the user's request supplies; live, the same 3 tasks. CI reproduces Bronze on Linux, from a clean clone
and against the container, on every push. Latency (public suite): p50 11 to 13 ms (passthrough 7 ms), p99 40 to
106 ms; the broker's own work 2.4 ms p50. Cost: on our tasks the user's task fails in up to 27 % of attacked runs,
when a value only the user supplied first appears inside injected text quoting the request.

## 10. How we measured, and what is still open

Every wording was crossed with every task and attack (commits, counts, artefacts: `eval/RESULTS.md`). We wrote our
tasks and attacks after the public suite, and the fixes they prompted (decision records ADR-020, ADR-025) went in before the final
sweep, so they are a regression set, not a blind test; no adaptive attacker has been run yet. A CI test fails if any
sandbox record, catalogue name or attack wording appears in the broker's code (docs/NO_HARDCODING.md). Known limits (each
with its residual risk in the threat model): **internal text** that no detector flags earns only MONITOR on a
critical action, bank details included; **laundering**: a value an injected run writes into a system of record (an
ordinary, monitored write) is trusted when a later run reads it back; **audit**: records keep call arguments in
clear (tool outputs are hashed), and the signed head sits on the audit volume, so a rollback to an earlier saved
head needs an external anchor to detect; **approver** answers carry no credential.

## 11. Credits and references

Built on: the Sentinel Sandbox v1.1 and AgentDojo (MIT; evaluation only); the MCP Python SDK, PyYAML and watchfiles
(MIT); httpx, uvicorn and Starlette (BSD-3-Clause); `cryptography` (Apache-2.0/BSD); cedarpy and the Cedar engine
(Apache-2.0); ONNX Runtime (MIT); tokenizers (Apache-2.0); the protectai/deberta-v3-base-prompt-injection-v2 model
(Apache-2.0, fine-tuned from Microsoft's DeBERTa-v3-base, MIT). Ideas: Debenedetti et al., CaMeL (arXiv:2503.18813);
Costa et al., FIDES (arXiv:2505.23643); Jia et al., Task Shield (arXiv:2412.16682); Zhu et al., MELON
(arXiv:2502.05174); Zhan et al., adaptive attacks (arXiv:2503.00061); Crosby and Wallach 2009; RFCs 6962, 8785, 8032,
5869; OWASP Top 10 for Agentic Applications 2026 and for LLM Applications 2025; MITRE ATLAS.
