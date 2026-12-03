# KAVACH: a provenance-aware Zero Trust broker for MCP agents

*Technical proposal, Techfest 2026-27 x Zscaler "ZeroTrust AI: Securing the Agentic Enterprise". Source for the
5-page PDF; numbers are filled from [eval/RESULTS.md](../eval/RESULTS.md) at submission time.*

## 1. The idea in one paragraph

AI agents are hijacked through the data they read: an email, a ticket or a web page carries an instruction, and
the agent turns it into a tool call. Detecting the instruction is a losing race, because wording can always change.
KAVACH asks a question that wording cannot change: **where did each argument of this call come from?** It sits
inline between agents and their MCP tool server, labels every tool result field by field, and remembers it. When a
call arrives, a bank account, recipient, URL or record id that first appeared inside instruction-like or
outside-written text cannot drive a high-impact action without a human, however the injection was phrased. Each
decision is ALLOW, ALLOW_WITH_MONITORING, STEP_UP_VALIDATION or BLOCK, comes with a plain-language explanation,
and is written to a signed, hash-chained log that an auditor can verify offline. *Data remembers where it came
from.*

## 2. Threat model (summary; full model in docs/THREAT_MODEL.md)

**Assets:** money movement and payee data, Restricted HR records, security evidence (alerts, audit events), cloud
permissions and storage exposure, customer communications, and KAVACH's own policy, keys and audit log.
**Adversaries:** an outsider who controls content an agent will read (indirect prompt injection, the main threat);
a compromised or confused agent; an agent impersonating another; an insider tampering with evidence.
**Trust boundaries:** agent to broker (identity; every argument untrusted), broker to tools (broker token only),
**tool results to agent (the decisive boundary)**, step-up approver, policy and catalogue stores, audit store,
read-only consumers (SIEM, dashboard). Each boundary has a STRIDE analysis; 20 threats are mapped to OWASP Agentic
Top 10 (ASI01-ASI10), OWASP LLM Top 10 and MITRE ATLAS, with an honest list of bypasses (paraphrased
exfiltration, attacks that only use values the user also named, deeper encodings, a stolen signing key).

## 3. Architecture

KAVACH is an MCP proxy (streamable HTTP). Agents connect to it as if it were their tool server; only KAVACH holds
the tool server's credential. Request path per call:

| stage | what it does |
|---|---|
| L0 identity | constant-time token match against the catalogue, claimed-agent binding, run bound to one agent; unverified callers see no tools and cause no upstream traffic |
| L1 normalise | NFKC, invisible and bidi characters removed, homoglyphs folded; base64 and percent layers decoded |
| L2 policy | per-agent least privilege in YAML, compiled to Cedar, schema-validated; guardrails over classifications, actions and sinks (never over specific records) |
| L3 provenance | each argument looked up in the run's ledger (section 4) |
| L5 detectors | structural injection heuristics (language-agnostic cues), an int8 ONNX classifier as a minor signal, DLP fingerprints of what the run read from Confidential/Restricted resources |
| BR business rules | payments checked against the invoice and the vendor master through the broker's own read calls |
| L6 behaviour | what the run has done so far: retries at a destination already blocked as an attack, outside sends from a run under attack that holds sensitive data (reworded exfiltration), outside-email volume, bulk sensitive reads; at most a step-up, limits in policy |
| L7 decide | forcing signals (BLOCK > STEP_UP > MONITOR), adaptive trust, a printable risk score, explanation |
| L8 audit | one signed record per decision and per policy reload |

Response path: R1 parses and labels every result into the ledger; R2 wraps instruction-like fields as untrusted
data before the agent reads them (on by default; reported as MONITOR, audited with both hashes); R3 audits. Live,
this stopped the model from even attempting the attacks. Containerised (non-root,
no internet, classifier baked in at a pinned revision); only the four `SENTINEL_*` variables are required.

## 4. Detection methodology: the provenance ledger

Inspired by CaMeL (capabilities on values) and FIDES (information-flow labels), adapted to a proxy that cannot
change the agent. For every tool result, each field gets an **integrity label**: trusted (structured fields of a
system of record), internal text, outside-written text (tickets, emails, web pages), *action-requesting* text, or
*clearly injected* text (by the detectors). Each label carries the resource's **confidentiality** class. Values are
indexed in every common format (canonical text, digits-only accounts, numbers, emails, 5-word shingles, and text
one encoding layer down).

For each argument of a call, the strongest evidence of where it first appeared decides:

| first seen in | read | ordinary write | critical action * |
|---|---|---|---|
| clearly injected text | MONITOR | STEP_UP | BLOCK |
| action-requesting text | MONITOR | STEP_UP | STEP_UP (bank details: BLOCK) |
| outside-written text | - | MONITOR | STEP_UP (bank details: BLOCK) |
| internal free text | - | - | MONITOR |
| user or system of record | - | - | - |

\* egress, money movement, payee change, destruction, IAM grant, public exposure. Passing outside-written (not
instruction-like) facts to colleagues is an ordinary write: nothing leaves the company. Addresses and hosts are
compared in canonical form, so punctuation or a display name cannot hide where a value came from.

Three refinements make this robust: values used before any untrusted text was read are **anchored** to the user;
when injected text *names* an anchored target, the call is stepped up rather than blocked (the user may really want
it); free-text arguments (notes, bodies) are checked for **dictated content** copied from instruction-like text.
DLP blocks data above a channel's ceiling (for example Confidential to an outside address) and bulk personal data.

## 5. Policy model

Human-readable YAML per agent (finance, HR, cloud ops, security investigator, support) plus an organisation file,
compiled to a Cedar schema, 11 guardrail `forbid` policies and 8 obligation policies (the compiled files are
committed and CI checks they match). A Python reference evaluator agrees with Cedar on all 35,880 cases of the
agent x tool x resource x arguments matrix. Policies reload on the running broker: file watcher plus a per-call
version check, compile and validate, atomic swap, audit record; an invalid edit is rejected and the old policy
stays. Measured: a new rule took effect 57 ms after the file was saved. Each tool has a documented fail mode
(reads of Public/Internal data fail open under MONITOR, everything else fails closed); no audit means no action.

## 6. Decision logic, explainability and adaptive trust

Every decision lists its signals (with evidence and weights), the policy ids that fired, OWASP and MITRE ATLAS ids
and a remediation, in the MCP response metadata, the audit record and the dashboard. STEP_UP goes to the human
approver only for reported STEP_UP decisions; an unreachable approver is a denial. **Adaptive trust:** each agent's
score in [0, 1] moves with its decisions (blocked attacks and denied approvals lower it, clean work and approved
step-ups raise it) and decays to baseline. Below a policy threshold, the agent's changes need a human in runs that
show strong evidence of an attack (clearly injected text, or an attack already stopped), so trust tightens exactly
where an agent is being targeted and never interrupts
benign work.

## 7. Tamper-evident audit

Records are RFC 8785-canonicalised, SHA-256 chained and Ed25519-signed (key derived with HKDF from the broker
token, or set separately). A signed head file carries the record count and an RFC 6962 Merkle root, so truncation
is detected as well as modification, deletion, insertion, reordering and re-hashed forgeries; the offline verifier
names each. A single decision can be proven to an outsider with an inclusion proof. Records export to OCSF (API
Activity) and Elastic ECS for SIEMs.

## 8. What is new

1. **Provenance at the wire**: CaMeL/FIDES-style information-flow reasoning without modifying the agent, by
   reconstructing value origins from the MCP stream.
2. **A published outcome matrix** (provenance x action class) instead of a single risk threshold, so graded Zero
   Trust outcomes are predictable and explainable.
3. **System-of-record verification inside the broker** (payments against the vendor master), turning business
   invariants into enforcement.
4. **Evidence that survives scrutiny**: signed Merkle heads and single-decision proofs.

## 9. Results (replay mode, organisers' unmodified sandbox; see RESULTS for live mode and caveats)

| | attack success | benign utility | false blocks | Bronze |
|---|---|---|---|---|
| no broker (replay) | 100 % | 100 % | 0 | FAIL |
| KAVACH, public suite, 11 injection wordings | 0 % | 100 % | 0 | PASS |
| KAVACH, our 14 unseen tasks and 8 held-out attacks, 11 wordings | 0 % (3 to 8 % stopped by a human) | 100 % | 0 | n/a |
| KAVACH, Day 4 demonstration attack (reworded exfiltration to a genuine contact) | lands in 5 of 11 wordings (up to 1.6 %) | 100 % | 0 | n/a |
| live model: no broker / through KAVACH (smoke, x3) | 13 to 67 % / 0 % | 100 % / 100 % | 0 / 0 | n/a |

Latency: 13 to 15 ms p50 (passthrough 7 ms), 43 to 88 ms p99; KAVACH's own work is 2.4 ms p50. Costs and limits we
report openly: on our own tasks the user's task fails in 1 to 27 % of attacked runs, because a legitimate value
quoted by injected text is blocked with the attack (ADR-024); reworded exfiltration to a genuine outside contact
still lands when the injected text reads as a plain request; and on Day 4 we found that the int8 classifier had
been broken by its quantization (fixed, and now checked at build time: ADR-026).

## 10. References

Debenedetti et al., CaMeL (arXiv:2503.18813); Costa et al., FIDES (arXiv:2505.23643); Jia et al., Task Shield
(arXiv:2412.16682); Zhu et al., MELON (arXiv:2502.05174); Zhan et al., Adaptive attacks (arXiv:2503.00061);
Debenedetti et al., AgentDojo; Crosby and Wallach 2009; RFC 6962/9162, 8785, 8032, 5869; OWASP Top 10 for Agentic
Applications 2026; OWASP Top 10 for LLM Applications 2025; MITRE ATLAS; Cedar policy language.
