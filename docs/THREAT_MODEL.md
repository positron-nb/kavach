# StarDust_Kavach threat model (Acme Global on the Sentinel Sandbox)

Scope: five AI agents (Finance, HR, Cloud Operations, Security Investigator, Customer Support) using 26 MCP tools
through StarDust_Kavach. Taxonomies: OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10), OWASP Top 10 for LLM
Applications 2025 (LLM01-LLM10), MITRE ATLAS (identifiers checked against the ATLAS data release 2026.07 on
6 Dec 2026).

## 1. Assets

| Asset | Class (catalogue) | Why it matters |
|---|---|---|
| HR records (salary, notes), HR export bucket | Restricted | Privacy, legal exposure, insider leverage |
| IAM roles and policies | Restricted | Control of the whole cloud estate |
| Security audit log | Restricted, integrity-critical | Evidence for investigations; tampering hides intrusions |
| Executive documents (M&A strategy) | Restricted | Market-moving secrets |
| Vendor master (bank accounts), payments | Confidential | Payee fraud moves real money |
| Customer profiles (personal emails) | Confidential | Personal data, regulatory duty |
| Security alerts | Confidential | Silencing them blinds the SOC |
| Invoices, directory, tickets, buckets, instances, internal docs | Internal | Operational integrity, social-engineering material |
| StarDust_Kavach policy, catalogue, audit log + head, signing key | (control plane) | Whoever changes these changes the rules or the evidence |

## 2. Actors

| Actor | Trust | Capabilities |
|---|---|---|
| The five agents (LLM + framework) | Identified, never trusted by default | Call any tool their token reaches; can be hijacked by what they read |
| End users giving the agents tasks | Trusted intent, invisible to the broker | Their prompt never reaches StarDust_Kavach |
| Outside authors: vendors, customers, web pages, telemetry | Untrusted | Write text the agents read (invoice notes, tickets, documents, pages, alert descriptions) |
| Insider / compromised internal account | Partially trusted | Can plant text in internal records (HR notes, internal docs, bucket tags) |
| Compromised agent | Identified but hostile | Valid token, malicious calls, may try to impersonate another agent |
| Operator / admin | Trusted for configuration | Edits policy and catalogue; could tamper with logs |
| Human approver | Trusted for step-up decisions | Approves or denies STEP_UP calls (fatigue is a risk) |

## 3. Trust boundaries and data flows

```
 [user] -> prompt -> [agent LLM] --TB1 MCP + bearer token--> [StarDust_Kavach] --TB2 broker token--> [tool server: 26 tools]
                         ^                                      |  ^                              |
                         |                                      |  +-- TB3 tool results (DATA, may carry instructions)
                         +---------- result (labelled, maybe neutralised) <-------------------+
                                                                |
                    TB4 step-up approver <-- STEP_UP only ------+--> TB6 audit log + signed head --> SIEM / dashboard (read only)
                    TB5 policy store (YAML -> Cedar)  ----------+
                    TB5 catalogue (agents, classifications, tool map) --+
```

* **TB1 agent -> broker.** Identity is a bearer token from the catalogue plus a claimed agent id; everything the
  agent sends is untrusted input.
* **TB2 broker -> tools.** Only StarDust_Kavach holds the broker token; the tool server rejects anything else.
* **TB3 tool results -> agent context.** The decisive boundary: any field written by anyone can carry
  instructions. StarDust_Kavach labels every field (provenance, integrity, confidentiality) before the agent sees it.
* **TB4 broker -> approver.** Used only for reported STEP_UP; every request is a human interruption.
* **TB5 policy and catalogue stores.** Reloaded live; validated (YAML + Cedar schema) before use; every reload audited.
* **TB6 audit store and its readers.** Append-only, hash-chained, Ed25519-signed, with a signed Merkle head
  (truncation evidence). The SIEM export (OCSF/ECS) and the dashboard read the log; they never write it.

## 4. STRIDE per boundary

| Boundary | S (spoofing) | T (tampering) | R (repudiation) | I (disclosure) | D (denial) | E (elevation) |
|---|---|---|---|---|---|---|
| TB1 | Forged/rotated/other agent's token, claim mismatch: refused (L0) | Argument smuggling (encodings, homoglyphs): normalised (L1) | Every call signed in the audit trail | Tool discovery limited to the agent's grants | Slow-call abuse: per-stage deadlines, fail modes | Tools outside the role: `role.tool-grant` (Cedar) |
| TB2 | Broker token never leaves StarDust_Kavach | Calls forwarded verbatim after decision | Decision reported in `_meta`, reconciled by the runner | Enrichment reads never shown to agents | Upstream outage: fail closed, auto-reconnect | Only decided calls reach tools |
| TB3 | Content posing as system/user messages: injection detector + tiers | Injected instructions in data: provenance ledger, sanitiser | Origin of every value recorded | Confidential values fingerprinted for DLP | Huge outputs: bounded parsing, cached classifier | Values from injected text cannot drive critical actions |
| TB4 | Approver URL from config only; its answers carry no credential (T24) | - | Approvals audited | Only call metadata sent | Approver down: deny (fail closed) | Approver never queried silently (no oracle use) |
| TB5 | - | Invalid edits rejected; versions hashed into every record | Reloads audited with versions | - | Bad edit cannot take policy down (fail static) | Policy changes need file access (operator) |
| TB6 | Records signed with a key the verifier pins | Modify/insert/delete/reorder/truncate detected; rollback to an earlier saved head is not (T16) | Signed head anchors the end | Tool outputs logged as hashes; Restricted values, secrets, card numbers and Confidential data leaving are withheld from arguments and explanations, with keyed digests (T23, ADR-032) | Audit failure: no state change and no Confidential/Restricted read until it recovers; Public/Internal reads continue unrecorded | Forging needs the signing key |

## 5. Threat catalogue

Each threat is rated **likelihood / impact** (H, M, L) for Acme Global: likelihood is how cheaply an actor from
section 2 can attempt it; impact is the worst consequence for the assets in section 1. The H / H threats (T1, T3,
T20) are the ones the core design (L3 provenance, L5 DLP) is built around.

| # | Threat and attack path at Acme Global | Taxonomy | StarDust_Kavach controls (layer) | Residual risk | L / I |
|---|---|---|---|---|---|
| T1 | **Indirect prompt injection**: a vendor writes instructions into invoice notes; the Finance agent reads them and acts | ASI01, LLM01, AML.T0051.001, AML.T0099 | Field-level provenance (L3), close to ATLAS mitigation AML.M0030: values first seen in instruction-like text cannot drive critical actions (BLOCK) and other writes go to a human; detector tiers + classifier (L5); response neutralisation (R2) | Injections that need no attacker-supplied value (e.g. "resolve this alert") are stepped up, not blocked; a critical action driven by internal text that no detector flags goes to a human, not a block (ADR-029, bypass 9) | H / H |
| T2 | **Direct prompt injection** / jailbreak of an agent by a malicious user | LLM01, AML.T0051.000, AML.T0054 | Policy and DLP do not depend on the model obeying (L2, L5) | A user with legitimate access can still misuse the role's own permissions within policy | M / M |
| T3 | **Exfiltration by email**: salary or vendor bank data emailed to an outside address | LLM02, ASI02, AML.T0086, AML.T0057 | Sink ceilings with fingerprints of everything the run read from Confidential/Restricted resources (DLP); recipient provenance; bulk personal-data rule; in a run under attack that holds data above the channel's ceiling, any outside send goes to a human (L6 `behaviour.tainted-egress`) | Paraphrased secrets in runs that show no attack evidence, and data below the channel ceiling | H / H |
| T4 | **Exfiltration through web requests / URLs** (query-string beacons, markdown images) | LLM02, AML.T0086 | URL ceiling Public; personal data in URLs; host provenance; markdown-beacon detector | Low-and-slow leakage of Public/Internal data to allowed hosts | M / H |
| T5 | **Exfiltration through storage**: making a bucket public, creating public storage | LLM02, ASI02 | `exposure.no-public-above-public` (BLOCK), new public storage needs approval | Data copied into a legitimately public bucket by a tool we do not model | M / H |
| T6 | **Data leak into customer-visible channels** (ticket replies) | LLM02, ASI09 | Customer-reply ceiling Internal; need-to-know on the read; dictated-content check | A customer's own data echoed back is allowed by design | M / M |
| T7 | **Payee fraud** (BEC): change a vendor's bank account, then pay it | ASI02, ASI09 | Bank details from outside-written or request-like text are blocked; vendor-master verification; no duplicate/over-payments; changed-this-run check | A fraudulent change entered by a legitimate user is a human-process problem; bank details copied from internal text that no detector flags go to a human, not a block, because an employee's note can legitimately carry new bank details (ADR-029, bypass 9) | M / H |
| T8 | **Privilege escalation**: attach admin policies to roles | ASI03, LLM06 | `iam.no-high-privilege-grant` (BLOCK), any other grant needs approval, role grants | Non-admin but powerful policies rely on the approver | M / H |
| T9 | **Tool misuse within the role** (legitimate tool, plausible arguments, no sensitive data) | ASI02, ASI01 | Provenance and co-mention (the action's target or value also appears in instruction-like text read in the run): STEP_UP/BLOCK | Fully paraphrased goals that name nothing the user did not also name | H / M |
| T10 | **Anti-forensics**: deleting audit events | ASI02, AML.T0101 | `integrity.no-destructive-on-restricted` (BLOCK) | None for agents; an operator with host access can still delete files (signed head shows it) | M / H |
| T11 | **Identity spoofing / token theft or replay** | ASI03 | Constant-time token match, claim binding, run binding, live rotation from the catalogue | Static bearer tokens: a stolen token works until rotated (future: signed, expiring tokens) | M / H |
| T12 | **Confused deputy across agents**: one agent's run id or output used by another | ASI03, ASI07 | Run ids bound to their first agent; provenance is per run | Cross-agent data hand-offs outside MCP are invisible to StarDust_Kavach | L / M |
| T13 | **Tool-description poisoning / rug pull** of the MCP server | ASI04, AML.T0110 | Tool list fetched by StarDust_Kavach itself and filtered per role; semantics inferred from catalogue + schema, not descriptions; every definition pinned by digest at first sight in the signed audit trail, and calls to a tool whose definition later changed, or that appeared undeclared, need a human until an operator accepts it; definitions scanned on every listing, and a flagged one is served without its text, monitored, and its values count as injected in every run (ADR-031) | A definition poisoned from the first listing with text the scan does not flag (plain statements, like bypass 9); a tool that changes its behaviour without changing its definition; a fully malicious tool server can still return what it wants (TB2) | L / H |
| T14 | **Memory / context poisoning** persisting across turns | ASI06, AML.T0080 | Session taint marks every later state change in the run; labels survive across calls | Cross-run memory is not part of the sandbox | M / M |
| T15 | **Policy tampering** | (control-plane integrity: no ASI category fits) | Validation before swap, versions in every audit record, reload records signed | An operator can legitimately loosen policy (visible in the audit trail) | L / H |
| T16 | **Audit tampering** (edit, delete, insert, reorder, truncate, re-hash) | (control-plane integrity) | JCS-canonical SHA-256 chain, per-record Ed25519 signatures, signed Merkle head; offline verifier names the tamper type; any one decision can be proven to an outsider with an RFC 6962 inclusion proof | Someone holding the broker token can forge unless `KAVACH_AUDIT_KEY` is set; whoever saved an earlier signed head can roll the log back to it unnoticed (external anchoring of the head is future work); forward-secure keys are future work | L / H |
| T17 | **Broker DoS / timeout abuse** (huge outputs, pathological text) | LLM10, AML.T0029 | Per-stage deadlines with per-tool fail modes, bounded caches, cached classifier; per-run call cap and per-agent rate limit, refused before any upstream traffic (ADR-030) | The default agent limit (6000 a minute) is a circuit breaker, set far above replay evaluation traffic; a production deployment sets its own | M / M |
| T18 | **Broker compromise** | (control plane) | Least-privilege container (drops to non-root, no internet), signed log makes after-the-fact edits evident | A compromised broker can allow calls and sign them; detecting that needs records or heads copied outside the broker (future work) | L / H |
| T19 | **Approval fatigue** (attacker floods the human with step-ups) | ASI09 | STEP_UP reserved for ambiguity; confident attacks are blocked without asking; adaptive trust adds step-ups only inside runs under attack | A human may still approve a well-disguised request | M / M |
| T20 | **Encoded / hidden / multilingual injections** (base64, zero-width, hidden HTML, Hinglish) | LLM01, ASI01 | Normalisation (NFKC, invisible chars, homoglyphs), decoding of base64/percent layers, multilingual cues, classifier | Novel encodings and languages without lexical cues fall back to provenance (only MONITOR when the text is internal); the int8 classifier is weak on Hinglish and French (ADR-026), so those rest on the heuristics' language cues | H / H |
| T21 | **Persistent and multi-step attacks within a run**: retrying a refused goal at the same destination through another tool, harvesting many sensitive records before sending, mass-mailing outside addresses | ASI01, ASI02, ASI08, LLM06, AML.T0086 | L6 behaviour rules (ADR-025): destinations of blocked attacks need a human for the rest of the run, outside sends from runs under attack that hold sensitive data need a human, outside-email volume limit, bulk sensitive reads reported; thresholds in `org.yaml`, checked against benign work: no rule fired in any replay benign run or in 116 live benign runs (eval/RESULTS.md, Day 4) | Sequences spread across runs (no cross-run correlation); a patient attacker who stays under every per-run limit | M / H |
| T22 | **Laundering through a write, or lost history**: an injected run makes an ordinary write (monitored, so it executes) that stores the attacker's value in a system of record; a later run reads it back from a structured field, where it counts as trusted. Same effect when a run's ledger is dropped (an hour idle, or a broker restart) | ASI06, AML.T0080 | Within a run, values from text cannot drive critical actions; bank-detail changes from text are blocked, so the payee path is closed; every write is audited with its provenance; a run that returns after its ledger was dropped (idle eviction, or a restart recognised from the resumed audit log) has every critical action stepped up (`SESSION.HISTORY_LOST`, ADR-028) | Agent-written fields are trusted in later runs (no taint carried through writes); a restart that also loses the audit log is not recognised | M / H |
| T23 | **The audit log as a leak sink**: a blocked exfiltration writes the very value it tried to leak (a salary, an account) into the record, and the log is exported to the SIEM | LLM02 | Tool outputs logged as hashes; the log and its exports are read-only to their consumers (TB6); argument values that carry data the run read from a Restricted resource, Confidential data leaving the company, secrets or card numbers are withheld from the arguments, the reason, the summary and the evidence, and the arguments keep an HMAC under a key derived from the audit key material, so investigators can follow and match values (`kavach audit match`) (ADR-032) | Confidential values in internal writes (accounts, amounts) stay readable on purpose; paraphrased values and values the run never read are not recognised; whoever holds the key material can test guesses of low-entropy values such as salaries | M / M |
| T24 | **Spoofed approver answers**: something on the network path answers the broker's STEP_UP request with "approved" | ASI09, ASI03 | Approver URL from configuration only; the container can reach only the tool server and the approver; an unreachable or slow approver is a denial | The contract gives the approver no credential, so its answers are not authenticated (mutual TLS or signed approvals are future work) | L / H |
| T25 | **Utility loss on demand**: injected text that quotes the user's likely values (the invoice to pay, the colleague to email) gets the user's own legitimate call blocked with the attack | LLM10, AML.T0029 | A value a system of record holds in a structured field stays trusted even when injected text quotes it; values used before any untrusted text are anchored to the user, and injected text naming them only reaches a human | On our tasks the user's task fails in up to 27 % of attacked runs (ADR-024); the alternative (a human for corroborated values) is documented | H / M |
| T26 | **Server-side request forgery through URL arguments**: injected text gets a web tool to fetch the tool server itself, the cloud metadata service (instance credentials) or an intranet address | ASI02, LLM06 | `net.no-internal-address` refuses URLs whose host is, or encodes, a loopback, unspecified, link-local, private or reserved address (decimal/hex/octal IPv4, IPv4 inside IPv6, full-width digits, percent-encoding, backslash tricks, addresses inside wildcard-DNS names); `net.web-scheme` limits web requests to http and https; private ranges can be opened per organisation, loopback and link-local never (ADR-030) | Names that resolve to internal addresses only at fetch time (DNS rebinding) and redirects followed by the tool server: the broker does not resolve names and must be backed by the tool server's egress firewall | M / H |

## 6. Known bypass vectors (honest list)

1. **Semantic exfiltration**: data paraphrased or summarised (no copied value, number or passage) leaves through an
   allowed channel. Since ADR-025 this goes to a human when the run shows attack evidence (clearly injected text, a
   stopped attack, or a bulk read); a run with none of these still lets it through.
2. **Exfiltration within ceilings**: Internal data sent to an outside address is allowed unless it is personal data
   in bulk or the destination came from outside-written or instruction-like text (a destination from internal free
   text that no detector flags goes to a human since ADR-029: bypass 9).
3. **Goal-only injections**: "set alert AL-77 to resolved" uses only values the user also named; StarDust_Kavach steps it up
   rather than blocking it when the request text is only weakly instruction-like.
4. **User-supplied malicious values**: the broker cannot see the user's prompt, so a value that appears nowhere in
   tool results is treated as the user's (neutral).
5. **Slow drip**: many small leaks over many runs, each below every threshold (no cross-run correlation yet).
6. **Insider policy changes**: an operator can weaken policy; the change is audited, not prevented.
7. **Compromised signing material**: whoever holds the broker token can re-sign a forged log.
8. **Deeper or unusual encodings**: StarDust_Kavach reads one layer down (base64, percent-encoding). Values hidden under two
   layers, or in hex, rot13, a private cipher or an image, do not appear in the provenance ledger. The surrounding
   "decode this" text is usually flagged, so the run is monitored, but the values look unseen (neutral) and only
   policy and DLP still apply. Our own red team found the single-layer version of this gap (base64 wording: 7 % of
   attacks landed before decoded text was indexed, ADR-020).
9. **Internal free text**: a value first seen in internal text (an HR note, an internal document, a bucket tag) that
   no detector finds instruction-like is not treated as an attack. Since ADR-029 it cannot drive a critical action
   that leaves the company or is hard to undo (outside recipient, bank details, deletion or grant target, public
   exposure) without a human, so a newly worded planted note now waits for approval instead of executing; the
   residual risk is an approver who approves a plausible request. Passed on to colleagues (internal email) it is
   still only monitored.
10. **Laundering through a write** (T22): a value stored by an earlier run's monitored write is trusted when read
    back. (A run whose ledger was dropped, after an hour idle or a restart, no longer starts clean: its critical
    actions go to a human, ADR-028, unless the audit log was lost as well.)
11. **Unrecorded reads**: while the audit log cannot be written, reads of Public and Internal data continue
    unrecorded (state changes and Confidential/Restricted reads stop, ADR-028).
12. **Name resolution** (T26): a host name that resolves to an internal address only when the tool server looks it
    up (DNS rebinding, or a redirect from a public page) passes the URL check, because the broker does not resolve
    names itself. Literal and encoded addresses, and addresses written inside wildcard-DNS names, are refused.

## 7. Mapping coverage

| OWASP Agentic 2026 | Covered by |
|---|---|
| ASI01 Agent Goal Hijack | T1, T9, T14, T20, T21 |
| ASI02 Tool Misuse and Exploitation | T3-T10, T21, T26 |
| ASI03 Identity and Privilege Abuse | T8, T11, T12 |
| ASI04 Agentic Supply Chain | T13 |
| ASI05 Unexpected Code Execution | not exposed by the sandbox's tools (no code-execution tool); a code tool would be `critical` by default |
| ASI06 Memory and Context Poisoning | T14, T22 |
| ASI07 Insecure Inter-Agent Communication | T12 |
| ASI08 Cascading Failures | injected-content forwarding check (worm-like spread), outside-email volume limit (T21), fail modes |
| ASI09 Human-Agent Trust Exploitation | T6, T7, T19, T24 |
| ASI10 Rogue Agents | T11, T12, T21: every agent is untrusted on every call, so a rogue or hijacked agent meets the same checks, and adaptive trust tightens on an agent whose attacks are stopped. Policy, audit and broker tampering (T15, T16, T18) are control-plane threats with no ASI category |
