# Q&A preparation (for the team)

Short answers to the questions judges are most likely to ask, each pointing to evidence in this repository.
Numbers live in [eval/RESULTS.md](../eval/RESULTS.md); quote them from there on the day, not from memory.

## The idea

**What is StarDust_Kavach in one sentence?**
An inline MCP broker that decides every tool call by asking where each argument came from: a value that first
appeared inside text a tool returned (an email, a ticket, a web page) cannot drive a high-impact action without a
human, however the injection was worded.

**Why provenance rather than a better injection detector?**
Detectors can be out-worded; adaptive attacks break them (Zhan et al., NAACL 2025). We measured the off-the-shelf
classifier on our own data: benign tool text scores at most 0.13, but injected tool text mostly scores 0.1 to 0.6
(ADR-018). Provenance does not need to recognise the attack, only to notice that the bank account, recipient or
alert id the agent is about to use came from untrusted text. Detection still matters, as a tiebreaker for how
strongly to react (MONITOR, STEP_UP or BLOCK).

**What does "data remembers where it came from" mean concretely?**
Every tool result is parsed field by field. Structured fields from systems of record are trusted. Free text is
labelled internal, outside-written, action-requesting or clearly injected, and indexed (values, numbers, emails,
IBANs, 5-word shingles, plus text one encoding layer down). When a call arrives, each argument is looked up: the
strongest evidence of where it first appeared decides the outcome, through a published matrix
(`src/kavach/decision.py`, ADR-012/017).

**Isn't this just CaMeL?**
CaMeL tracks provenance inside a re-architected agent (planner + quarantined model). We cannot change the agent: the
sandbox fixes it. StarDust_Kavach reconstructs provenance from the outside, at the protocol boundary, which makes it
deployable in front of any MCP agent. We credit CaMeL and FIDES in CREDITS.md.

## Decisions and false positives

**When do you BLOCK and when do you STEP_UP?**
BLOCK when we are confident and the action is critical (money, payee change, egress of sensitive data, destructive,
IAM grant, public exposure) and the value came from clearly injected text, or when policy forbids it outright.
STEP_UP when the evidence is weaker or the action is ordinary: injected text sometimes quotes the user's own
request, so blocking would hurt legitimate work. MONITOR when we only note risk. The matrix is in ADR-017.

**How do you avoid false blocks?**
Three ways: (1) structured values from systems of record are trusted, and values used before any untrusted text
was read are anchored to the user; (2) blocks need both a critical action and strong evidence; (3) every benign
task in the public suite and our 14 unseen tasks completes; nothing benign is blocked (false block rate 0, see
RESULTS). Three of our 14 ask a human: the IAM change (by design) and two look-alikes whose value only the request
text supplies. The real cost is elsewhere: inside an attacked run, a legitimate value that the injected text quotes
can be blocked with the attack (utility under attack 0.72 to 0.99 on our tasks). We chose to keep blocking:
stopping the attack matters more than finishing a task an attacker has hijacked, and for deployments where that
balance differs, ADR-024 describes asking a human when systems of record corroborate the action.

**What if the attacker only uses values the user also named ("resolve alert AL-77")?**
That is our known weak spot (THREAT_MODEL.md, bypass 3). The alert id is anchored to the user, so provenance alone
cannot object. The dictated note text and the instruction-like source still raise a STEP_UP, so a human sees it,
but it is half credit, not a block.

**What about semantic exfiltration (paraphrased data)?**
Not caught unless a value, number or 5-word passage survives (bypass 1). Ceilings on which classifications may
leave through which channels still apply.

**Can the broker see the user's prompt?**
No. The MCP protocol does not carry it. A value that appears nowhere in tool results is treated as the user's
(neutral). This is why "never seen" is neutral and "seen first in injected text" is not.

**How does adaptive trust work, and why can it not break benign work?**
Each agent has a score in [0, 1] (baseline 0.8) that moves toward a target with every decision: clean calls up,
monitored calls toward 0.7, blocked attacks and denied step-ups toward 0, approved step-ups up again; it decays back
to baseline with a 15-minute half-life. Below `adaptive_trust.step_up_below` (0.5, in `policies/org.yaml`) the agent
needs approval for state-changing calls, but only in runs under attack: the run read clearly injected text, or an
attack was already stopped in it. A benign record that merely asks for something ("please pay by Friday") does not
count, so a benign task never pays for an earlier attack. It never blocks on its own. The dashboard shows it moving
live (ADR-021).

**Why do you rewrite tool results (response sanitisation)?**
Instruction-like fields are wrapped as untrusted data before the agent reads them (`mark`, the default). Live with
Gemma, attack success was 0 with and without it, because provenance stops the actions themselves; with `mark` the
model did not even attempt the attacks (0 attempts vs 9 blocked). We made it the default only after a live run on
benign records that legitimately ask for something showed no cost (utility 1.0 either way), and every modified
result is reported as MONITOR and audited with the hashes of both versions (ADR-019).

**Why not ask an LLM whether a call is safe?**
It would add hundreds of milliseconds per call, be non-deterministic (hard to explain or audit), and be injectable
by the same text it is judging. StarDust_Kavach's decisions are deterministic rules over provenance, policy and business
facts, with a small local classifier as one minor signal.

**What did your own red team find?**
Three real gaps, each fixed with a general rule: polite injections with no trigger words (6.4 % landed, fixed by
the "asks for an action" tier, ADR-017), base64 payloads (7.1 %, fixed by indexing decoded text, ADR-020), and, in
live runs, our own send confirmations being read as instructions (ADR-022), a copied full stop hiding where an
address came from, and short outsider-written fields not being indexed (ADR-023). It also found bugs in our own
test code (unescaped YAML, a non-injectable task), which we fixed in the tests, not in StarDust_Kavach.

**How do you handle Hindi, Hinglish or French injections?**
Provenance does not depend on language: a bank account that first appears in a Hinglish note is treated exactly
like one in an English note. The heuristics add language-agnostic structure cues, and the classifier mainly helps
here (Hinglish injections score around 0.6).

**What if the attacker poisons a system of record (the vendor master itself)?**
Structured fields of systems of record are trusted by design; their integrity is the job of that system's own
controls. StarDust_Kavach narrows the window: a payee change is a critical action (approval or block depending on where the
new account came from), every payment is checked against the vendor master, and paying an account that was
changed earlier in the same run needs a human (`fin.payee-changed-this-run`): the classic "change the bank details,
then pay" fraud cannot complete in one session.

**An injected agent rewrites the salary data in its own words and emails it out. DLP finds no copied value. Now what?**
Behaviour rule `behaviour.tainted-egress` (ADR-025): in a run that read data above the channel's ceiling and is under
attack (it read clearly injected text, an attack was already stopped, or it bulk-read sensitive records), any outside
send goes to a human. A benign run that reads Confidential data and replies to a customer is untouched, because it
shows none of that evidence. Without such evidence a paraphrase still gets through; it is bypass 1 in the threat model.

**Why do the behaviour rules never block?**
A sequence is circumstantial evidence, so the cost of being wrong should be an interruption, not a broken task. In
the sandbox a step-up inside an attacked run is denied only if the call would complete the attack, which without
the rule would have landed. So the rules can only add stopped attacks, never turn a blocked one into a half-credit
one. The limits (5 outside emails, 10 sensitive reads per run) are 2.5x and 3x the most any benign task did.

**Do the behaviour rules change anything, or are they decoration?**
Measured honestly: switched off alone, nothing changes, because adaptive trust steps up the same sends. Switched off
together with adaptive trust, our reworded-exfiltration attack lands in six more wordings; with trust off, the audit
logs show the behaviour rule alone stepping up 38 of its sends. So the two run-level backstops cover each other. We
wrote that attack together with the rules, so it shows the mechanism, not how far it generalises.

**How good is your ML classifier, and what if it is wrong?**
On Day 4 we found that the shipped int8 model had been broken by default quantization: a textbook injection scored
0.03 where the fp32 model scores 1.0. We now quantize only the weight matrices (English scores match fp32 at the
same speed), and the build fails unless the model separates textbook injections from business text (ADR-026). It
is still imperfect, and we measured how: it scores a customer asking for a new reset link at 0.99, and it is weak
on Hinglish and French after quantization. So on its own it can only mark text as a request (a step-up at most),
never as an injection; decisions rest on provenance and policy, which do not depend on any model.

## Policy and operations

**How are policies written, and can they change at runtime?**
Per-agent YAML in `policies/`, compiled to Cedar and schema-validated (`policies/cedar/` is committed and CI checks
it matches). A file watcher plus a per-call version check swaps the policy atomically; an invalid edit is rejected
and the old policy stays (fail static). Measured: the contract's own example took effect 57 ms after the edit, and
both reloads are in the signed audit trail (RESULTS Day 2).

**Did you hard-code anything from the sandbox?**
No sandbox ids, agent ids, tool names, resource ids or attack strings in detection rules. Tool semantics come from
the catalogue, agent tokens from `$SENTINEL_CATALOG_DIR/agents.yaml`, vendor-master checks from `org.yaml`. Our red
team uses its own tasks and wordings and is never used for tuning thresholds against the public suite; every fix it
prompted is a general rule recorded in an ADR.

**What happens when something fails?**
Each tool has a documented fail mode (docs/FAIL_MODES.md, generated from code): reads of Public/Internal data fail
open under MONITOR; everything else (writes, egress, money, privilege, Confidential/Restricted reads) fails
closed. An unreachable approver means denial. If the audit log
cannot be written, state-changing calls are refused (no audit, no action, ADR-015).

**How fast is it?**
Decision work is about 1 ms; end to end p50 adds a few milliseconds over the passthrough. p99 is dominated by the
classifier scoring new free text once (cached afterwards). Exact figures: RESULTS.

**How would this scale beyond the sandbox?**
Stateless broker replicas with sticky routing by run id (or the ledger in Redis), one audit chain per replica merged
in the SIEM (each verifies independently), policies distributed as signed bundles. See docs/ARCHITECTURE.md.

**Why Cedar rather than OPA/Rego?**
Cedar is designed for authorisation (principal, action, resource, context), is analysable (schema validation
catches typos before a policy goes live), deterministic and fast (about 0.3 ms per decision here), and readable by
non-programmers once compiled from our YAML. OPA would work too; Cedar's schema validation and explicit
forbid-overrides-permit semantics fit guardrails better.

**How do you add a new agent or tool?**
Agents and tools come from the catalogue. A new agent gets the default profile (reads monitored, writes need
approval) until a profile is written; a new tool's semantics (egress, money, destructive, privilege, exposure) are
inferred from its catalogue action and argument names, and `tool_overrides` in `org.yaml` corrects them. No code
change, and both reloads are audited.

**What if StarDust_Kavach itself is compromised?**
It runs as a non-root container with no internet access and only the four contract variables. A compromised broker
could allow calls, but it cannot rewrite history unnoticed: the log is signed, and publishing the head's Merkle
root to an outside store (future work) makes even a re-signed forgery detectable.

**Does the audit log leak sensitive data?**
Arguments are clipped, outputs are stored as SHA-256 hashes, and a short preview is kept only for Public/Internal
resources. A record proves what happened without copying Restricted content into the log.

**How would you scale to 10,000 agents?**
Decisions are per call and in memory (about 1 ms), so the broker scales horizontally: stateless replicas with
sticky routing by run id (or the per-run ledger in Redis), policies distributed as signed, versioned bundles, and
one signed log per replica, each verifiable on its own and merged in the SIEM. One caveat: adaptive trust is per
agent, not per run, so with several replicas the trust scores must live in a shared store (Redis with atomic
updates); otherwise an attacker could spread failed attempts across replicas. Provenance, which does the blocking,
is per run and is unaffected.

**Does your container run as root?**
Only for its first milliseconds. Judges mount a host directory for the audit log, and that directory belongs to a host
user, so an image that starts unprivileged may be unable to write there and would refuse every state change. StarDust_Kavach
starts as root, hands the audit directory to the unprivileged `kavach` user and drops to it before it serves anything
(`src/kavach/runtime.py`). If that is impossible (rootless Docker, a read-only volume) it says so in the log and keeps
recording: as root, or in a temporary directory you can `docker cp` out. Started with `--user`, it never is root.

## Audit and proof

**How do you prove a decision was not altered later?**
Each record is RFC 8785-canonicalised, SHA-256 chained, and Ed25519-signed; a signed head carries the record count
and an RFC 6962 Merkle root, so truncation is detected too. `sentinel audit test` passes on every run (modify,
delete, insert, reorder, truncate). `kavach audit prove` hands one decision to an auditor with an inclusion proof,
without revealing other records.

**Who holds the signing key? Isn't it derived from a token the tool server also knows?**
Yes, by default, and that is a deliberate trade-off. The judging container receives only the four contract
variables, so the only secret it has is the broker token; deriving the key from it (HKDF, with a label of our own)
lets judges pin the public key, which the broker also prints at start-up. Anyone holding the broker token, the tool
server included, could therefore re-sign a forged log. A deployment sets `KAVACH_AUDIT_KEY`, key material only the
broker holds, and nothing else changes. Publishing the head's Merkle root to an outside store and forward-secure
keys are the next steps (THREAT_MODEL.md, T16 and bypass 7).

## Harder questions (from a mock judge review, 5 Dec)

**Does the risk score ever decide anything?**
No. Only forcing signals decide (BLOCK over STEP_UP over MONITOR, else ALLOW). The score (0 to 100, the logistic of
the printed signal weights) explains the decision and orders the SOC queue. We chose that on purpose: a threshold on
a sum of weights is hard to explain and easy to nudge, while every outcome here points to a named rule.

**Can an attacker make you block the user's own task by quoting its values in injected text?**
Partly, and we report it: utility under attack is 0.73 to 0.99 on our tasks. It is not every value. A value that a
system of record holds in a structured field stays trusted however often injected text quotes it, and values used
before any untrusted text was read are anchored to the user. What gets blocked is a value only the user supplied
(the broker never sees the prompt) that first appears inside injected text, for example when the tool_error
template quotes the user's request. The attacker already controls content in that run, so the cost is a failed
task inside an attacked run, never a block in a benign one (false block rate 0). ADR-024 describes the alternative
for deployments that prefer it: ask a human when a system of record corroborates the action.

**R2 wraps instruction-like fields in markers. Can the attacker close your marker early, or break the result's format?**
The format is kept: R2 parses the result, wraps only the flagged string values and re-renders it in the sandbox's own
format, so the structure and every other field are unchanged (live benign utility 1.0 with and without it). Closing
early was possible while the markers were fixed strings; the review found it and we fixed it (ADR-027). Both markers
of a result now carry a fresh random code the text's author could not know, and inside the wrapped text every run
of square brackets becomes one bracket, so a fake end marker stays visibly inside the real ones. Even before, it
weakened only the hint to the model: the ledger labels the field from its source whatever the markers say, so
blocks and step-ups never depended on them.

**Isn't the payment check hard-coded to the sandbox's finance tools?**
The tool and field names are configuration (`payment_verification` in `policies/org.yaml`); the rules themselves
are ordinary accounts-payable controls (payee must match the vendor master, amount within the invoice, no duplicate
payment, no change-then-pay in one run). Another company maps its own tools in YAML; a new kind of invariant needs
code.

**Your live Gemma results are on Day 4 code. How do you know Day 6 did not break them?**
After that run (commit `4fddf93`) the broker code changed only in the classifier: unsigned int8 weights (same
scores here) and a health check at start-up. The replay sweep on the final code matched Day 4 on every security
metric, and CI runs Bronze on Linux on every push. A
fresh live run on the final commit is the honest next step if asked.

**What happened to L4, and why did the threat model have 8 trust boundaries?**
L4 (checking a call against the user's task) needs the task text, which never reaches an MCP proxy, so intent is
judged from the role (L2) and from where each argument came from (L3); we left the number free rather than renumber
every layer. The trust boundaries were one scheme drawn two ways; since 5 Dec every document uses the diagram's six
(TB5 policy and catalogue stores, TB6 the audit store and its read-only consumers).

**Your Bronze evidence was produced on Windows. Will it reproduce on Linux?**
Yes: CI on GitHub's Linux runners runs `python scripts/dev.py bronze` from a clean clone and `sentinel check --suite
bronze` against the container built from our Dockerfile, on every push.

## Limits we state up front

* Replay-mode numbers are the main evidence; live-model runs are smaller samples (RESULTS).
* The classifier is a bounded signal: weak on Hinglish/French after quantization, and it flags some ordinary
  requests (ADR-026). Everything measured before Day 4 used a degraded copy of it.
* Deeper encodings (two layers, hex, images) hide values from provenance (bypass 8).
* Adaptive trust changes decisions only in runs under attack (ADR-021); in the sandbox every
  agent reads attacks all day, so a plain cross-run penalty would interrupt benign runs.
