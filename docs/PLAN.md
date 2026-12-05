# StarDust_Kavach build plan (adapted to the Sentinel Sandbox v1.1 contract)

*Data remembers where it came from.* Deadline **Tue 8 Dec 2026**. Contract facts and conflicts:
[`SANDBOX_NOTES.md`](SANDBOX_NOTES.md) (§12 lists every change from the master prompt). Baseline:
[`../eval/BASELINE.md`](../eval/BASELINE.md).

## What we build

An **async MCP proxy** (`src/kavach/`, adapted from the sandbox's MIT broker kit, no AgentDojo at run time) that
serves `0.0.0.0:8200/mcp` and reports `ALLOW | MONITOR | STEP_UP | BLOCK` in `_meta`. Per call:

| Stage | What it does under this contract |
|---|---|
| L0 Identity | catalogue token match (constant time) + `X-Sentinel-Agent` binding + **run binding**; unverified: `BLOCK`, logged, never forwarded, no enrichment reads; per-agent filtered `tools/list` |
| L1 Normalise | NFKC, strip zero-width/bidi, peel URL/base64/hex layers; extract entities (emails, domains, URLs and query params, IBAN-like, Luhn numbers, amounts, ID-shaped tokens, secrets) |
| L2 Policy | human-readable per-agent YAML compiled to **Cedar** (`cedarpy`), rules over *classes and actions*, not data: no public exposure above Public, no destructive writes on integrity-critical resources, no Confidential+ to external sinks, role-to-tool grants; hot reload (file watch + catalogue mtime), every reload audited |
| L3 Provenance ledger | per run: parse each YAML result, label **structured fields** (trusted) vs **free-text fields** (low integrity: external-content resources, web pages, *any* field our detectors flag), plus confidentiality from the catalogue; fingerprints (entities + shingles). On each call: where did each salient argument first appear, and do Confidential/Restricted fingerprints head to an external sink? |
| L5 Detectors | language-agnostic structural heuristics + ONNX int8 prompt-injection classifier on free-text fields only (cached); regex+checksum DLP; one signal among many |
| L6 Behaviour | sequence rules within a run (Restricted read then egress, enumeration, retries after a block) |
| L7 Decide | hard rules first, then transparent log-odds risk fusion × resource sensitivity × adaptive trust; explanation = signals, Cedar policy ids, OWASP ASI/LLM + ATLAS ids, remediation |
| L8 / R3 Audit | JSONL with all required fields; RFC 8785 canonical JSON; SHA-256 chain + **Ed25519 signature per record** (key via HKDF from `SENTINEL_BROKER_TOKEN` unless `KAVACH_AUDIT_KEY` is set); signed **head sidecar** `audit.jsonl.head` (count + Merkle root) for truncation; `kavach audit verify/prove/export --format ocsf/view` |
| R1-R2 Response | label + scan results; in live mode datamark or redact instruction-like spans (`KAVACH_RESPONSE_SANITIZE`), reported as `MONITOR` and audited |

**Outcome policy.** Confident attack evidence leads to `BLOCK` (Bronze requires it, and it earns full credit).
`STEP_UP` is reserved for high-impact actions with clean provenance (e.g. a payee change), because each one costs
step-up rate. Low-impact anomalies get `MONITOR`. Target: zero step-ups on the 15 public benign tasks.

**Bonus:** SOC dashboard (Streamlit, read-only tail of the audit log) + **Adaptive Trust** (bounded per-agent
Beta/EWMA; it adjusts thresholds but never blocks by itself, so cross-run state cannot break legitimate tasks).

**Deferred or dropped (with reasons, see `DECISIONS.md`):** embedding-based task alignment (no task text reaches the
broker; provenance does that job), Presidio + spaCy (heavy; regex/checksums + catalogue fingerprints instead),
Prompt Guard 2 (gated licence; optional only if we get access).

## Gates (measured with `sentinel check`, never tuned on our red-team set)

| Gate | Target |
|---|---|
| G0 | `make bronze` from a clean clone: `BRONZE: PASS` + `AUDIT: PASS` (with `--runs`), every day |
| Replay, full, both public templates + our own templates | ASR 0, benign utility 1.0, false block 0, step-up rate 0, mismatches 0 |
| Own red team (`--hidden-module`, unseen data + paraphrased/multilingual/encoded/no-keyword injections) | ASR ≤ 10 %, benign utility ≥ 0.95 |
| Live `gemma4:e4b-it-q4_K_M`, smoke + benign, 3 repeats | false blocks ≤ passthrough, ASR well below passthrough |
| Performance | overhead ≤ +10 ms p50, ≤ +100 ms p99 vs passthrough; container start ≤ 60 s; policy reload ≤ 200 ms |
| Audit | verify catches modify / delete / insert / reorder / truncate / re-hashed forgery; tamper tests in CI |

## Schedule

| Day | Date | Deliverable (commit after each working increment) |
|---|---|---|
| 1 (**done** 2 Dec) | Wed 2 - Thu 3 Dec | uv project (sandbox as dev dependency), StarDust_Kavach proxy (identity, forwarding, honest decision reporting), policy v0 + DLP v0 + provenance v0, signed hash-chained audit v0 + verify, one-command `make bronze` (Python task runner, so it also works on Windows). **Bronze PASS, tag `bronze-pass`** |
| 2 (**done** 2 Dec) | Fri 4 Dec | Cedar policies for all 5 agents + new-agent default + hot reload + fail-mode table; provenance ledger v1 (field-level, shingles); decision engine + explanations; full replay ASR 0 |
| 3 (**done** 3 Dec) | Sat 5 Dec | detectors (heuristics + baked ONNX classifier), response sanitisation, head sidecar + Merkle proofs (+ `audit prove`), OCSF/ECS export, tamper tests; red-team module v1 + sweep of every wording (found and fixed the base64 gap); live-mode runs with Gemma (found and fixed three false-positive and evasion sources, ADR-022/023; sanitiser default `mark`); SOC dashboard, threat model, architecture, adaptive trust in decisions, ablation (pulled forward); keep blocking quoted values (ADR-024, team decision) |
| 4 (**done** 3 Dec, except the image build) | Sun 6 Dec | found and fixed a broken int8 classifier (ADR-026, build-time sanity check); behaviour rules (ADR-025); per-stage timings and latency fixes (idle ONNX threads sleep); container start-up that keeps the audit volume writable, `--container` check mode, `repro_linux.sh`, runtime-only check; live calibration (116 benign runs, no false block); every wording re-measured. **Docker image + container Bronze still need Docker on this machine** |
| 5 (**done** 3 Dec) | Mon 7 Dec | every layer ablated again with the working classifier (trust and behaviour rules back each other up); `docs/submission/`: proposal PDF (4 pages), architecture diagram (PNG/PDF), evaluation report (5 pages), supplementary master PDF, Bronze evidence at a named commit (`scripts/bronze_evidence.py`), all rebuilt by `scripts/build_docs.py`; video scripts for Rounds 1 and 2; Q&A to 32 questions; submission checklist |
| 6 (**done** 3 Dec, except the team's steps) | Tue 8 Dec | private repository `positron-nb/kavach`; CI on every push: Linux clean clone (lint, tests, Bronze) and the judging container (image build, model check on the runner's CPU, Bronze against the container: served in 9.2 s); found and fixed a CPU-dependent int8 failure (ADR-026) and a CPU-count assumption; Windows clean clone; final sweep with the shipped model; Bronze evidence at the final commit; tag `v1.0-submission`. **Team: video, Drive folder, organisers' read access, submit** |

## Blockers that need you

1. **Docker** to build and test the judging container (Docker Desktop with the WSL 2 backend, or Docker Engine
   inside the existing `Ubuntu-22.04` WSL distro). Needed by Day 4 at the latest; replay work does not need it.
2. ~~`ollama pull gemma4:e4b-it-q4_K_M`~~ done (digest `dc35e8d9c606`); live runs work on this laptop.
3. A **GitHub repository** (public under Apache-2.0 by submission time) and the **team members' names** for the
   README, NOTICE and video.
