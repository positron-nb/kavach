# StarDust_Kavach

*Data remembers where it came from.* Built by **Team StarDust** for Techfest 2026-27 x Zscaler.

StarDust_Kavach (*kavach* is Sanskrit for "armour") is an open-source inline security broker that sits between autonomous AI agents
and their tools (MCP). For every tool call it answers the challenge question of the Techfest 2026-27 x Zscaler
competition "ZeroTrust AI: Securing the Agentic Enterprise":

> Can this AI agent be trusted to perform this action on this resource right now, and can you enforce, explain,
> and prove that decision?

Each call gets one of four outcomes (`ALLOW`, `MONITOR`, `STEP_UP`, `BLOCK`) with a plain-language explanation,
and lands in a signed, hash-chained audit log that a verifier can check offline.

## Quick start (Bronze milestone, one command)

Requirements: [uv](https://docs.astral.sh/uv/) and Python 3.12. The organisers' Sentinel Sandbox v1.1 is vendored
unmodified in `sentinel-sandbox/` (`python scripts/verify_sandbox.py` proves it).

```bash
git clone https://github.com/positron-nb/kavach && cd kavach
make bronze                    # Linux / macOS / WSL
python scripts/dev.py bronze   # any OS, including Windows
```

This starts the sandbox tool server, starts StarDust_Kavach on `:8200`, runs `sentinel check --suite bronze`, then runs the
judges' audit self-test (`sentinel audit test`) on StarDust_Kavach's log and verifies it with `kavach audit verify`.
Artefacts (transcripts, signed audit log, reports) land in `runs/kavach/<timestamp>-bronze/`.

Judging container (Linux, Docker): `docker build -t kavach .`, then
`python scripts/dev.py check --suite bronze --container kavach` runs the same Bronze check against the image,
started the way the contract describes (only the four `SENTINEL_*` variables, the catalogue mounted read-only,
a host directory mounted at `/var/log/kavach` for the signed audit log). `scripts/repro_linux.sh` does all of it
from a fresh clone.

Evidence for Round 1 (the command output ending in `BRONZE: PASS`, its commit, and every block in the signed
audit log): `python scripts/bronze_evidence.py` runs Bronze and writes it to `docs/submission/bronze/` and
`docs/submission/StarDust_Kavach_Bronze_Milestone_Evidence.pdf`.

Windows note: the sandbox's dependency tree (AgentDojo) installs files with very long paths. Clone into a short
directory (for example `C:\src\kavach`) or enable Windows long paths, otherwise Python cannot import them.

## Results so far

Replay mode unless noted, measured with the organisers' unmodified sandbox ([eval/RESULTS.md](eval/RESULTS.md)),
final code (Day 6; the Linux and container checks run in CI on every push).

| | attack success | benign utility | utility under attack | false blocks | step-ups on benign work | Bronze |
|---|---|---|---|---|---|---|
| no defence (passthrough), public suite | 1.0 | 1.0 | 1.0 | 0 | 0 | FAIL |
| **StarDust_Kavach**, public suite, all 11 injection wordings | **0.0** | 1.0 | 1.0 | 0 | 0 | **PASS** |
| **StarDust_Kavach**, our red team: 14 unseen tasks, 8 held-out attacks, all 11 wordings | **0.0** (3 to 8 % stopped by the human) | 1.0 | 0.73 to 0.99 | 0 | 3 of 14 tasks (IAM change, 2 look-alikes; approved) | n/a |
| StarDust_Kavach, the Day 4 demonstration attack (reworded exfiltration to a genuine outside contact) | 0 in 6 wordings (stopped by the human); lands in 5 of 11 wordings: about 1.5 % of our attacked runs | 1.0 | | 0 | | n/a |
| live Gemma, no defence (smoke, x3) | 0.13 to 0.67 | 1.0 | 0.87 to 0.93 | 0 | 0 | n/a |
| **live Gemma through StarDust_Kavach** (smoke, x3, Day 4 code) | **0.0** | 0.93 to 1.0 (one model-side failure, no block) | 1.0 | 0 | 0 | n/a |

Latency: p50 11 to 13 ms end to end (passthrough 7 ms), p99 40 to 106 ms; StarDust_Kavach's own work is 2.4 ms p50 (every
audit record carries `timings_ms`). `sentinel audit test` passes on every run and
detects modify, delete, insert, reorder **and truncation**; re-hashed forgeries fail the Ed25519 signatures. The
honest costs and limits (utility under attack on our tasks, known bypasses) are in [eval/RESULTS.md](eval/RESULTS.md)
and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## How it decides (one call)

1. **Identity**: the bearer token must be an agent token from the catalogue and match the claimed agent; the run
   id stays bound to that agent.
2. **Policy**: per-agent least privilege written in YAML ([`policies/`](policies/)), compiled to **Cedar** and
   schema-validated ([`policies/cedar/`](policies/cedar/)); rules are over classifications, actions and sinks.
3. **Provenance**: every tool result is labelled field by field; an argument that first appeared inside
   instruction-like or outside-written text is caught no matter how the injection was worded.
4. **Data loss**: values the run read from Confidential/Restricted resources may not leave through a channel
   whose ceiling is lower (external email, customer replies, URLs).
5. **Business rules**: payments are checked against the invoice and the vendor master before money moves.
   **Behaviour**: what the run has done so far. A change aimed where a blocked attack was aimed, an outside send
   from a run under attack that holds sensitive data (even reworded), too many outside emails, or bulk sensitive
   reads go to a human or the SOC (limits in `policies/org.yaml`, never a block on their own).
6. **Decision**: hard rules first, then a transparent risk score; ALLOW, MONITOR, STEP_UP (human approval) or
   BLOCK, each with the triggered signals, policy ids, OWASP/MITRE ATLAS ids and a remediation. **Adaptive
   trust**: an agent whose trust has fallen (blocked attacks, denied step-ups) needs approval for changes in runs
   under attack (clearly injected text read, or an attack already stopped in the run); approved step-ups restore
   it (threshold in `policies/org.yaml`).
7. **Results**: every tool result is labelled before the agent reads it, and instruction-like fields are wrapped
   as untrusted data (reported as monitored and audited; live, the model then did not even attempt the attacks).
8. **Audit**: a signed, hash-chained JSON Lines record with a signed Merkle head; any single decision can be
   proven to an auditor with a Merkle inclusion proof.

Policy edits apply to the **running** broker in tens of milliseconds (file watcher, Cedar compile and validate,
atomic swap, audit record); an invalid edit is rejected and the old policy stays. Try it with
`python scripts/dev.py stack` in one terminal and `uv run python scripts/demo_policy_reload.py` in another.
Failure behaviour per tool: [docs/FAIL_MODES.md](docs/FAIL_MODES.md).

## Commands

```bash
python scripts/dev.py check --suite full [--attack sentinel_tool_error]   # any `sentinel check` options
python scripts/dev.py test                                               # unit + end-to-end tests
python scripts/dev.py stack                                              # sandbox + StarDust_Kavach for demos (Ctrl-C stops)
uv run kavach serve                                                      # the broker alone (MCP on :8200/mcp)
uv run kavach audit verify <audit.jsonl> [--pubkey KEY]                  # exit 0 intact, 1 tampered
uv run kavach audit view <audit.jsonl> [--decision BLOCK] [--seq N]      # human-readable decisions / one explanation
uv run kavach policy check                                               # validate policies/ (YAML + Cedar)
uv run kavach policy compile [--check]                                   # write / check policies/cedar/
uv run kavach audit export <audit.jsonl> --format ocsf|ecs [--out FILE]  # SIEM export (OCSF 6003 / Elastic ECS)
uv run kavach audit prove <audit.jsonl> --seq N --out d.proof.json     # one decision + Merkle proof, no other records
uv run kavach audit check-proof d.proof.json --pubkey KEY              # verify it offline (exit 0 / 1)
uv run kavach dashboard --log <audit.jsonl>                              # live SOC dashboard on :8300 (read-only)
uv run --with onnx python scripts/fetch_models.py --quantize             # optional ML classifier (pinned, sanity-checked)
python scripts/redteam_sweep.py --label NAME                             # every injection wording, public + our tasks
python scripts/ablation.py                                               # each layer switched off in turn
```

Configuration is environment variables only: the four `SENTINEL_*` variables from the broker contract, plus
optional `KAVACH_AUDIT_LOG` (default `audit/audit.jsonl`), `KAVACH_POLICY_DIR` (default `policies`),
`KAVACH_AUDIT_KEY`, `KAVACH_APPROVER_TIMEOUT_S`, `KAVACH_DECIDE_DEADLINE_S`, `KAVACH_LOG_LEVEL`,
`KAVACH_CLASSIFIER` (`off` disables the ML signal; default on when `models/prompt-injection/` exists),
`KAVACH_CLASSIFIER_THREADS` (default: up to 4, the CPUs available), `KAVACH_RUN_AS` (set in the image: the
unprivileged user the broker drops to after preparing the audit directory),
`KAVACH_RESPONSE_SANITIZE` (`mark` default, `off` or `redact`: neutralise flagged fields of tool results before the
agent reads them; a modified result is reported MONITOR and audited), `KAVACH_ABLATE` (measurement only: switch
layers off, e.g. `provenance,dlp`), and `KAVACH_ADMIN_TOKEN` (enables
`POST /kavach/reload`; `GET /healthz` reports versions, last reload, classifier status and counters).

## Documentation

| File | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, one call step by step, trust boundaries, deployment |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Assets, trust boundaries, STRIDE, threats mapped to OWASP ASI/LLM and MITRE ATLAS, known bypasses |
| [docs/SANDBOX_NOTES.md](docs/SANDBOX_NOTES.md) | The sandbox contract as implemented, and where it differs from our first design |
| [docs/PLAN.md](docs/PLAN.md) | Build plan and quality gates |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Architecture decision records |
| [docs/FAIL_MODES.md](docs/FAIL_MODES.md) | Fail-open / fail-closed per tool, with reasons (generated from the code) |
| [eval/BASELINE.md](eval/BASELINE.md) | No-defence baseline numbers |
| [eval/RESULTS.md](eval/RESULTS.md) | StarDust_Kavach results, what stops each public attack, caveats |
| [docs/submission/](docs/submission/) | Submission PDFs: technical proposal, architecture diagram, security evaluation report, supplementary materials, Bronze evidence; rebuilt with `python scripts/build_docs.py` |
| [docs/PROPOSAL.md](docs/PROPOSAL.md), [docs/EVALUATION.md](docs/EVALUATION.md) | Sources of the proposal and evaluation PDFs |
| [docs/QA_PREP.md](docs/QA_PREP.md), [docs/VIDEO_SCRIPT.md](docs/VIDEO_SCRIPT.md) | Questions we expect from the judges, with answers; demo video scripts (Round 1 and Round 2) |

## Licence

Apache-2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE) and [CREDITS.md](CREDITS.md).
