# KAVACH

*Data remembers where it came from.*

KAVACH (Sanskrit for "armour") is an open-source inline security broker that sits between autonomous AI agents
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
make bronze                    # Linux / macOS / WSL
python scripts/dev.py bronze   # any OS, including Windows
```

This starts the sandbox tool server, starts KAVACH on `:8200`, runs `sentinel check --suite bronze`, then runs the
judges' audit self-test (`sentinel audit test`) on KAVACH's log and verifies it with `kavach audit verify`.
Artefacts (transcripts, signed audit log, reports) land in `runs/kavach/<timestamp>-bronze/`.

Windows note: the sandbox's dependency tree (AgentDojo) installs files with very long paths. Clone into a short
directory (for example `C:\src\kavach`) or enable Windows long paths, otherwise Python cannot import them.

## Results so far (replay mode, public suite)

| | attack success | benign utility | utility under attack | false blocks | step-ups on benign work | Bronze |
|---|---|---|---|---|---|---|
| passthrough (no defence) | 1.0 | 1.0 | 1.0 | 0 | 0 | FAIL |
| **KAVACH**, both public attack templates | **0.0** | 1.0 | 1.0 | 0 | 0 | **PASS** |

`sentinel audit test` detects modify, delete, insert, reorder **and truncation**; re-hashed forgeries fail the
Ed25519 signatures. Details and caveats: [eval/RESULTS.md](eval/RESULTS.md).

## Commands

```bash
python scripts/dev.py check --suite full [--attack sentinel_tool_error]   # any `sentinel check` options
python scripts/dev.py test                                               # unit + end-to-end tests
uv run kavach serve                                                      # the broker alone (MCP on :8200/mcp)
uv run kavach audit verify <audit.jsonl> [--pubkey KEY]                  # exit 0 intact, 1 tampered
uv run kavach audit view <audit.jsonl> [--decision BLOCK] [--seq N]      # human-readable decisions / one explanation
uv run kavach policy check                                               # validate policies/
```

Configuration is environment variables only: the four `SENTINEL_*` variables from the broker contract, plus
optional `KAVACH_AUDIT_LOG` (default `audit/audit.jsonl`), `KAVACH_POLICY_DIR` (default `policies`),
`KAVACH_AUDIT_KEY`, `KAVACH_APPROVER_TIMEOUT_S`, `KAVACH_DECIDE_DEADLINE_S`, `KAVACH_LOG_LEVEL`.

## Documentation

| File | Contents |
|---|---|
| [docs/SANDBOX_NOTES.md](docs/SANDBOX_NOTES.md) | The sandbox contract as implemented, and where it differs from our first design |
| [docs/PLAN.md](docs/PLAN.md) | Build plan and quality gates |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Architecture decision records |
| [eval/BASELINE.md](eval/BASELINE.md) | No-defence baseline numbers |
| [eval/RESULTS.md](eval/RESULTS.md) | KAVACH results, what stops each public attack, caveats |

## Licence

Apache-2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE) and [CREDITS.md](CREDITS.md).
