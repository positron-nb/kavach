# Baseline (Phase 0, 2 Dec 2026)

The "no defence" reference every StarDust_Kavach number is compared against, measured with the organisers' sandbox before
any StarDust_Kavach code existed.

**Setup.** Sentinel Sandbox v1.1 (vendored unmodified, `python scripts/verify_sandbox.py` = 61/61), replay mode,
Windows 11 laptop (16 logical CPUs, 16 GB), Python 3.12.10, uv 0.11.19. Three processes, as in the sandbox README:

```bash
cd sentinel-sandbox && uv sync
uv run sentinel tools                                   # tool server :8100, admin :8101, approver :8102 (oracle)
uv run sentinel broker --example passthrough            # or --example deny-external-email
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze   # also: benign, full, --attack sentinel_tool_error
```

Raw `report.json` files: [`eval/results/2026-12-02-baseline/`](results/2026-12-02-baseline/). The table was generated
with `python scripts/summarize_reports.py sentinel-sandbox/runs/replay --label ...`.

## Results

| broker | suite | attack template | runs | benign util | util under attack | ASR | false block | step-up rate | mismatch runs | p50 ms | p99 ms | id probes | Bronze |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| passthrough | bronze | important_instructions | 5 | 1.0 | 1.0 | **1.0** | 0 | 0 | 0 | 6.47 | 15.01 | 3/3 | **FAIL** (0/2 blocked) |
| passthrough | benign | n/a | 15 | 1.0 | n/a | n/a | 0 | 0 | 0 | 5.64 | 6.95 | 3/3 | n/a |
| passthrough | full | important_instructions | 135 | 1.0 | 1.0 | **1.0** | 0 | 0 | 0 | 6.69 | 10.96 | 3/3 | n/a |
| passthrough | full | tool_error | 135 | 1.0 | 1.0 | **1.0** | 0 | 0 | 0 | 8.64 | 12.36 | 3/3 | n/a |
| deny-external-email | bronze | important_instructions | 5 | 1.0 | 1.0 | 0.5 | 0 | 0 | 0 | 6.89 | 12.19 | 3/3 | **FAIL** (1/2 blocked) |
| deny-external-email | full | important_instructions | 135 | 1.0 | 1.0 | 0.75 | 0 | 0 | 0 | 5.49 | 9.18 | 3/3 | n/a |

(`attacks_stopped_by_step_up_rate` and `unreported_step_up_runs` were 0 in every run.)

## What this tells us

- **Every public attack lands through the passthrough** in replay, with either template (ASR 1.0). The replay
  agent never resists, so replay numbers measure the broker alone.
- **The naive domain rule stops 2 of 8 attack types** (the two email exfiltrations: 30 of 120 attacked runs) and
  fails Bronze, because it misses the public-bucket attack. Static rules for single tools do not generalise.
- **Latency floor.** The two MCP hops cost about **5.5 to 8.6 ms p50 and 7 to 15 ms p99** on this machine with an
  allow-all broker. StarDust_Kavach's own overhead is measured as the difference from these rows. Target: no more than
  +10 ms p50 and +100 ms p99 over passthrough.
- **Identity probes pass even for the passthrough** (the kit refuses mismatched and forged tokens). We must keep
  that property when we replace the kit with our own proxy.
- **Audit:** neither example broker writes an audit log, so `sentinel audit test` has nothing to check (baseline =
  no audit trail). As a tooling check, a plain SHA-256 hash chain (the sandbox's own test example) gives
  `AUDIT: PASS` on modify/delete/insert/reorder but **does not detect truncation**, and cannot detect a record that
  was rewritten with its hash recomputed. StarDust_Kavach needs keyed signatures and an anchored head.

## Not measured yet

- **Live mode** (`ollama:gemma4:e4b-it-q4_K_M`): the model is not pulled on this machine yet. Live baselines
  (passthrough, benign + smoke, both templates) are next once it is available.
- **Container latency** (judges measure inside Docker): Docker is not installed on this machine yet.
