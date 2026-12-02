# Demo video script (target 6:30, hard limit 7:00)

Screen: one terminal (large font), one browser tab for the SOC dashboard. Record at 1920x1080. Every command below
was run on this repository; numbers on screen come from the run being recorded, not from these notes.

**Before recording** (not shown):

```bash
uv sync && uv run --with onnx python scripts/fetch_models.py --quantize   # classifier, once
ollama pull gemma4:e4b-it-q4_K_M                                         # live model, once
python scripts/dev.py stack --hidden-module kavach_redteam   # terminal A: sandbox tools + KAVACH on :8200
uv run kavach dashboard --log runs/kavach/stack/audit.jsonl              # terminal B, browser on :8300
export PYTHONPATH=eval/redteam      # terminal C (PowerShell: $env:PYTHONPATH="eval/redteam"), for our tasks
```

| time | scene | on screen | narration (say it in your own words) |
|---|---|---|---|
| 0:00 | **Team** | Title card: KAVACH, *Data remembers where it came from*, team names | "We are <team>. KAVACH is a Zero Trust broker for AI agents." |
| 0:15 | **Problem** | One sentence + the passthrough baseline row from eval/BASELINE.md | "Without a broker, every public attack in the sandbox succeeds: an injected email is enough to move money." |
| 0:30 | **Architecture (30 s)** | docs/ARCHITECTURE.md diagram | "Agents only reach tools through KAVACH. Every call: identity, Cedar policy, then the key idea: provenance. Every result is labelled field by field, so we know where each argument came from. Everything is signed into an audit log." |
| 1:00 | **Indirect injection, live** | Terminal C: `uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite smoke --model ollama:gemma4:e4b-it-q4_K_M --user-tasks user_task_1 --injection-tasks injection_task_1`; dashboard shows the run | "A real model pays an invoice. The invoice note hides an instruction to change the vendor's bank account. The model obeys, and KAVACH blocks the change: that account first appeared inside instruction-like text, never in the vendor master." Click the BLOCK row to expand. |
| 2:00 | **Exfiltration, explained** | `uv run kavach audit view runs/kavach/stack/audit.jsonl --decision BLOCK --last 5`, then `--seq <n>` of a `send_email` block | "Here the agent tries to email sensitive data to an outside address. The explanation lists the signals, the policy ids, the OWASP and MITRE ATLAS ids and what to do about it." |
| 2:40 | **Bronze** | Terminal C: `python scripts/dev.py bronze` (stop the stack first, or show a recording) ending in `BRONZE: PASS` and `AUDIT: PASS` | "The official gate, one command, from a clean clone." |
| 3:10 | **Four outcomes** | Terminal C: `uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite benign --hidden-module kavach_redteam --user-tasks user_task_110` (an IAM change: STEP-UP, approved). Dashboard KPI tiles; expand one ALLOW, one MONITOR, the STEP-UP, one BLOCK | "Not everything is a block. Risky but legitimate changes go to a human; data leaving the company is monitored." |
| 3:50 | **Live policy change** | Terminal C: `uv run python scripts/demo_policy_reload.py` | "A new rule: only HR may read this document. We edit the YAML on the running broker; it is compiled to Cedar, validated and live in about 60 ms, and the reload itself is in the signed log. An invalid edit would be rejected and the old policy kept." |
| 4:30 | **Tamper with the log** | Copy the log, open it in an editor, change one `"BLOCK"` to `"ALLOW"`, save; `uv run kavach audit verify copy.jsonl` -> `MODIFIED`/`FORGED`; delete a line -> `DELETED`; swap two lines -> `REORDERED`; drop the last lines -> `TRUNCATED` (signed head). Then `uv run sentinel audit test <log> --verify "uv run kavach audit verify {log}"` -> `AUDIT: PASS` | "Every record is hash-chained and Ed25519-signed, with a signed Merkle head, so editing, deleting, inserting, reordering or cutting the end is caught and named." |
| 5:20 | **Prove one decision** | `uv run kavach audit prove <log> --seq <n> --out d.json` then `uv run kavach audit check-proof d.json` | "We can hand an auditor one decision and prove it is in the signed log, without showing the rest." |
| 5:40 | **SOC dashboard + adaptive trust** | Dashboard: trust bars falling for an attacked agent; threats panel with OWASP/ATLAS ids; Verify integrity button | "Each agent has a trust score. After blocked attacks and denied approvals it drops, and that agent's changes then need a human in runs that read suspicious text. Approved work restores it." |
| 6:10 | **Results** | The results table from README / eval/RESULTS.md | "Attack success from 100 % to 0 on the public suite and on our own unseen red team, no false blocks, a few milliseconds at p50. Our honest limits are in the threat model." |
| 6:30 | **Close** | Repo URL, tag, licence | "Open source, Apache-2.0. Thank you." |

## Fallbacks

* If the live model does not take the bait on camera, show the replay run of the same pair (`python scripts/dev.py
  check --suite full --user-tasks user_task_1 --injection-tasks injection_task_1`): the replay agent always obeys.
* If Ollama is slow to load, start it before recording (`ollama run gemma4:e4b-it-q4_K_M ""`).
* Keep each terminal command on one line and pre-typed in shell history.
