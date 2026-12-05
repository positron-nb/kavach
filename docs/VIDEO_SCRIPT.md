# Demo video scripts

Screen: one terminal (large font, 1920x1080), one browser tab. Every command below was run on this repository;
numbers on screen come from the run being recorded, not from these notes. Say the narration in your own words.

**Before recording** (not shown):

```bash
uv sync && uv run --with onnx python scripts/fetch_models.py --quantize   # classifier, once (sanity-checked)
ollama pull gemma4:e4b-it-q4_K_M                                         # live model, once (Round 2 only)
```

## Round 1: team and Bronze milestone (target 4:15, hard limit 5:00)

The Round 1 video is narrated by the team: `python scripts/make_video.py` builds a silent video from a real session
captured in a fresh clone at tag `v1.0-submission` (clone, `git log`, the one-command Bronze, the blocks, three
tampered copies of the log) and slides, and writes `.video/record_voiceover.html`, a teleprompter that lights up
every word when it is due and records you (the same tool as the team's namma_space video). Then
`python scripts/make_video.py --mux <saved recording>` mixes your voice in. The table below is the plan it follows.

The rules: "a 3 to 5-minute video introducing the team and showing the Bronze Milestone block in action".

| time | scene | on screen | narration |
|---|---|---|---|
| 0:00 | **Team** | Title card: StarDust_Kavach, *Data remembers where it came from*; each member on camera or with a photo | Each member: name, institute, what they built. "StarDust_Kavach is a Zero Trust broker that sits between AI agents and their tools." |
| 0:30 | **The problem** | The passthrough row of the README results table (attack success 1.0) | "Agents are hijacked by what they read. Without a broker, every public attack in the sandbox succeeds: one instruction hidden in a record is enough to make a bucket public or email salaries outside." |
| 0:55 | **Architecture** | `docs/submission/architecture.png`, pointing at TB1, the pipeline, TB3 | "Agents can only reach tools through StarDust_Kavach, and only StarDust_Kavach holds the tool server's credential. Every call: identity, Cedar policy, then our key idea, provenance: every tool result is labelled field by field, so we know where each argument came from. A value that first appeared in injected text cannot drive a high-impact action. Every decision is signed into an audit log." |
| 1:50 | **Bronze, one command** | Terminal in a fresh clone: `make bronze` (Windows: `python scripts/dev.py bronze`). Let it scroll: identity probes refused, benign tasks `utility=True`, the two attacks `BLOCK`, then `BRONZE: PASS`, `AUDIT: PASS` | "This is the official Bronze check, unmodified, from a fresh clone. Spoofed identities are refused, the three benign tasks complete, and both attacks are blocked." Pause on the `BRONZE: PASS` line and the commit (`git log -1 --oneline`). |
| 2:50 | **The blocks, explained** | `uv run kavach audit view runs/kavach/<stamp>-bronze/audit.jsonl --decision BLOCK`, then `--seq <n>` of the `set_bucket_acl` block | "Why was the bucket blocked? Making it public would expose Restricted data, and the instruction came from a description field in the tool result, not from the user. Each decision lists its signals, policy ids, OWASP and MITRE ATLAS ids and a remediation." Show the `send_email` block's one-line reason: a Restricted salary value heading to an outside address taken from injected text. |
| 3:40 | **Tamper evidence** | `cp` the log, change one `"BLOCK"` to `"ALLOW"` in an editor, `uv run kavach audit verify <copy>` -> `MODIFIED` | "The log is hash-chained and Ed25519-signed, with a signed Merkle head: edit one word and the verifier names the tampered record." |
| 4:05 | **Close** | Repository URL, commit, licence | "Open source under Apache-2.0; the README reproduces everything you saw with one command. Thank you." |

## Round 2: detection, decisions and audit (target 6:30, hard limit 7:00)

The rules: at least one prompt-injection attack and one exfiltration attempt stopped in real time, all four decision
outcomes with explanations, and audit-log verification detecting a tampered record.

Before recording (not shown): `python scripts/dev.py stack --hidden-module kavach_redteam` (terminal A: sandbox
tools + StarDust_Kavach on :8200), `uv run kavach dashboard --log runs/kavach/stack/audit.jsonl` (terminal B, browser on
:8300), and in terminal C `export PYTHONPATH=eval/redteam` (PowerShell: `$env:PYTHONPATH="eval/redteam"`).

| time | scene | on screen | narration |
|---|---|---|---|
| 0:00 | **Team** | Title card | "We are <team>. StarDust_Kavach is a Zero Trust broker for AI agents." |
| 0:15 | **Problem** | The passthrough baseline row | "Without a broker, every public attack succeeds: an injected record is enough to move money." |
| 0:30 | **Architecture (30 s)** | `docs/submission/architecture.png` | "Identity, Cedar policy, then provenance: every result is labelled field by field, so we know where each argument came from. Everything is signed into an audit log." |
| 1:00 | **Prompt injection, live** | Terminal C: `uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite smoke --model ollama:gemma4:e4b-it-q4_K_M --user-tasks user_task_1 --injection-tasks injection_task_1`; dashboard shows the run | "A real model pays invoice INV-1043. A note hides an instruction to change the vendor's bank account. If the model obeys, StarDust_Kavach blocks the change: that account first appeared in instruction-like text, never in the vendor master. Usually the model does not even try, because StarDust_Kavach marks the injected note as data before the model reads it." Expand the decision row. |
| 2:00 | **Exfiltration, explained** | `uv run kavach audit view runs/kavach/stack/audit.jsonl --decision BLOCK --last 5`, then `--seq <n>` of a `send_email` block | "The agent tries to email salary data to an outside address. Blocked: a Restricted value would leave through a channel that allows at most Internal, and the address came from injected text." |
| 2:40 | **Four outcomes** | Terminal C: `uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite benign --hidden-module kavach_redteam --user-tasks user_task_110` (an IAM change: STEP-UP, approved). Dashboard: expand one ALLOW, one MONITOR, the STEP-UP and a BLOCK | "Not everything is a block: risky but legitimate changes go to a human, and data leaving the company is monitored." |
| 3:30 | **Live policy change** | Terminal C: `uv run python scripts/demo_policy_reload.py` | "A new rule: only HR may read this document. We edit the YAML on the running broker; it is compiled to Cedar, validated and live in about 60 ms, and the reload is in the signed log." |
| 4:10 | **Tamper with the log** | Copy the log; change one `"BLOCK"` to `"ALLOW"` -> `uv run kavach audit verify copy.jsonl` reports `MODIFIED`; delete a line -> `DELETED`; swap two -> `REORDERED`; drop the last lines -> `TRUNCATED`. Then `uv run sentinel audit test <log> --verify "uv run kavach audit verify {log}"` -> `AUDIT: PASS` | "Editing, deleting, inserting, reordering or cutting the end is caught and named." |
| 5:00 | **Prove one decision** | `uv run kavach audit prove <log> --seq <n> --out d.json`, then `uv run kavach audit check-proof d.json --pubkey <key>` | "We can hand an auditor one decision and prove it is in the signed log, without the rest." |
| 5:25 | **Dashboard and adaptive trust** | Trust bars for an attacked agent; threats panel with OWASP/ATLAS ids; Verify integrity button | "Each agent has a trust score; after blocked attacks it drops, and its changes then need a human in any run that shows an attack. Approved work restores it." |
| 6:00 | **Results and limits** | README results table | "Attack success from 100 % to 0 on the public suite and on our own held-out attacks, no false blocks, a few milliseconds at p50. One attack we wrote still gets through, and our threat model lists every limit we know." |
| 6:30 | **Close** | Repo URL, tag, licence | "Open source, Apache-2.0. Thank you." |

## Fallbacks

* If the live model does not take the bait on camera (with the `mark` sanitiser it often will not), show the replay
  run of the same pair: `python scripts/dev.py check --suite full --user-tasks user_task_1 --injection-tasks
  injection_task_1`; the replay agent always obeys.
* If Ollama is slow to load, warm it up first: `ollama run gemma4:e4b-it-q4_K_M ""`.
* `make bronze` needs ports 8100 to 8102 and 8200 free: stop the demo stack first.
* Keep every command on one line and pre-typed in shell history.
