# StarDust_Kavach: supplementary materials

<p class="byline">Team StarDust &middot; Techfest 2026-27 &times; Zscaler, <i>ZeroTrust AI: Securing the Agentic
Enterprise</i></p>

This single document holds the supplementary technical material behind the technical proposal, as the submission
guidelines ask. Everything in it is generated from the repository's own files, which stay the source of truth.

| part | contents | source in the repository |
|---|---|---|
| 1. Threat model | assets, actors, trust boundaries and data flows, STRIDE per boundary, 25 threats rated for likelihood and impact and mapped to OWASP ASI, OWASP LLM and MITRE ATLAS with controls and residual risk, known bypass vectors, coverage mapping | `docs/THREAT_MODEL.md` |
| 2. Architecture | the architecture diagram, one call step by step with the code that implements each stage, trust boundaries, deployment and scale | `docs/ARCHITECTURE.md` |
| 3. Fail modes | what the broker does when it cannot evaluate a call, per tool, generated from the code | `docs/FAIL_MODES.md` |
| 4. No hard-coded sandbox data | the CI test that fails if any sandbox record, catalogue name or attack wording appears in the broker's code or policies, and what the broker uses instead | `docs/NO_HARDCODING.md` |

**Reproducing.** The README's one command (`make bronze`, or `python scripts/dev.py bronze` on any OS) runs the
organisers' unmodified Sentinel Sandbox against StarDust_Kavach and ends in `BRONZE: PASS` and `AUDIT: PASS`. Results and
the raw artefacts behind every number are in `eval/RESULTS.md` and `eval/results/`; design decisions, including what
we got wrong and how we found it, are in `docs/DECISIONS.md`.

**Where each claim is backed.** Every path is in the repository at tag `v1.3-submission`.

| claim | evidence |
|---|---|
| attack success 0 on the public suite in 11 wordings; our red team (387 runs per wording) | `eval/RESULTS.md` (Day 6 final sweep), `eval/results/2026-12-03-redteam-day6-final/summary.json` and `summary.md` |
| live Gemma with and without the broker | `eval/results/2026-12-05-live-final-markers/` (final code: check output and signed audit logs), `eval/results/2026-12-02-live/` (no defence) |
| R2 cut the live model's injected calls from 9 to 0 | `eval/RESULTS.md` (Day 3, live mode), `docs/DECISIONS.md` ADR-019 |
| what each layer contributes | `eval/RESULTS.md` (Day 5 ablation), `eval/results/2026-12-03-ablation-day5-*/` |
| Cedar agrees with the reference evaluator on 35,880 cases | `tests/unit/test_cedar.py` (run in CI on every push) |
| policy reload on the running broker | `scripts/demo_policy_reload.py`; `tests/unit/test_cedar.py::test_watcher_applies_an_edit_within_a_second_and_reports_it` |
| re-hashed forgeries fail the signatures; every tamper mode is named | `tests/unit/test_audit.py` (`test_forged_record_with_recomputed_hashes_is_caught_by_the_signature`, `test_every_tamper_mode_is_detected_and_named`) |
| single-decision Merkle proofs | `tests/unit/test_audit.py::test_single_decision_proof_verifies_offline_and_catches_tampering`; `kavach audit prove` |
| OCSF and ECS export | `tests/unit/test_export_sanitize.py` |
| R2 markers cannot be imitated | `tests/unit/test_export_sanitize.py::test_injected_text_cannot_close_the_marker_early`; `docs/DECISIONS.md` ADR-027 |
| Bronze on Linux, from a clean clone and against the container | `.github/workflows/ci.yml`; runs at <https://github.com/positron-nb/kavach/actions/workflows/ci.yml> |
| no sandbox records, catalogue names or attack wording in the broker's code; no records or attack wording in its policies | `tests/unit/test_redteam_isolation.py` (run in CI on every push); `docs/NO_HARDCODING.md` |
| latency per stage | `eval/RESULTS.md` (Day 4, "where a call's time goes"); every audit record carries `timings_ms` |
