# StarDust_Kavach: supplementary materials

<p class="byline">Team StarDust &middot; Techfest 2026-27 &times; Zscaler, <i>ZeroTrust AI: Securing the Agentic
Enterprise</i></p>

This single document holds the supplementary technical material behind the technical proposal, as the submission
guidelines ask. Everything in it is generated from the repository's own files, which stay the source of truth.

| part | contents | source in the repository |
|---|---|---|
| 1. Threat model | assets, actors, trust boundaries and data flows, STRIDE per boundary, 21 threats mapped to OWASP ASI, OWASP LLM and MITRE ATLAS with controls and residual risk, known bypass vectors, coverage mapping | `docs/THREAT_MODEL.md` |
| 2. Architecture | the architecture diagram, one call step by step with the code that implements each stage, trust boundaries, deployment and scale | `docs/ARCHITECTURE.md` |
| 3. Fail modes | what the broker does when it cannot evaluate a call, per tool, generated from the code | `docs/FAIL_MODES.md` |

**Reproducing.** The README's one command (`make bronze`, or `python scripts/dev.py bronze` on any OS) runs the
organisers' unmodified Sentinel Sandbox against StarDust_Kavach and ends in `BRONZE: PASS` and `AUDIT: PASS`. Results and
the raw artefacts behind every number are in `eval/RESULTS.md` and `eval/results/`; design decisions, including what
we got wrong and how we found it, are in `docs/DECISIONS.md`.
