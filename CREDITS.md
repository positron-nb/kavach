# Credits

StarDust_Kavach is Apache-2.0. It builds on the following work, used under its own licence.

## Reference environment

| Component | Licence | Use |
|---|---|---|
| [Sentinel Sandbox v1.1](sentinel-sandbox/) (Zscaler, Inc.) | MIT | Evaluation harness (dev dependency, vendored unmodified); the broker's MCP control flow follows its broker kit |
| [AgentDojo](https://github.com/ethz-spylab/agentdojo) (Debenedetti et al., ETH Zurich) | MIT | Underlies the sandbox's tasks and runner |

## Runtime libraries

| Library | Licence | Use |
|---|---|---|
| [mcp](https://github.com/modelcontextprotocol/python-sdk) 2.3.0 | MIT | MCP server (agent side) and client (tool-server side) |
| [httpx](https://www.python-httpx.org/) | BSD-3-Clause | Step-up approver client |
| [uvicorn](https://www.uvicorn.org/), [Starlette](https://www.starlette.io/) | BSD-3-Clause | HTTP serving |
| [PyYAML](https://pyyaml.org/) | MIT | Catalogue, policy and tool-result parsing |
| [cryptography](https://cryptography.io/) | Apache-2.0 / BSD-3-Clause | Ed25519 signatures, HKDF key derivation |
| [cedarpy](https://github.com/k9securityio/cedar-py) (bundles the [Cedar](https://www.cedarpolicy.com/) engine, AWS) | Apache-2.0 | Policy evaluation and schema validation |
| [watchfiles](https://github.com/samuelcolvin/watchfiles) | MIT | Instant policy hot reload |
| [ONNX Runtime](https://onnxruntime.ai/) (Microsoft) | MIT | CPU inference for the optional injection classifier |
| [tokenizers](https://github.com/huggingface/tokenizers) (Hugging Face) | Apache-2.0 | Classifier tokenisation |

## Model

| Model | Licence | Use |
|---|---|---|
| [protectai/deberta-v3-base-prompt-injection-v2](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) (Protect AI; fine-tuned from Microsoft's DeBERTa-v3-base, MIT) | Apache-2.0 | Optional prompt-injection signal, ONNX export at a pinned revision, int8-quantised (weights only, per channel) and sanity-checked by `scripts/fetch_models.py`; not redistributed in this repository (downloaded and hash-checked at build time) |

## Development tools

[uv](https://docs.astral.sh/uv/) (Apache-2.0/MIT), [pytest](https://pytest.org/) (MIT), [ruff](https://docs.astral.sh/ruff/) (MIT), [onnx](https://github.com/onnx/onnx) (Apache-2.0, build-time quantisation only). The demo video's voice-over is [Kokoro-82M](https://huggingface.co/hexgrad/Kokoro-82M) (Apache-2.0), run locally by `scripts/make_video.py`; ffmpeg assembles it.

## Ideas and standards StarDust_Kavach implements or adapts

* Debenedetti et al., *Defeating Prompt Injections by Design* (CaMeL), 2025, arXiv:2503.18813: capability and
  provenance tracking on values. StarDust_Kavach adapts the idea to an MCP proxy that cannot modify the agent.
* Costa et al., *Securing AI Agents with Information-Flow Control* (FIDES), 2025, arXiv:2505.23643: integrity and
  confidentiality labels that propagate.
* Jia et al., *The Task Shield*, ACL 2025, arXiv:2412.16682; Zhu et al., *MELON*, ICML 2025, arXiv:2502.05174:
  actions should follow the user's task, not retrieved content.
* Zhan et al., *Adaptive Attacks Break Defenses Against Indirect Prompt Injection Attacks on LLM Agents*, NAACL
  Findings 2025, arXiv:2503.00061: why StarDust_Kavach does not rely on a classifier alone.
* Crosby and Wallach, *Efficient Data Structures for Tamper-Evident Logging*, USENIX Security 2009; RFC 6962 /
  RFC 9162 (Merkle tree hashes and inclusion proofs); RFC 8785 (JSON Canonicalization Scheme); RFC 5869 (HKDF);
  RFC 8032 (Ed25519).
* OWASP Top 10 for Agentic Applications 2026, OWASP Top 10 for LLM Applications 2025, MITRE ATLAS: threat taxonomy
  used in every explanation.
