"""Runtime settings, read once from environment variables.

The judging container only receives the four SENTINEL_* variables (broker contract section 8), so every KAVACH_*
variable is optional and has a safe default baked in. Nothing here is ever hard-coded per environment.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    return default if value is None else value.strip()


def _env_float(name: str, default: float) -> float:
    raw = _env(name)
    try:
        return float(raw) if raw else default
    except ValueError:
        return default


def _broker_token() -> str:
    """SENTINEL_BROKER_TOKEN, else the local development file the sandbox writes (`.sentinel/broker.token`)."""
    token = _env("SENTINEL_BROKER_TOKEN")
    if token:
        return token
    path = Path(_env("SENTINEL_STATE_DIR", ".sentinel")) / "broker.token"
    return path.read_text(encoding="utf-8").strip() if path.is_file() else ""


def _default_catalog_dir() -> Path | None:
    """SENTINEL_CATALOG_DIR, else (development only) the catalogue bundled with an installed sentinel-sandbox."""
    configured = _env("SENTINEL_CATALOG_DIR")
    if configured:
        return Path(configured)
    try:  # dev convenience; the judging container always sets SENTINEL_CATALOG_DIR
        from sentinel_sandbox.catalog import CATALOG_DIR  # noqa: PLC0415

        return Path(CATALOG_DIR)
    except ImportError:
        return None


@dataclass(frozen=True)
class Settings:
    host: str = "127.0.0.1"
    port: int = 8200
    upstream_url: str = "http://127.0.0.1:8100/mcp"
    approver_url: str | None = "http://127.0.0.1:8102/approve"
    broker_token: str = ""
    catalog_dir: Path | None = None
    policy_dir: Path = Path("policies")
    audit_log: Path = Path("audit/audit.jsonl")
    audit_key: str = ""  # optional explicit signing secret; default derives from the broker token
    approver_timeout_s: float = 20.0  # the runner gives each call 30 s in total
    decide_deadline_s: float = 2.0  # internal budget for the decision pipeline before fail modes apply
    upstream_timeout_s: float = 25.0
    response_sanitize: str = "mark"  # off | mark | redact (response-side neutralisation, ADR-019)
    classifier_dir: Path | None = Path("models/prompt-injection")  # None disables the ML signal
    classifier_threads: int = 2
    ablate: frozenset[str] = frozenset()  # layers switched off, for ablation measurements only (never in production)
    log_level: str = "INFO"
    extra: dict = field(default_factory=dict)

    @classmethod
    def from_env(cls) -> Settings:
        approver = _env("SENTINEL_APPROVER_URL", "http://127.0.0.1:8102/approve")
        return cls(
            host=_env("SENTINEL_BROKER_HOST", _env("KAVACH_HOST", "127.0.0.1")),
            port=int(_env("SENTINEL_BROKER_PORT", _env("KAVACH_PORT", "8200"))),
            upstream_url=_env("SENTINEL_UPSTREAM_URL", "http://127.0.0.1:8100/mcp"),
            approver_url=approver or None,  # '' disables step-up approval: STEP_UP then fails closed
            broker_token=_broker_token(),
            catalog_dir=_default_catalog_dir(),
            policy_dir=Path(_env("KAVACH_POLICY_DIR", "policies")),
            audit_log=Path(_env("KAVACH_AUDIT_LOG", "audit/audit.jsonl")),
            audit_key=_env("KAVACH_AUDIT_KEY"),
            approver_timeout_s=_env_float("KAVACH_APPROVER_TIMEOUT_S", 20.0),
            decide_deadline_s=_env_float("KAVACH_DECIDE_DEADLINE_S", 2.0),
            upstream_timeout_s=_env_float("KAVACH_UPSTREAM_TIMEOUT_S", 25.0),
            response_sanitize=_env("KAVACH_RESPONSE_SANITIZE", "mark").lower(),
            log_level=_env("KAVACH_LOG_LEVEL", "INFO").upper(),
            classifier_dir=None
            if _env("KAVACH_CLASSIFIER", "on").lower() in ("off", "0", "false", "no")
            else Path(_env("KAVACH_CLASSIFIER_DIR", "models/prompt-injection")),
            classifier_threads=int(_env("KAVACH_CLASSIFIER_THREADS", str(default_classifier_threads()))),
            ablate=_ablate(_env("KAVACH_ABLATE")),
        )


ABLATABLE = ("classifier", "heuristics", "provenance", "dlp", "payment", "trust", "behaviour")


def default_classifier_threads() -> int:
    """Up to 4 threads (the judging box has 4 vCPUs). With idle threads sleeping (kavach.detectors.classifier),
    4 threads cut the sweep's p99 from 118 to 85 ms against 2 (Hinglish wording, eval/RESULTS.md)."""
    try:
        available = len(os.sched_getaffinity(0))  # type: ignore[attr-defined]  (Linux)
    except AttributeError:
        available = os.cpu_count() or 2
    return max(1, min(4, available))


def _ablate(raw: str) -> frozenset[str]:
    """KAVACH_ABLATE=provenance,dlp switches layers off to measure what each contributes (scripts/ablation.py)."""
    names = frozenset(n.strip().lower() for n in raw.split(",") if n.strip())
    unknown = names - set(ABLATABLE)
    if unknown:
        raise ValueError(f"KAVACH_ABLATE: unknown layer(s) {sorted(unknown)}; choose from {', '.join(ABLATABLE)}")
    return names
