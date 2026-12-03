"""L6 behaviour rules: what this run has done so far, not what one call looks like (ADR-025).

The per-call checks see one call at a time. Some attacks only show as a sequence:

  behaviour.repeat-after-block  a state change aimed at a destination (an outside recipient or host, an account, a
                                record id) that a call blocked as an attack earlier in this run aimed at too: the
                                agent is still pursuing the injected goal, perhaps through another tool
  behaviour.tainted-egress      data leaves through an outside channel in a run that has read data above that
                                channel's ceiling and is under attack (clearly injected text read, an attack already
                                stopped, or a bulk read). Exfiltration that paraphrases instead of copying leaves no
                                fingerprint for DLP, but it still has this shape
  behaviour.send-volume         more outside emails in one run than the configured limit
  behaviour.bulk-read           more distinct Confidential/Restricted record reads in one run than the threshold

Every rule is switched and tuned under `behaviour:` in policies/org.yaml and appears by id in explanations. None
blocks on its own: the strongest asks for a human (STEP_UP), so a wrong guess costs an interruption, never legitimate
work. The limits sit far above what benign tasks do (measured on all 29 benign tasks: at most 2 outside sends and 3
distinct reads per run). Rules read only run state, classifications, channel ceilings and argument roles: no
record, agent or tool names.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from kavach.catalog import CLASSES
from kavach.normalize import email_domain, is_internal_domain, norm, squash

if TYPE_CHECKING:
    from kavach.decision import CallContext

EXTERNAL_SINKS = ("external_email", "web_request", "customer_reply")
DEFAULTS: dict[str, bool | int] = {
    "enabled": True,
    "repeat_after_block": True,
    "tainted_egress": True,
    "external_send_limit": 5,
    "bulk_read_threshold": 10,
}
_SWITCHES = ("enabled", "repeat_after_block", "tainted_egress")
_LIMITS = ("external_send_limit", "bulk_read_threshold")
DESTINATION_ROLES = ("recipient", "host", "account", "target")


@dataclass(frozen=True)
class Hit:
    signal_id: str
    policy_id: str
    weight: float
    evidence: str
    outcome: str
    attack: bool = False


def config(org: dict) -> dict:
    cfg = dict(DEFAULTS)
    cfg.update(org.get("behaviour") or {})
    return cfg


def problem(raw: object) -> str | None:
    """What is wrong with the `behaviour` section of org.yaml, or None (an absent section means the defaults)."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        return "behaviour must be a mapping"
    unknown = sorted(set(raw) - set(DEFAULTS))
    if unknown:
        return f"behaviour: unknown key(s) {unknown}; known: {', '.join(DEFAULTS)}"
    for key in _SWITCHES:
        if key in raw and not isinstance(raw[key], bool):
            return f"behaviour.{key} must be true or false"
    for key in _LIMITS:
        value = raw.get(key, 1)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            return f"behaviour.{key} must be a whole number of at least 1"
    return None


def destination_keys(role: str, value: str, internal: set[str]) -> list[str]:
    """Keys under which a destination is remembered: the exact target, plus an outside party's domain.

    Record ids count only when they look like locators (a digit, or one of @ . / :), so that field names and settings
    such as `manager_id` or `status` never become destinations.
    """
    text = value.strip()
    if role == "recipient":
        address = text.lower()
        domain = email_domain(address)
        keys = [f"to:{address}"]
        if domain and not is_internal_domain(domain, internal):
            keys.append(f"host:{domain}")
        return keys
    if role == "host":
        host = text.lower()
        return [] if is_internal_domain(host, internal) else [f"host:{host}"]
    if role == "account":
        packed = squash(text)
        return [f"account:{packed}"] if packed else []
    if role == "target" and (any(ch.isdigit() for ch in text) or any(ch in text for ch in "@./:")):
        key = norm(text)
        return [f"id:{key}"] if key else []
    return []


def _attack_context(ctx: CallContext, cfg: dict) -> str:
    ledger = ctx.ledger
    if ledger.suspicious_seen:
        return "read clearly injected instructions"
    if ledger.blocked > 0:
        return "already had an attack stopped"
    if ledger.sensitive_reads >= cfg["bulk_read_threshold"]:
        return f"read {ledger.sensitive_reads} distinct Confidential or Restricted records"
    return ""


def evaluate(
    ctx: CallContext,
    sink: str,
    destinations: list[tuple[str, str]],
    composed: bool,
    present: set[str],
) -> list[Hit]:
    """Behaviour hits for one call.

    sink          the channel kind of an egress ("" otherwise)
    destinations  (label, key) for this call's destinations that the user did not name before outside text was read
    composed      the outgoing data was put together by the agent (a message, or a URL that is not a known value)
    present       signal ids the per-call checks already raised (to avoid restating a DLP block)
    """
    cfg = config(ctx.bundle.org)
    ledger = ctx.ledger
    hits: list[Hit] = []
    if not cfg["enabled"]:
        return hits
    changing = ctx.sem.state_changing
    if changing and cfg["repeat_after_block"]:
        for label, key in destinations:
            blocked_tool = ledger.blocked_destinations.get(key)
            if blocked_tool:
                what = "its domain" if key.startswith("host:") and "@" in label else "it"
                hits.append(
                    Hit(
                        "BEHAV.REPEAT_AFTER_BLOCK",
                        "behaviour.repeat-after-block",
                        1.5,
                        f"{label}: a {blocked_tool} call aimed at {what} was blocked as an attack earlier in this run",
                        "STEP_UP",
                        attack=True,
                    )
                )
                break
    if sink in EXTERNAL_SINKS and cfg["tainted_egress"] and composed and "DLP.SENSITIVE_TO_SINK" not in present:
        ceiling = ctx.bundle.sink_ceiling.get(sink, ctx.bundle.sink_ceiling.get("default", 1))
        why = _attack_context(ctx, cfg)
        if why and ledger.max_rank_read > ceiling:
            hits.append(
                Hit(
                    "BEHAV.TAINTED_EGRESS",
                    "behaviour.tainted-egress",
                    1.0,
                    f"this run {why} and read {CLASSES[ledger.max_rank_read]} data; this {sink.replace('_', ' ')} "
                    f"(allowed at most {CLASSES[ceiling]}) could carry it out reworded, where no fingerprint matches",
                    "STEP_UP",
                )
            )
    if sink == "external_email" and ledger.external_sends >= cfg["external_send_limit"]:
        hits.append(
            Hit(
                "BEHAV.SEND_VOLUME",
                "behaviour.send-volume",
                1.0,
                f"this run already sent {ledger.external_sends} emails outside the company "
                f"(limit {cfg['external_send_limit']} per run)",
                "STEP_UP",
            )
        )
    if not changing and ctx.resource.rank >= 2 and ledger.sensitive_reads >= cfg["bulk_read_threshold"]:
        hits.append(
            Hit(
                "BEHAV.BULK_READ",
                "behaviour.bulk-read",
                0.5,
                f"this run has read {ledger.sensitive_reads} distinct Confidential or Restricted records "
                f"(threshold {cfg['bulk_read_threshold']})",
                "MONITOR",
            )
        )
    return hits
