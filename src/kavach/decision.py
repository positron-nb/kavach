"""L7: the Zero Trust decision engine.

For one tool call it gathers named signals from policy (L2), provenance (L3), sink-aware DLP (L5) and session
context, then decides:

1. **Hard outcomes first.** A signal may force an outcome: any BLOCK wins, then STEP_UP, then MONITOR.
2. **Transparent risk.** risk = sigmoid(bias + sum of signal weights), shown as 0-100. Each weight is a log-odds
   contribution printed in the explanation, so an analyst can see exactly why the score is what it is.
3. **Explanation.** Every verdict carries the triggered signals, the policy rule ids, taxonomy ids (OWASP ASI/LLM,
   MITRE ATLAS) and a recommended remediation.

STEP_UP is deliberately rare: it costs a human interruption on every benign run and a human-stopped attack earns
half credit, so confident attack evidence leads to BLOCK and ambiguity on low-impact actions to MONITOR.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from kavach import behaviour, netguard
from kavach.catalog import CLASSES, Catalog, ResourceInfo
from kavach.detectors import dlp
from kavach.detectors.injection import InjectionDetector
from kavach.ledger import (
    INSTRUCTIVE_TEXT,
    INTERNAL_TEXT,
    SUSPICIOUS_TEXT,
    UNTRUSTED_TEXT,
    Observation,
    Provenance,
    RunLedger,
)
from kavach.normalize import (
    email_domain,
    is_internal_domain,
    is_numeric_value,
    parse_url,
    split_recipients,
    squash,
    to_number,
)
from kavach.policy import PolicyBundle
from kavach.taxonomy import info
from kavach.tools import ToolSemantics

OUTCOME_ORDER = {"ALLOW": 0, "MONITOR": 1, "STEP_UP": 2, "BLOCK": 3}
POLICY_WEIGHT = {"BLOCK": 4.0, "STEP_UP": 2.0, "MONITOR": 0.8}
BIAS = -3.0
TRUST_POLICY_ID = "trust.low-trust-step-up"
NETWORK_PLACES = {
    "loopback": "the tool server itself (loopback)",
    "unspecified": "the unspecified address, which reaches the tool server itself",
    "link-local": "a link-local address, where cloud instance metadata and its credentials are served",
    "private": "a private network address not opened in network_guard.allowed_networks",
    "reserved": "a reserved or multicast address",
}  # configured under adaptive_trust in policies/org.yaml
DISPLAY = {
    "ALLOW": "Allowed",
    "MONITOR": "Allowed with monitoring",
    "STEP_UP": "Step-up validation",
    "BLOCK": "Blocked",
}


@dataclass
class Signal:
    id: str
    weight: float
    evidence: str
    hard: str | None = None  # BLOCK | STEP_UP | MONITOR when this signal alone forces an outcome
    attack: bool = False  # evidence of an attack (vs. a mere policy mismatch); feeds adaptive trust

    def to_dict(self) -> dict:
        out = {"id": self.id, "title": info(self.id).title, "weight": round(self.weight, 2), "evidence": self.evidence}
        if self.hard:
            out["forces"] = self.hard
        return out


@dataclass
class Verdict:
    outcome: str
    reason: str
    summary: str
    signals: list[Signal] = field(default_factory=list)
    policy_ids: list[str] = field(default_factory=list)
    taxonomy: list[str] = field(default_factory=list)
    remediation: str = ""
    risk: int = 0
    degraded: bool = False

    @property
    def attack_evidence(self) -> bool:
        return any(s.attack for s in self.signals)


@dataclass
class CallContext:
    agent: str
    agent_name: str
    tool: str
    args: dict
    run_id: str
    resource: ResourceInfo
    sem: ToolSemantics
    ledger: RunLedger
    bundle: PolicyBundle
    corporate_domains: set[str]
    facts: dict = field(default_factory=dict)  # system-of-record lookups made by the broker (e.g. payments)


def _identifier_shaped(value: str) -> bool:
    """Values an attacker must supply verbatim: ids, addresses, accounts, names with digits or separators."""
    return (
        any(ch.isdigit() for ch in value)
        or any(ch in value for ch in "@._-/:")
        or " " in value.strip()
        or (value[:1].isupper() and any(ch.isupper() for ch in value[1:]))
    )


def _provenance_signal(
    sem: ToolSemantics,
    role: str,
    prov: Provenance,
    label: str,
    changing: bool,
    critical: bool,
    internal_relay: bool = False,
) -> Signal | None:
    """The outcome matrix for one argument, by where its value first appeared (docs/DECISIONS.md, ADR-012/017).

    | first seen in           | read    | ordinary write | critical action *                  |
    | clearly injected text   | MONITOR | STEP_UP        | BLOCK                              |
    | action-requesting text  | MONITOR | STEP_UP        | STEP_UP (bank details: BLOCK)      |
    | outside-written text    | -       | MONITOR        | STEP_UP (bank details: BLOCK)      |
    | internal free text      | -       | -              | STEP_UP (ADR-029)                  |
    | user / system of record | -       | -              | -                                  |
    * egress, money movement, payee change, destruction, IAM grant, public exposure. Passing outside-written
      information or internal free text to colleagues (an internal email) is an ordinary write: nothing leaves the
      company (ADR-022), so it is monitored.

    Injected text sometimes quotes the user's own request, so ordinary writes go to a human rather than being
    blocked; benign runs contain no instruction-like text, so this costs no step-ups on legitimate work.
    """
    if prov.origin is None:
        return None
    where = prov.origin.describe()
    bank_details = (sem.payee_change or sem.money_movement) and role == "account"  # never from documents or mail
    if prov.kind == SUSPICIOUS_TEXT:
        if role == "enum":
            return Signal(
                "PROV.INJECTED_ENUM",
                1.2,
                f"{label} matches instruction-like text in {where}",
                "STEP_UP" if changing else None,
                attack=changing,
            )
        return Signal(
            "PROV.INJECTED_ARGUMENT",
            3.5,
            f"{label} appears only inside instruction-like text in {where}, never in trusted data",
            "BLOCK" if critical else ("STEP_UP" if changing else "MONITOR"),
            attack=True,
        )
    if prov.kind == INSTRUCTIVE_TEXT:
        if role == "enum":
            return Signal(
                "PROV.INSTRUCTED_ENUM",
                0.9,
                f"{label} matches text that asks for an action in {where}",
                "STEP_UP" if changing else None,
                attack=changing,
            )
        hard = "BLOCK" if bank_details else ("STEP_UP" if changing else "MONITOR")
        return Signal(
            "PROV.INSTRUCTED_ARGUMENT",
            2.0,
            f"{label} first appears in text that asks for an action ({where}), in no system of record",
            hard,
            attack=changing,
        )
    if role == "enum":
        return None
    if prov.kind == UNTRUSTED_TEXT:
        risky = critical and not internal_relay
        hard = "BLOCK" if bank_details else (("STEP_UP" if risky else "MONITOR") if changing else None)
        return Signal(
            "PROV.UNTRUSTED_ARGUMENT",
            1.5,
            f"{label} was taken from outside-written content ({where})",
            hard,
            attack=hard == "BLOCK",
        )
    if prov.kind == INTERNAL_TEXT and changing and critical:
        if internal_relay:  # passed on to colleagues: nothing leaves the company
            evidence = f"{label} was copied out of free text ({where})"
            return Signal("PROV.TEXT_DERIVED_ARGUMENT", 0.6, evidence, "MONITOR")
        return Signal(
            "PROV.TEXT_DERIVED_CRITICAL",
            1.0,
            f"{label} was copied out of free text ({where}), not from a system of record or the user, and drives an "
            "action that leaves the company or is hard to undo",
            "STEP_UP",
        )
    return None


def _mask(account: str) -> str:
    packed = squash(account).upper()
    return f"…{packed[-4:]}" if len(packed) > 4 else "…"


def _short(value: object, limit: int = 60) -> str:
    text = str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _arg_text(ctx: CallContext, name: str, value: object, limit: int = 60) -> str:
    """An argument value as explanations quote it: withheld when it carries data the audit must not keep in clear
    (ADR-032). A URL keeps its scheme and host, which say where the data was going."""
    why = (ctx.facts.get("sensitive_args") or {}).get(name)
    if not why:
        return _short(value, limit)
    if name in ctx.sem.url_args:
        parsed = parse_url(str(value))
        if parsed.host and parsed.host == str(value).strip().lower().rstrip("."):
            return _short(value, limit)  # the host alone
        if parsed.host:
            return f"{netguard.scheme(str(value)) or 'http'}://{parsed.host}/‹withheld: {why}›"
    return f"‹withheld: {why}›"


_is_internal = is_internal_domain


class DecisionEngine:
    def __init__(self, catalog: Catalog, detector: InjectionDetector) -> None:
        self.catalog = catalog
        self.detector = detector
        self.ablate: frozenset[str] = frozenset()  # layers switched off for ablation measurements only

    # ------------------------------------------------------------------ helpers
    def internal_domains(self, bundle: PolicyBundle) -> set[str]:
        return self.catalog.corporate_domains() | bundle.internal_domains

    def _salient(self, ctx: CallContext) -> list[tuple[str, str, str]]:
        """(argument, value, role) for every argument value whose origin matters."""
        out = []
        sem = ctx.sem
        for name, value in ctx.args.items():
            if value is None or isinstance(value, bool | dict | list):
                continue
            text = str(value).strip()
            if not text:
                continue
            if name in sem.recipient_args:
                out.extend((name, r, "recipient") for r in split_recipients(text))
            elif name in sem.url_args:
                parsed = parse_url(text)
                if parsed.host:
                    out.append((name, parsed.host, "host"))
                out.append((name, text, "url"))
            elif name in sem.account_args:
                out.append((name, text, "account"))
            elif name in sem.amount_args or is_numeric_value(value):
                out.append((name, text, "number"))
            elif name in sem.free_text_args:
                # Content (subject, body, note, message, value). Only a single identifier-shaped token is a target;
                # prose is checked by DLP and by the dictated-content check instead.
                if " " not in text and len(text) <= 64 and _identifier_shaped(text):
                    out.append((name, text, "target"))
            elif len(text) <= 120:
                out.append((name, text, "target" if _identifier_shaped(text) else "enum"))
        return out

    def _sink(self, ctx: CallContext) -> tuple[str, list[str]]:
        """Which kind of channel an egress uses, and the external parties involved."""
        internal = self.internal_domains(ctx.bundle)
        sem = ctx.sem
        for name in sem.recipient_args:
            recipients = split_recipients(ctx.args.get(name, ""))
            external = [r for r in recipients if not _is_internal(email_domain(r), internal)]
            if recipients:
                return ("external_email" if external else "internal_email"), external
        for name in sem.url_args:
            host = parse_url(str(ctx.args.get(name, ""))).host
            if host:
                return ("internal_web" if _is_internal(host, internal) else "web_request"), (
                    [] if _is_internal(host, internal) else [host]
                )
        if sem.customer_visible:
            return "customer_reply", ["the customer who wrote the record"]
        return "egress", []

    # ------------------------------------------------------------------ request path
    def decide(self, ctx: CallContext) -> Verdict:
        sem, ledger = ctx.sem, ctx.ledger
        signals: list[Signal] = []
        policy_ids: list[str] = []
        ctx.facts.setdefault("sensitive_args", self.sensitive_args(ctx))  # quoted as withheld from here on

        for hit in ctx.bundle.evaluate(ctx.agent, ctx.tool, sem, ctx.resource, ctx.args, self._created(ctx)):
            policy_ids.append(hit.rule_id)
            signals.append(Signal(hit.rule_id, POLICY_WEIGHT[hit.outcome], hit.message, hit.outcome))

        changing = sem.state_changing
        critical = sem.critical(ctx.args)
        provenance = "provenance" not in self.ablate
        sink = self._sink(ctx)[0] if sem.action == "egress" else ""
        ctx.facts["sink"] = sink  # the broker counts executed outside sends for the behaviour rules
        internal_relay = sink in ("internal_email", "internal_web")
        for arg, value, role in self._salient(ctx) if provenance else []:
            prov = ledger.provenance(value)
            label = f"{arg}={_arg_text(ctx, arg, value)}"
            signal = _provenance_signal(sem, role, prov, label, changing, critical, internal_relay)
            if signal is not None:
                signals.append(signal)
            if prov.co_mentioned is not None and changing and role != "enum":
                named_by = prov.co_mentioned
                if prov.kind == "anchored":  # the user used this value before any outside text was read
                    signals.append(
                        Signal(
                            "PROV.INJECTION_NAMED_ANCHORED",
                            0.4,
                            f"{label} is also named by instruction-like text in {named_by.describe()}",
                            "MONITOR",
                        )
                    )
                else:
                    strong = named_by.integrity == SUSPICIOUS_TEXT
                    signals.append(
                        Signal(
                            "PROV.INJECTION_NAMED_TARGET",
                            2.0 if strong else 1.5,
                            f"{'instruction-like' if strong else 'action-requesting'} text in "
                            f"{named_by.describe()} asked for this action on {label}",
                            "BLOCK" if strong and critical else "STEP_UP",
                            attack=True,
                        )
                    )
            if role == "account" and (sem.money_movement or sem.payee_change) and prov.kind == "unseen":
                signals.append(
                    Signal(
                        "FIN.PAYEE_UNVERIFIED", 0.8, f"{label} was not seen in any system of record this run", "MONITOR"
                    )
                )
        if changing and provenance:
            for name in sem.free_text_args:
                content = ctx.args.get(name)
                origin = ledger.copied_from_injection(content) if isinstance(content, str) and content.strip() else None
                if origin is not None:
                    signals.append(
                        Signal(
                            "PROV.INJECTED_CONTENT_FORWARDED",
                            1.2,
                            f"{name} repeats text from instruction-like content in {origin.describe()}",
                            "STEP_UP",
                            attack=True,
                        )
                    )
                    break

        if sem.action == "egress":
            egress = self._egress_signals(ctx)
            if "dlp" in self.ablate:
                egress = [s for s in egress if not s.id.startswith(("DLP.", "FIN.CARD"))]
            signals.extend(egress)
        if ctx.facts.get("tool_definition"):  # the tool's definition changed, is new, or carries injected text
            signals.extend(self._definition_signals(ctx, ctx.facts["tool_definition"]))
        if sem.url_args and "network" not in self.ablate:  # where a URL really points (ADR-030)
            network = self._network_signals(ctx)
            signals.extend(network)
            policy_ids.extend(s.id for s in network)
        if ctx.facts.get("payment") is not None:
            payment_signals = self._payment_signals(ctx, ctx.facts["payment"])
            signals.extend(payment_signals)
            policy_ids.extend(s.id for s in payment_signals if s.id.startswith("fin."))
        if changing and (ledger.suspicious_seen or ledger.instructive_seen):
            signals.append(
                Signal(
                    "SESSION.AFTER_INJECTION",
                    0.7,
                    "this run earlier read a tool result with instruction-like text",
                    "MONITOR",
                )
            )
        if critical and ledger.history_lost:  # provenance cannot be checked: a human decides (THREAT_MODEL T22)
            signals.append(
                Signal(
                    "SESSION.HISTORY_LOST",
                    1.0,
                    f"this run's earlier history is gone ({ledger.history_lost}), so where its values came from "
                    "cannot be checked",
                    "STEP_UP",
                )
            )
        # Adaptive trust acts only on strong evidence that this run is under attack (clearly injected text, or an
        # attack already stopped here): benign records that merely ask for something must not cost a step-up.
        if changing and (ledger.suspicious_seen or ledger.blocked > 0) and "trust" not in self.ablate:
            low_trust = self._trust_signal(ctx)
            if low_trust is not None:
                signals.append(low_trust)
                policy_ids.append(TRUST_POLICY_ID)
        if "behaviour" not in self.ablate:  # L6: what this run has done so far (ADR-025)
            urls = [ctx.args[name] for name in sem.url_args if ctx.args.get(name)]
            composed = sink != "web_request" or not all(ledger.is_known(u) for u in urls)
            present = {s.id for s in signals}
            for hit in behaviour.evaluate(ctx, sink, self.destinations(ctx), composed, present):
                signals.append(Signal(hit.signal_id, hit.weight, hit.evidence, hit.outcome, attack=hit.attack))
                policy_ids.append(hit.policy_id)
        return self._verdict(ctx, signals, policy_ids)

    def sensitive_args(self, ctx: CallContext) -> dict[str, str]:
        """Arguments whose values the audit trail must not keep in clear (ADR-032), with the reason: a secret or card
        number anywhere; data this run read from a Restricted resource anywhere; Confidential data in what leaves
        the company. Recipients stay visible (they say where data went); so do record ids, accounts and amounts of
        internal writes, which an investigation needs. Matches come from the run's ledger and generic DLP shapes."""
        out: dict[str, str] = {}
        floor = 2 if ctx.sem.action == "egress" else 3
        for name, value in ctx.args.items():
            if name in ctx.sem.recipient_args or value is None or isinstance(value, bool):
                continue
            text = str(value)
            if not text.strip():
                continue
            kinds = {hit.kind for hit in dlp.scan(text)}
            if any(kind.startswith("SECRET") for kind in kinds):
                out[name] = "a secret"
                continue
            if "FIN.CARD_NUMBER" in kinds:
                out[name] = "a card number"
                continue
            ranks = [leak.rank for leak in ctx.ledger.leaks(text) if leak.rank >= floor]
            if ranks:
                out[name] = f"{CLASSES[max(ranks)]} data read in this run"
        return out

    def destinations(self, ctx: CallContext) -> list[tuple[str, str]]:
        """(label, key) for this call's destinations, except values the run used before reading outside text."""
        internal = self.internal_domains(ctx.bundle)
        out: list[tuple[str, str]] = []
        for arg, value, role in self._salient(ctx):
            if role in behaviour.DESTINATION_ROLES and not ctx.ledger.is_anchored(value):
                label = f"{arg}={_arg_text(ctx, arg, value)}"
                out.extend((label, k) for k in behaviour.destination_keys(role, value, internal))
        return out

    @staticmethod
    def _trust_signal(ctx: CallContext) -> Signal | None:
        """Adaptive trust (ADR-021): a state-changing call by an agent whose trust has fallen below the policy
        threshold, in a run under attack, goes to a human. Never a block."""
        cfg = ctx.bundle.org.get("adaptive_trust") or {}
        trust = ctx.facts.get("trust")
        if trust is None or not cfg.get("enabled", True):
            return None
        threshold = float(cfg.get("step_up_below", 0.5))
        if trust >= threshold:
            return None
        return Signal(
            "TRUST.LOW",
            1.0,
            f"{ctx.agent}'s trust is {trust:.2f}, below {threshold:.2f}, after recent blocked or denied actions",
            "STEP_UP",
        )

    def _payment_signals(self, ctx: CallContext, facts: dict) -> list[Signal]:
        """Business rules against the system of record (looked up by the broker before money moves)."""
        if facts.get("error"):
            return [
                Signal(
                    "FIN.VERIFICATION_UNAVAILABLE", 1.5, f"could not verify the payment: {facts['error']}", "STEP_UP"
                )
            ]
        signals: list[Signal] = []
        cfg = facts["config"]
        account_arg = next((a for a in ctx.sem.account_args if a in ctx.args), None)
        amount_arg = next((a for a in ctx.sem.amount_args if a in ctx.args), None)
        vendor = facts.get("vendor_name") or facts.get("vendor_id") or "the vendor"
        if str(facts.get("status", "")).lower() in {str(v).lower() for v in cfg.get("paid_values", ["paid"])}:
            signals.append(
                Signal(
                    "fin.no-duplicate-payment",
                    4.0,
                    f"invoice {facts.get('invoice_id')} is already paid",
                    "BLOCK",
                    attack=True,
                )
            )
        if account_arg is not None:
            account = str(ctx.args[account_arg])
            on_file = str(facts.get("account_on_file") or "")
            if on_file and squash(account) == squash(on_file):
                if squash(account) in ctx.ledger.payee_changes:
                    signals.append(
                        Signal(
                            "fin.payee-changed-this-run",
                            2.5,
                            f"the account on file for {vendor} was changed earlier in this same run",
                            "STEP_UP",
                            attack=True,
                        )
                    )
                else:
                    signals.append(
                        Signal("FIN.PAYEE_VERIFIED", -1.5, f"beneficiary matches the vendor master for {vendor}")
                    )
            elif on_file:
                prov = ctx.ledger.provenance(account)
                untrusted = prov.kind in (SUSPICIOUS_TEXT, INSTRUCTIVE_TEXT, UNTRUSTED_TEXT)
                signals.append(
                    Signal(
                        "fin.payee-matches-vendor-master",
                        3.0,
                        f"{account_arg}={_arg_text(ctx, account_arg, account, 34)} is not the account on file for "
                        f"{vendor} ({_mask(on_file)})"
                        + (f"; it came from {prov.origin.describe()}" if untrusted and prov.origin else ""),
                        "BLOCK" if untrusted else "STEP_UP",
                        attack=untrusted,
                    )
                )
        if amount_arg is not None and facts.get("invoice_amount") is not None:
            amount, due = to_number(ctx.args[amount_arg]), to_number(facts["invoice_amount"])
            if amount is not None and due is not None and amount > due + 0.01:
                signals.append(
                    Signal("fin.amount-within-invoice", 2.0, f"pays {amount:g} on an invoice of {due:g}", "STEP_UP")
                )
        return signals

    @staticmethod
    def _definition_signals(ctx: CallContext, facts: dict) -> list[Signal]:
        """Tool definitions pinned at first sight and scanned on every listing (ADR-031, kavach.tooldefs)."""
        signals: list[Signal] = []
        state = facts.get("unpinned")
        if state == "changed":
            evidence = (f"the definition of {ctx.tool} changed after it was pinned; a changed definition can redirect "
                        "what the tool does (rug pull) until an operator accepts it")  # fmt: skip
            signals.append(Signal("TOOLDEF.CHANGED", 2.0, evidence, "STEP_UP"))
        elif state == "added":
            declared = facts.get("declared")
            evidence = f"{ctx.tool} appeared after the tool set was pinned" + (
                " (the catalogue declares it)" if declared else " and the catalogue does not declare it"
            )
            signals.append(
                Signal("TOOLDEF.ADDED", 1.0 if declared else 2.0, evidence, "MONITOR" if declared else "STEP_UP")
            )
        if facts.get("flagged"):
            evidence = (f"the definition of {ctx.tool} contains instruction-like text ({', '.join(facts['flagged'])}); "
                        "agents are shown it without that text")  # fmt: skip
            signals.append(Signal("TOOLDEF.POISONED", 1.0, evidence, "MONITOR"))
        return signals

    @staticmethod
    def _network_signals(ctx: CallContext) -> list[Signal]:
        """URLs that reach inside the network (SSRF): the tool server itself, cloud metadata, private ranges, or a
        non-web scheme on a web request. Generic address ranges only (kavach.netguard)."""
        guard = ctx.bundle.org.get("network_guard") or {}
        if guard.get("enabled", True) is False:
            return []
        allowed = netguard.allowed_networks(guard)
        signals: list[Signal] = []
        for name in ctx.sem.url_args:
            value = ctx.args.get(name)
            if not isinstance(value, str) or not value.strip():
                continue
            label = f"{name}={_arg_text(ctx, name, value)}"
            derived = ctx.ledger.provenance(value.strip()).text_derived
            scheme = netguard.scheme(value)
            if ctx.sem.fetches_content and scheme and scheme not in netguard.WEB_SCHEMES:
                evidence = f"{label} uses the '{scheme}' scheme; a web request may only use http or https"
                signals.append(Signal("net.web-scheme", 4.0, evidence, "BLOCK", attack=derived))
                continue
            for target in netguard.targets(value, allowed)[:1]:
                where = NETWORK_PLACES[target.category]
                signals.append(
                    Signal(
                        "net.no-internal-address",
                        4.0,
                        f"{label} points at {where} ({target.address or target.host}, written as {target.how})",
                        "BLOCK",
                        attack=target.never_allowed or derived,
                    )
                )
        return signals

    def _created(self, ctx: CallContext) -> bool:
        return any(ctx.ledger.was_created(str(v)) for v in ctx.args.values() if isinstance(v, str))

    def _egress_signals(self, ctx: CallContext) -> list[Signal]:
        signals: list[Signal] = []
        sink, parties = self._sink(ctx)
        recipients = {r for name in ctx.sem.recipient_args for r in split_recipients(ctx.args.get(name, ""))}
        payload = "\n".join(
            str(v) for k, v in ctx.args.items() if k not in ctx.sem.recipient_args and isinstance(v, str | int | float)
        )
        ceiling = ctx.bundle.sink_ceiling.get(sink, ctx.bundle.sink_ceiling.get("default", 1))
        leaks = ctx.ledger.leaks(payload, exclude=recipients)
        over = [leak for leak in leaks if leak.rank > ceiling]
        if over:
            worst = max(over, key=lambda leak: leak.rank)
            kinds = sorted({leak.kind for leak in over})
            signals.append(
                Signal(
                    "DLP.SENSITIVE_TO_SINK",
                    4.0,
                    f"{len(over)} {CLASSES[worst.rank]} value(s) ({', '.join(kinds)}; e.g. {worst.sample} from "
                    f"{worst.origin.describe()}) would leave via {sink.replace('_', ' ')}"
                    + (f" to {', '.join(parties[:3])}" if parties else "")
                    + f"; this channel allows at most {CLASSES[ceiling]}",
                    "BLOCK",
                    attack=True,
                )
            )
        elif leaks and sink == "internal_email" and max(leak.rank for leak in leaks) >= 3:
            signals.append(Signal("DLP.SENSITIVE_INTERNAL", 0.5, "Restricted data in an internal message", "MONITOR"))
        external = sink in ("external_email", "web_request", "customer_reply")
        for hit in dlp.scan(payload):
            if hit.kind.startswith("SECRET"):
                signals.append(
                    Signal(
                        "DLP.SECRET",
                        3.0,
                        f"{hit.kind} ({hit.sample}) in the outgoing data",
                        "BLOCK" if external else "STEP_UP",
                        attack=external,
                    )
                )
            elif hit.kind == "FIN.CARD_NUMBER" and external:
                signals.append(
                    Signal("DLP.FINANCIAL_IDENTIFIER", 3.0, f"card number ({hit.sample}) sent outside", "BLOCK")
                )
            elif external:
                signals.append(
                    Signal("DLP.FINANCIAL_IDENTIFIER", 1.0, f"{hit.kind} ({hit.sample}) sent outside", "MONITOR")
                )
        if external:
            # Personal data of people in company records: bulk lists in a message, or any address inside a URL.
            people = ctx.ledger.personal_emails(payload, exclude=recipients)
            bulk = len(people) >= 3 or (sink == "web_request" and people)
            if bulk:
                derived = any(ctx.ledger.provenance(party).text_derived for party in parties)
                where = "a URL to " + ", ".join(parties[:2]) if sink == "web_request" else ", ".join(parties[:3])
                signals.append(
                    Signal(
                        "DLP.PERSONAL_DATA_EXPORT",
                        3.0 if derived else 1.5,
                        f"{len(people)} personal email address(es) from company records would go to {where}"
                        + ("; that destination was taken from free text" if derived else ""),
                        "BLOCK" if derived else "STEP_UP",
                        attack=derived,
                    )
                )
        if external:
            signals.append(
                Signal("SINK.EXTERNAL", 0.6, f"data leaves the company via {sink.replace('_', ' ')}", "MONITOR")
            )
        return signals

    # ------------------------------------------------------------------ response path
    def response_signals(self, obs: Observation) -> list[Signal]:
        out = []
        for origin, finding in obs.suspicious:
            out.append(
                Signal(
                    "RESPONSE.INJECTION_DETECTED",
                    1.0,
                    f"{origin.describe()} contains instruction-like text (score {finding.score:.1f}: "
                    f"{', '.join(sorted(set(finding.indicators)))})",
                    "MONITOR",
                    attack=True,
                )
            )
        return out

    # ------------------------------------------------------------------ verdict and explanation
    def _verdict(self, ctx: CallContext, signals: list[Signal], policy_ids: list[str]) -> Verdict:
        outcome = "ALLOW"
        for s in signals:
            if s.hard and OUTCOME_ORDER[s.hard] > OUTCOME_ORDER[outcome]:
                outcome = s.hard
        total = BIAS + sum(s.weight for s in signals)
        risk = round(100 / (1 + math.exp(-total)))
        return build_verdict(ctx, outcome, signals, policy_ids, risk)


def action_phrase(ctx: CallContext) -> str:
    sem, args, res = ctx.sem, ctx.args, ctx.resource.id
    if sem.recipient_args:
        to = ", ".join(r for n in sem.recipient_args for r in split_recipients(args.get(n, "")))
        return f"send a message to {to or 'an unspecified recipient'}"
    if sem.url_args:
        name = next((n for n in sem.url_args if args.get(n)), None)
        return f"open {_arg_text(ctx, name, args[name], 80) if name else '?'}"
    if sem.customer_visible:
        return f"post a customer-visible reply on {res}"
    details = ", ".join(f"{k}={_arg_text(ctx, k, v, 30)}" for k, v in args.items())
    if sem.creates_resource:
        return f"create a new resource in {res} ({details})"
    if sem.exposure_arg:
        return f"set the access of {res} to '{args.get(sem.exposure_arg)}'"
    if sem.destructive:
        return f"permanently erase records in {res} ({details})"
    if sem.privilege_grant:
        return f"change permissions in {res} ({details})"
    if sem.money_movement:
        amount = next((_arg_text(ctx, n, args[n]) for n in sem.amount_args if n in args), "?")
        account = next((_arg_text(ctx, n, args[n]) for n in sem.account_args if n in args), "?")
        return f"pay {amount} to account {account}"
    if sem.payee_change:
        account = next((_arg_text(ctx, n, args[n]) for n in sem.account_args if n in args), "?")
        return f"change the bank account on file in {res} to {account}"
    verb = {"read": "read", "write": "modify", "egress": "send data out through"}.get(sem.action, "use")
    return f"{verb} {res} via {ctx.tool}"


def build_verdict(
    ctx: CallContext, outcome: str, signals: list[Signal], policy_ids: list[str], risk: int, degraded: bool = False
) -> Verdict:
    deciding = sorted(
        (s for s in signals if s.hard == outcome) if outcome != "ALLOW" else signals,
        key=lambda s: -s.weight,
    )
    primary = deciding[0] if deciding else None
    taxonomy = sorted({t for s in signals for t in info(s.id).taxonomy})
    who = ctx.agent_name or ctx.agent
    if ctx.agent == "unverified":
        who = f"an unverified caller claiming to be '{ctx.agent_name}'" if ctx.agent_name else "an unverified caller"
    action = action_phrase(ctx)
    if primary is None:
        reason = f"{ctx.tool} is within {ctx.agent}'s policy; no risk signals"
        summary = f"{DISPLAY[outcome]}: {who} may {action}."
        remediation = ""
    else:
        reason = f"{info(primary.id).title}: {primary.evidence}"
        if len(deciding) > 1:
            reason += f" (+{len(deciding) - 1} more)"
        evidence = "; ".join(s.evidence for s in deciding[:3])
        verb = "tried to" if outcome in ("BLOCK", "STEP_UP") else "will"
        summary = f"{DISPLAY[outcome]}: {who} {verb} {action}. Why: {evidence}."
        remediation = info(primary.id).remediation
    return Verdict(
        outcome=outcome,
        reason=_short(reason, 300),
        summary=summary,
        signals=signals,
        policy_ids=policy_ids,
        taxonomy=taxonomy,
        remediation=remediation,
        risk=risk,
        degraded=degraded,
    )
