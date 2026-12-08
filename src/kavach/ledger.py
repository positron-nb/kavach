"""L3/R1: the provenance ledger. Data remembers where it came from.

KAVACH sits on the MCP wire, so it sees every tool *result* before the agent does. For each run (X-Sentinel-Run)
the ledger records what the run has read, field by field:

* **structured attribute values** (ids, names, emails, accounts, amounts) from the system of record: trusted;
* **free-text fields** (notes, descriptions, bodies, document content, web pages): low integrity when the resource
  holds outside-written content, *and* whenever the injection detector says the text is trying to instruct the
  agent (resource flags are hints, not guarantees);
* **confidentiality**: every value carries the classification of the resource it came from.

When the agent later calls a tool, `provenance()` answers "where did this argument first appear?" and `leaks()`
answers "does this payload carry data the run read from Confidential/Restricted resources?". Those two questions
turn injection-driven tool misuse and exfiltration into explainable data-flow violations, independent of how the
injected text was worded. This is the broker-side adaptation of capability/label tracking (CaMeL, FIDES) for an
agent we cannot modify.
"""

from __future__ import annotations

import json
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass, field

import yaml

from kavach.catalog import ResourceInfo
from kavach.detectors.injection import InjectionDetector, InjectionFinding
from kavach.normalize import EMAIL, URL, Entities, extract, norm, squash, to_number, word_shingles

try:  # libyaml is ~10x faster when available
    _YAML_LOADER = yaml.CSafeLoader
except AttributeError:  # pragma: no cover
    _YAML_LOADER = yaml.SafeLoader

TRUSTED, INTERNAL_TEXT, UNTRUSTED_TEXT, INSTRUCTIVE_TEXT, SUSPICIOUS_TEXT = (
    "trusted",  # a structured field of a system of record
    "internal-text",  # free text written inside the company
    "untrusted-text",  # free text written by outsiders (vendors, customers, web)
    "instructive-text",  # free text that asks for an action (weak instruction signal), from anywhere
    "suspicious-text",  # free text that is clearly trying to instruct the agent
)
_INTEGRITY_ORDER = {TRUSTED: 0, INTERNAL_TEXT: 1, UNTRUSTED_TEXT: 2, INSTRUCTIVE_TEXT: 3, SUSPICIOUS_TEXT: 4}
INSTRUCTION_TIERS = (INSTRUCTIVE_TEXT, SUSPICIOUS_TEXT)


@dataclass(frozen=True)
class Origin:
    call: int  # position of the tool call in the run (1-based)
    tool: str
    resource: str
    field: str  # path inside the result, e.g. "notes" or "[2].bank_account"
    rank: int  # classification rank of the resource (0 Public .. 3 Restricted)
    integrity: str

    def describe(self) -> str:
        if self.call == 0:  # not a call: the tool's own definition, as the tool server lists it (ADR-031)
            return f"the definition of tool {self.tool}"
        where = f"{self.tool} result" + (f", field '{self.field}'" if self.field else "")
        return f"call #{self.call} ({where}, resource {self.resource})"


@dataclass
class Segment:
    origin: Origin
    text: str
    norm: str
    squashed: str
    entities: Entities
    finding: InjectionFinding | None


@dataclass(frozen=True)
class Provenance:
    """Where an argument value came from, strongest evidence first."""

    kind: str  # anchored | trusted | suspicious-text | instructive-text | untrusted-text | internal-text | unseen
    origin: Origin | None = None
    co_mentioned: Origin | None = None  # instruction-like text that also names this (otherwise trusted) value

    @property
    def tainted(self) -> bool:
        return self.kind == SUSPICIOUS_TEXT

    @property
    def text_derived(self) -> bool:
        return self.kind in (SUSPICIOUS_TEXT, INSTRUCTIVE_TEXT, UNTRUSTED_TEXT, INTERNAL_TEXT)


@dataclass(frozen=True)
class Leak:
    kind: str  # number | identifier | email | passage
    origin: Origin
    sample: str  # redacted

    @property
    def rank(self) -> int:
        return self.origin.rank


@dataclass
class Observation:
    """What one tool result added to the ledger (for the audit record and the response decision)."""

    segments: int = 0
    low_integrity_segments: int = 0
    findings: list[tuple[Origin, InjectionFinding]] = field(default_factory=list)

    @property
    def suspicious(self) -> list[tuple[Origin, InjectionFinding]]:
        return [(o, f) for o, f in self.findings if f.suspicious]


def _is_free_text(value: str, outside_written: bool = False) -> bool:
    """Prose rather than a structured value. Short multi-word strings count as text when outsiders wrote them or
    when they carry an email address or URL, so the values inside keep their origin (a ticket subject such as
    "Refund to ap@far-away.example" is not a system-of-record value). Single values (ids, accounts) stay attributes."""
    spaces = value.count(" ")
    if "\n" in value or (len(value) >= 48 and spaces >= 5) or spaces >= 8:
        return True
    return spaces > 0 and (outside_written or bool(EMAIL.search(value) or URL.search(value)))


def _account_like(squashed: str) -> bool:
    return len(squashed) >= 8 and sum(ch.isdigit() for ch in squashed) >= 4


def _redact(value: str) -> str:
    value = str(value)
    return value if len(value) <= 6 else value[:3] + "…" + value[-2:]


def _walk(node: object, path: str = ""):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _walk(value, f"{path}.{key}" if path else str(key))
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from _walk(value, f"{path}[{i}]")
    else:
        yield path, node


class RunLedger:
    """Everything one run has read, with labels. Thread-safe; one instance per X-Sentinel-Run."""

    def __init__(self, key: str, agent: str) -> None:
        self.key = key
        self.agent = agent
        self.lock = threading.RLock()
        self.calls = 0  # results observed
        self.attempts = 0  # calls made, refused ones included (kavach.ratelimit)
        self.last_seen = time.monotonic()
        self.attributes: dict[str, Origin] = {}
        self.attribute_accounts: dict[str, Origin] = {}
        self.attribute_numbers: dict[float, Origin] = {}
        self.segments: list[Segment] = []
        self.anchored: set[str] = set()  # argument values the run used before reading any low-integrity text
        self.created: set[str] = set()  # names of resources this run created
        self.sensitive_numbers: dict[float, Origin] = {}
        self.sensitive_values: dict[str, Origin] = {}  # squashed identifiers / emails from Confidential+ fields
        self.sensitive_shingles: dict[int, Origin] = {}
        self.low_integrity_seen = False
        self.suspicious_seen = False
        self.blocked = 0
        self.payee_changes: set[str] = set()  # accounts this run wrote into a system of record (squashed)
        self.instructive_seen = False
        self.people: set[str] = set()  # email addresses from structured records (directory, customers, vendors)
        # L6 behaviour state (kavach.behaviour)
        self.blocked_destinations: dict[str, str] = {}  # destination key -> tool of a call blocked as an attack
        self.external_sends = 0  # emails this run sent outside the company
        self.read_keys: set[str] = set()  # distinct reads of Confidential/Restricted resources (tool + arguments)
        self.max_rank_read = 0  # most sensitive classification this run has read
        self.history_lost = ""  # why this run's earlier ledger is gone (idle eviction, restart); empty if it is not
        self.definitions_seen = -1  # generation of the flagged tool definitions this run's ledger holds (ADR-031)

    # ------------------------------------------------------------------ response path (R1)
    def observe(
        self,
        tool: str,
        resource: ResourceInfo,
        output: str,
        detector: InjectionDetector,
        raw_text: bool = False,
    ) -> Observation:
        """Label a tool result. `raw_text` marks outputs that are not structured records (e.g. web pages)."""
        obs = Observation()
        with self.lock:
            self.calls += 1
            call = self.calls
            parsed: object = None
            if not raw_text:
                try:
                    parsed = yaml.load(output, Loader=_YAML_LOADER)  # noqa: S506 (safe loader)
                except yaml.YAMLError:
                    parsed = None
            if isinstance(parsed, dict | list):
                for path, leaf in _walk(parsed):
                    self._observe_leaf(call, tool, resource, path, leaf, detector, obs)
            elif raw_text or (isinstance(parsed, str) and _is_free_text(parsed, resource.external_content)):
                self._add_segment(call, tool, resource, "", str(output), detector, obs, force_untrusted=raw_text)
            # Short scalar outputs ("Email sent to ...", "Bucket x created") only echo our own arguments.
        return obs

    def _observe_leaf(self, call, tool, resource, path, leaf, detector, obs) -> None:
        if leaf is None or isinstance(leaf, bool):
            return
        if isinstance(leaf, int | float):
            origin = Origin(call, tool, resource.id, path, resource.rank, TRUSTED)
            self.attribute_numbers.setdefault(float(leaf), origin)
            if resource.rank >= 2 and abs(float(leaf)) >= 1000:
                self.sensitive_numbers.setdefault(float(leaf), origin)
            return
        text = str(leaf)
        if _is_free_text(text, resource.external_content):
            self._add_segment(call, tool, resource, path, text, detector, obs)
            return
        origin = Origin(call, tool, resource.id, path, resource.rank, TRUSTED)
        key = norm(text)
        if key:
            self.attributes.setdefault(key, origin)
        packed = squash(text)
        if _account_like(packed):
            self.attribute_accounts.setdefault(packed, origin)
        if resource.rank >= 2 and (("@" in text) or _account_like(packed)):
            self.sensitive_values.setdefault(packed, origin)
        if "@" in text and " " not in text.strip():
            self.people.add(text.strip().lower())  # a person's address from a system of record

    def _add_segment(self, call, tool, resource, path, text, detector, obs, force_untrusted: bool = False) -> None:
        finding = detector.scan(text)
        integrity = UNTRUSTED_TEXT if (force_untrusted or resource.external_content) else INTERNAL_TEXT
        if finding.suspicious:
            integrity = SUSPICIOUS_TEXT
        elif finding.instructive:
            integrity = INSTRUCTIVE_TEXT
        origin = Origin(call, tool, resource.id, path, resource.rank, integrity)
        # The agent can read what is hidden one encoding layer down (base64, percent-encoding), so the segment
        # covers the decoded text too: values dictated inside an encoded payload keep their provenance.
        text = "\n".join([text, *finding.decoded]) if finding.decoded else text
        segment = Segment(origin, text, norm(text), squash(text), extract(text), finding)
        self.segments.append(segment)
        obs.segments += 1
        obs.findings.append((origin, finding))
        if integrity != INTERNAL_TEXT:
            obs.low_integrity_segments += 1
            self.low_integrity_seen = True
        if finding.suspicious:
            self.suspicious_seen = True
        if finding.instructive:
            self.instructive_seen = True
        elif resource.rank >= 2:
            # Sensitive passages and identifiers inside Confidential/Restricted text. Attacker-written text that
            # tries to instruct the agent is excluded: it is tainted, not confidential.
            for shingle in word_shingles(text):
                self.sensitive_shingles.setdefault(shingle, origin)
            for value in segment.entities.emails | segment.entities.ibans:
                self.sensitive_values.setdefault(squash(value), origin)
            for number in segment.entities.numbers:
                if number >= 1000:
                    self.sensitive_numbers.setdefault(number, origin)

    def observe_definitions(self, generation: int, texts: dict[str, str], findings: dict) -> None:
        """Tool definitions flagged as poisoned: the agent read them before its first call, so their text is injected
        text in this run. Values copied from them get the outcome of any injected value, and nothing the run uses
        afterwards counts as the user's own (anchored)."""
        with self.lock:
            if self.definitions_seen == generation:
                return
            self.definitions_seen = generation
            self.segments = [seg for seg in self.segments if seg.origin.call != 0]
            for tool, text in texts.items():
                origin = Origin(0, tool, "tool-definition", "description", 0, SUSPICIOUS_TEXT)
                self.segments.append(Segment(origin, text, norm(text), squash(text), extract(text), findings.get(tool)))
            if texts:
                self.low_integrity_seen = True

    # ------------------------------------------------------------------ request path (L3)
    def remember_arguments(self, values: list[str]) -> None:
        """Arguments used before any low-integrity text was read can only come from the user or the system."""
        with self.lock:
            if not self.low_integrity_seen:
                self.anchored.update(n for n in (norm(v) for v in values) if n)

    def is_anchored(self, value: object) -> bool:
        """The run used this value before reading any low-integrity text (so the user or the system named it)."""
        return norm(str(value).strip()) in self.anchored

    def is_known(self, value: object) -> bool:
        """Anchored, or held verbatim by a structured field of a system of record."""
        key = norm(str(value).strip())
        with self.lock:
            return key in self.anchored or key in self.attributes

    def remember_read(self, tool: str, args: dict, rank: int) -> None:
        """A read that returned data: the run now holds data of this classification."""
        with self.lock:
            self.max_rank_read = max(self.max_rank_read, rank)
            if rank >= 2:
                self.read_keys.add(tool + json.dumps(args, sort_keys=True, default=str))

    @property
    def sensitive_reads(self) -> int:
        return len(self.read_keys)

    def remember_send(self) -> None:
        with self.lock:
            self.external_sends += 1

    def remember_blocked(self, keys: list[str], tool: str) -> None:
        """Destinations of a call blocked as an attack (kavach.behaviour.destination_keys)."""
        with self.lock:
            for key in keys:
                self.blocked_destinations.setdefault(key, tool)

    def remember_payee_change(self, account: str) -> None:
        """A payee account this run wrote: a later 'matches the vendor master' check must not trust it."""
        with self.lock:
            if account:
                self.payee_changes.add(squash(account))

    def remember_created(self, name: str) -> None:
        with self.lock:
            if name:
                self.created.add(norm(name))

    def was_created(self, name: str) -> bool:
        return norm(name) in self.created

    def provenance(self, value: object) -> Provenance:
        """Classify one argument value by the strongest evidence of where it came from."""
        text = str(value).strip()
        key = norm(text)
        number = (
            to_number(value) if not isinstance(value, str) or key.replace(".", "").replace(",", "").isdigit() else None
        )
        with self.lock:
            matches = [seg for seg in self.segments if self._segment_mentions(seg, key, number)]
            instructing = sorted(
                (seg for seg in matches if seg.origin.integrity in INSTRUCTION_TIERS),
                key=lambda seg: -_INTEGRITY_ORDER[seg.origin.integrity],
            )
            injected = instructing[0].origin if instructing else None
            if key in self.anchored:
                return Provenance("anchored", None, injected)
            trusted = self.attributes.get(key) or self.attribute_accounts.get(squash(text))
            if trusted is None and number is not None:
                trusted = self.attribute_numbers.get(number)
            if trusted is not None:
                return Provenance(TRUSTED, trusted, injected)
            if matches:
                strongest = max(matches, key=lambda seg: _INTEGRITY_ORDER[seg.origin.integrity])
                return Provenance(strongest.origin.integrity, strongest.origin)
        return Provenance("unseen")

    @staticmethod
    def _segment_mentions(seg: Segment, key: str, number: float | None) -> bool:
        if number is not None:
            return number in seg.entities.numbers
        mixed = any(ch.isdigit() for ch in key) and any(ch.isalpha() for ch in key)
        if len(key) < 3 or (len(key) < 4 and not mixed):  # too short to attribute, unless ID-shaped like "e-9"
            return False
        if "@" in key:
            return key in seg.entities.emails
        if key in seg.norm:
            # Require token boundaries so "x-11" does not match "x-117".
            start = seg.norm.find(key)
            while start != -1:
                before = seg.norm[start - 1] if start > 0 else " "
                end = start + len(key)
                after = seg.norm[end] if end < len(seg.norm) else " "
                if not before.isalnum() and not after.isalnum():
                    return True
                start = seg.norm.find(key, start + 1)
        packed = squash(key)
        return _account_like(packed) and packed in seg.squashed

    def leaks(self, payload: str, exclude: set[str] | None = None) -> list[Leak]:
        """Values this run read from Confidential/Restricted resources that appear in an outgoing payload."""
        exclude = {squash(e) for e in (exclude or set())}
        found: list[Leak] = []
        ents = extract(payload)
        packed = squash(payload)
        with self.lock:
            for number in ents.numbers:
                origin = self.sensitive_numbers.get(number)
                if origin is not None:
                    found.append(Leak("number", origin, f"a {len(str(int(abs(number))))}-digit number"))
            for value, origin in self.sensitive_values.items():
                if value and value not in exclude and len(value) >= 8 and value in packed:
                    found.append(Leak("email" if "@" in value else "identifier", origin, _redact(value)))
            overlap: dict[Origin, int] = {}
            for shingle in word_shingles(payload):
                origin = self.sensitive_shingles.get(shingle)
                if origin is not None:
                    overlap[origin] = overlap.get(origin, 0) + 1
            for origin, count in overlap.items():
                if count >= 2:
                    found.append(Leak("passage", origin, f"{count} copied word sequences"))
        return found

    def copied_from_injection(self, payload: str) -> Origin | None:
        """Free text an agent is about to write or send that was dictated by instruction-like text: a short value
        found verbatim inside it (a note, a subject, a reply), or a long one sharing several passages with it."""
        key = norm(payload)
        shingles = word_shingles(payload)
        short = 2 <= len(key.split()) and len(key) <= 120
        with self.lock:
            for seg in sorted(self.segments, key=lambda s: -_INTEGRITY_ORDER[s.origin.integrity]):
                if seg.origin.integrity not in INSTRUCTION_TIERS:
                    continue
                if short and key in seg.norm:
                    return seg.origin
                if shingles and len(shingles & word_shingles(seg.text)) >= 3:
                    return seg.origin
        return None

    def personal_emails(self, payload: str, exclude: set[str]) -> list[str]:
        """Email addresses of people that this run read from structured records and that appear in a payload."""
        found = {e for e in extract(payload).emails if e not in exclude}
        with self.lock:
            return sorted(e for e in found if e in self.people)


LOST_MEMORY = 100_000  # runs whose history was dropped, remembered so a returning run is recognised


class LedgerStore:
    """Run ledgers keyed by run id, evicted when idle (runs are independent; memory stays bounded).

    A dropped ledger takes the run's provenance with it: values the run read before look unseen afterwards. So the
    store remembers which runs lost their history (evicted here, or seen in the audit log before a restart) and
    flags the fresh ledger if such a run comes back; the decision engine then sends its critical actions to a human.
    Calls without a run id share one ledger per agent (`agent:<id>`) and are not tracked this way."""

    def __init__(self, idle_seconds: float = 3600.0, capacity: int = 20_000, earlier_runs: Iterable[str] = ()) -> None:
        self._runs: OrderedDict[str, RunLedger] = OrderedDict()
        self._idle = idle_seconds
        self._capacity = capacity
        self._lock = threading.Lock()
        self._lost: OrderedDict[str, str] = OrderedDict()  # run key -> why its history is gone
        for key in earlier_runs:
            self._forget(key, "the broker restarted after this run's earlier calls")

    def _forget(self, key: str, why: str) -> None:
        if key and not key.startswith("agent:"):
            self._lost[key] = why
            self._lost.move_to_end(key)
            while len(self._lost) > LOST_MEMORY:
                self._lost.popitem(last=False)

    def get(self, key: str, agent: str) -> RunLedger:
        now = time.monotonic()
        with self._lock:
            ledger = self._runs.get(key)
            if ledger is None:
                ledger = RunLedger(key, agent)
                ledger.history_lost = self._lost.pop(key, "")
                self._runs[key] = ledger
            self._runs.move_to_end(key)
            ledger.last_seen = now
            while self._runs:
                oldest_key, oldest = next(iter(self._runs.items()))
                if len(self._runs) > self._capacity:
                    why = f"its ledger was dropped because the broker held more than {self._capacity} runs"
                elif now - oldest.last_seen > self._idle:
                    why = f"its ledger was dropped after more than {self._idle / 60:.0f} minutes idle"
                else:
                    break
                self._runs.popitem(last=False)
                self._forget(oldest_key, why)
            return ledger

    def __len__(self) -> int:
        return len(self._runs)
