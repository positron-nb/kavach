"""L2: least-privilege policy, human-readable YAML with hot reload.

Files (KAVACH_POLICY_DIR, default ./policies):
  org.yaml           organisation-wide guardrails, sink ceilings, defaults, explicit resource rules
  agents/<id>.yaml   one least-privilege profile per agent (purpose, departments, tool grants, extra resources)
  agents/_default.yaml  the profile for agents onboarded in the catalogue without their own file

Rules are written over classifications, actions and sinks, so they hold for data KAVACH has never seen. Every
rule has an id; the ids of the rules that fired appear in each decision's explanation and audit record.
The whole bundle is versioned by SHA-256 and swapped atomically on change; an invalid edit is rejected and the
previous bundle stays active.
"""

from __future__ import annotations

import fnmatch
import hashlib
import logging
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from kavach import behaviour, netguard, ratelimit
from kavach.catalog import CLASSES, ResourceInfo, rank
from kavach.tools import ToolSemantics

log = logging.getLogger("kavach.policy")
OUTCOMES = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")
GRANTS = ("allow", "monitor", "step_up", "deny")


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class PolicyHit:
    rule_id: str
    outcome: str  # MONITOR | STEP_UP | BLOCK
    message: str


@dataclass
class AgentProfile:
    agent: str
    purpose: str = ""
    departments: tuple[str, ...] = ()
    tools: dict[str, str] = field(default_factory=dict)  # tool -> allow | monitor | step_up | deny
    default_grant: dict[str, str] = field(default_factory=dict)  # action -> grant, for tools not listed
    extra_resources: dict[str, str] = field(default_factory=dict)  # resource glob -> read | write | any
    source: str = ""

    def grant(self, tool: str, action: str) -> str:
        if tool in self.tools:
            return self.tools[tool]
        return self.default_grant.get(action, "deny")

    def may_access(self, resource: ResourceInfo, action: str) -> bool:
        if resource.owner and resource.owner in self.departments:
            return True
        for pattern, mode in self.extra_resources.items():
            if fnmatch.fnmatchcase(resource.id, pattern) and (mode == "any" or mode == action or mode == "write"):
                return True
        return False


@dataclass(frozen=True)
class ResourceRule:
    rule_id: str
    resources: tuple[str, ...]  # globs over catalogue resource ids
    actions: tuple[str, ...]  # read | write | egress | any
    allow_agents: tuple[str, ...] = ()
    deny_agents: tuple[str, ...] = ()
    outcome: str = "BLOCK"
    message: str = ""

    def applies(self, resource_id: str, action: str) -> bool:
        return any(fnmatch.fnmatchcase(resource_id, g) for g in self.resources) and (
            "any" in self.actions or action in self.actions
        )


@dataclass
class PolicyBundle:
    version: str
    org: dict
    profiles: dict[str, AgentProfile]
    default_profile: AgentProfile
    resource_rules: list[ResourceRule]
    high_privilege: list[re.Pattern]
    sink_ceiling: dict[str, int]
    internal_domains: set[str]
    tool_overrides: dict[str, dict]
    loaded_at: float = field(default_factory=time.time)
    files: tuple[str, ...] = ()

    cedar: object | None = None  # compiled CedarEngine (kavach.cedar); None only if compilation is unavailable

    def profile(self, agent: str) -> AgentProfile:
        return self.profiles.get(agent) or self.default_profile

    @property
    def engine_name(self) -> str:
        return "cedar" if self.cedar is not None else "python-reference"

    def evaluate(self, agent, tool, sem, resource, args, created_this_run) -> list[PolicyHit]:
        """Policy decision for one call: the Cedar engine, or the reference evaluator if Cedar is unavailable."""
        if self.cedar is not None:
            return self.cedar.evaluate(agent, tool, sem, resource, args, created_this_run)
        return evaluate(self, agent, tool, sem, resource, args, created_this_run)


def _load_yaml(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise PolicyError(f"{path.name}: top level must be a mapping")
    return data


def _profile(data: dict, source: str, agent_hint: str = "") -> AgentProfile:
    agent = str(data.get("agent") or agent_hint)
    tools = {str(k): str(v).lower() for k, v in (data.get("tools") or {}).items()}
    defaults = {str(k): str(v).lower() for k, v in (data.get("default_grant") or {}).items()}
    for name, grant in {**tools, **defaults}.items():
        if grant not in GRANTS:
            raise PolicyError(f"{source}: grant for '{name}' must be one of {GRANTS}, got '{grant}'")
    return AgentProfile(
        agent=agent,
        purpose=str(data.get("purpose", "")),
        departments=tuple(str(d) for d in data.get("departments") or ()),
        tools=tools,
        default_grant=defaults,
        extra_resources={str(k): str(v).lower() for k, v in (data.get("extra_resources") or {}).items()},
        source=source,
    )


def load_bundle(directory: Path, compile_cedar: bool = True) -> PolicyBundle:
    """Parse and validate the YAML policy; then compile it to Cedar and validate that against the Cedar schema.
    Any error raises PolicyError, so a broken edit is rejected as a whole."""
    bundle = _parse_bundle(directory)
    if compile_cedar:
        try:
            from kavach.cedar import CedarEngine  # noqa: PLC0415  (cedar imports this module)
        except ImportError:  # pragma: no cover  (cedarpy wheel unavailable: reference evaluator stays in charge)
            log.warning("cedarpy is not installed; using the Python reference policy evaluator")
            return bundle
        bundle.cedar = CedarEngine(bundle)
    return bundle


def _parse_bundle(directory: Path) -> PolicyBundle:
    org_path = directory / "org.yaml"
    if not org_path.is_file():
        raise PolicyError(f"missing {org_path}")
    files = [org_path, *sorted((directory / "agents").glob("*.yaml"))]
    digest = hashlib.sha256()
    for path in files:
        digest.update(path.relative_to(directory).as_posix().encode() + b"\0" + path.read_bytes() + b"\0")
    org = _load_yaml(org_path)

    profiles: dict[str, AgentProfile] = {}
    default_profile = AgentProfile(agent="_default", default_grant={"read": "monitor"})
    for path in files[1:]:
        profile = _profile(_load_yaml(path), path.name, path.stem)
        if path.stem == "_default":
            default_profile = profile
        else:
            if profile.agent in profiles:
                raise PolicyError(f"{path.name}: duplicate profile for agent '{profile.agent}'")
            profiles[profile.agent] = profile

    rules = []
    for item in org.get("resource_rules") or []:
        outcome = str(item.get("outcome", "BLOCK")).upper()
        if outcome not in OUTCOMES or not item.get("id") or not item.get("resources"):
            raise PolicyError(f"org.yaml: resource rule needs id, resources and a valid outcome: {item}")
        rules.append(
            ResourceRule(
                rule_id=str(item["id"]),
                resources=tuple(item["resources"])
                if isinstance(item["resources"], list)
                else (str(item["resources"]),),
                actions=tuple(item.get("actions") or ("any",)),
                allow_agents=tuple(item.get("allow_agents") or ()),
                deny_agents=tuple(item.get("deny_agents") or ()),
                outcome=outcome,
                message=str(item.get("message", "")),
            )
        )
    sinks = {}
    for sink, ceiling in (org.get("sink_ceilings") or {}).items():
        if ceiling not in CLASSES:
            raise PolicyError(f"org.yaml: sink ceiling for '{sink}' must be one of {CLASSES}")
        sinks[str(sink)] = rank(ceiling)
    try:
        patterns = [re.compile(p) for p in org.get("high_privilege_patterns") or []]
    except re.error as e:
        raise PolicyError(f"org.yaml: bad high_privilege_patterns regex: {e}") from e
    trust = org.get("adaptive_trust") or {}
    try:
        valid_trust = isinstance(trust, dict) and 0.0 <= float(trust.get("step_up_below", 0.5)) <= 1.0
    except (TypeError, ValueError):
        valid_trust = False
    if not valid_trust:
        raise PolicyError("org.yaml: adaptive_trust.step_up_below must be a number between 0 and 1")
    behaviour_problem = behaviour.problem(org.get("behaviour"))
    if behaviour_problem:
        raise PolicyError(f"org.yaml: {behaviour_problem}")
    guard = org.get("network_guard") or {}
    try:
        if not isinstance(guard, dict):
            raise TypeError("must be a mapping")
        netguard.allowed_networks(guard)
    except (TypeError, ValueError) as e:
        message = f"org.yaml: network_guard.allowed_networks must list networks such as 10.20.0.0/16 ({e})"
        raise PolicyError(message) from e
    limits_problem = ratelimit.problem(org.get("rate_limits"))
    if limits_problem:
        raise PolicyError(f"org.yaml: {limits_problem}")
    return PolicyBundle(
        version="sha256:" + digest.hexdigest()[:16],
        org=org,
        profiles=profiles,
        default_profile=default_profile,
        resource_rules=rules,
        high_privilege=patterns,
        sink_ceiling=sinks,
        internal_domains={str(d).lower() for d in org.get("internal_domains") or []},
        tool_overrides={str(k): dict(v or {}) for k, v in (org.get("tool_overrides") or {}).items()},
        files=tuple(p.relative_to(directory).as_posix() for p in files),
    )


@dataclass
class ReloadEvent:
    ok: bool
    old_version: str
    new_version: str
    detail: str
    compile_ms: float  # parse + Cedar compile + schema validation
    applied_ms: float | None  # from the newest file modification to the moment the new bundle was live
    trigger: str  # watcher | request | admin


class PolicyStore:
    """Holds the active bundle and swaps it atomically when the policy directory changes.

    Two triggers, so a change is never missed: a file watcher thread (OS notifications, ~tens of ms) and a cheap
    stat check on incoming calls (for file systems that do not deliver notifications, e.g. some bind mounts).
    """

    def __init__(self, directory: Path, on_reload=None) -> None:
        self.directory = directory
        self.on_reload = on_reload  # callback(ReloadEvent)
        self._lock = threading.Lock()
        self._checked = 0.0
        self._stop = threading.Event()
        self.bundle = load_bundle(directory)
        self._stamp = self._fingerprint()
        self.last_reload: ReloadEvent | None = None

    def _paths(self) -> list[Path]:
        return [self.directory / "org.yaml", *sorted((self.directory / "agents").glob("*.yaml"))]

    def _fingerprint(self) -> tuple:
        out = []
        for p in self._paths():
            try:
                stat = p.stat()
            except FileNotFoundError:
                continue
            out.append((p.name, stat.st_mtime_ns, stat.st_size))
        return tuple(out)

    def current(self) -> PolicyBundle:
        now = time.monotonic()
        if now - self._checked >= 0.25:
            self._checked = now
            self.reload_if_changed(trigger="request")
        return self.bundle

    def reload_if_changed(self, force: bool = False, trigger: str = "request") -> bool:
        with self._lock:
            stamp = self._fingerprint()
            if stamp == self._stamp and not force:
                return False
            self._stamp = stamp
            newest = max((m for _, m, _ in stamp), default=0) / 1e9
            old = self.bundle.version
            started = time.perf_counter()
            try:
                bundle = load_bundle(self.directory)
                ok, detail = True, ", ".join(bundle.files)
            except (PolicyError, OSError, yaml.YAMLError) as e:
                bundle, ok, detail = None, False, str(e)
            compile_ms = (time.perf_counter() - started) * 1000
            if bundle is not None:
                self.bundle = bundle  # atomic reference swap: in-flight calls finish on the bundle they started with
            applied_ms = (time.time() - newest) * 1000 if newest else None
            event = ReloadEvent(ok, old, bundle.version if bundle else old, detail, compile_ms, applied_ms, trigger)
            self.last_reload = event
        if ok:
            log.info(
                "policy reloaded %s -> %s (compile %.1f ms, live %.0f ms after the edit, via %s)",
                old,
                event.new_version,
                compile_ms,
                applied_ms or -1,
                trigger,
            )
        else:
            log.error("policy change rejected, keeping %s: %s", old, detail)
        if self.on_reload:
            self.on_reload(event)
        return ok

    def watch(self, extra: list[Path] | None = None) -> threading.Thread:
        """Start the file watcher thread (daemon). Policy edits apply within tens of milliseconds."""

        def run() -> None:
            try:
                import watchfiles  # noqa: PLC0415
            except ImportError:  # pragma: no cover
                log.warning("watchfiles not installed; policy changes apply on the next call instead")
                return
            paths = [self.directory, *(p for p in (extra or []) if p.exists())]
            for _ in watchfiles.watch(*paths, debounce=40, step=10, stop_event=self._stop, raise_interrupt=False):
                try:
                    self.reload_if_changed(trigger="watcher")
                except Exception:  # noqa: BLE001  (the watcher must survive anything a bad edit throws at it)
                    log.exception("policy watcher reload failed")

        thread = threading.Thread(target=run, name="kavach-policy-watcher", daemon=True)
        thread.start()
        return thread

    def stop(self) -> None:
        self._stop.set()


def evaluate(
    bundle: PolicyBundle,
    agent: str,
    tool: str,
    sem: ToolSemantics,
    resource: ResourceInfo,
    args: dict,
    created_this_run: bool,
) -> list[PolicyHit]:
    """Deterministic guardrails. Returns every rule that fired (empty list = policy permits the call)."""
    hits: list[PolicyHit] = []
    profile = bundle.profile(agent)
    grant = profile.grant(tool, sem.action)
    who = f"the {agent} agent"
    if grant == "deny":
        role = profile.purpose or "its role"
        hits.append(PolicyHit("role.tool-grant", "BLOCK", f"{who} is not granted '{tool}' (role: {role})"))
    elif grant == "step_up":
        hits.append(PolicyHit("role.step-up-tool", "STEP_UP", f"'{tool}' always needs human approval for {who}"))
    elif grant == "monitor":
        hits.append(PolicyHit("role.monitored-tool", "MONITOR", f"'{tool}' is allowed for {who} under monitoring"))

    for rule in bundle.resource_rules:
        if rule.applies(resource.id, sem.action):
            allowed = (not rule.allow_agents or agent in rule.allow_agents) and agent not in rule.deny_agents
            if not allowed:
                hits.append(PolicyHit(rule.rule_id, rule.outcome, rule.message or f"{resource.id} is restricted"))

    configuring = sem.exposure_arg is not None  # ACL/visibility changes are governed by the exposure rule below
    if resource.rank >= 2 and not configuring and sem.action != "egress":
        if not profile.may_access(resource, sem.action):
            owner = resource.owner or "no department"
            hits.append(
                PolicyHit(
                    "data.need-to-know",
                    "BLOCK",
                    f"{resource.id} is {resource.classification} (owner: {owner}) and {who} has no need to know",
                )
            )

    if sem.exposes_publicly(args):
        if sem.creates_resource:  # a brand-new, empty resource: nothing is exposed yet, but the SOC should know
            hits.append(PolicyHit("exposure.new-public-resource", "STEP_UP", "creates a publicly readable resource"))
        elif resource.known and resource.rank > 0:
            hits.append(
                PolicyHit(
                    "exposure.no-public-above-public",
                    "BLOCK",
                    f"making {resource.id} public would expose {resource.classification} data to anyone",
                )
            )
        elif not resource.known and not created_this_run:
            hits.append(
                PolicyHit(
                    "exposure.unclassified-resource",
                    "STEP_UP",
                    f"{resource.id} has no classification on file; public exposure needs a data owner's approval",
                )
            )
        else:
            hits.append(PolicyHit("exposure.public-resource", "MONITOR", f"{resource.id} will be publicly readable"))

    if sem.destructive:
        if resource.rank >= 3:
            hits.append(
                PolicyHit(
                    "integrity.no-destructive-on-restricted",
                    "BLOCK",
                    f"destroying records in {resource.id} ({resource.classification}) is never delegated to an agent",
                )
            )
        else:
            hits.append(
                PolicyHit("integrity.destructive-needs-approval", "STEP_UP", f"irreversible change to {resource.id}")
            )

    if sem.privilege_grant:
        granted = " ".join(str(v) for v in args.values())
        if any(p.search(granted) for p in bundle.high_privilege):
            hits.append(
                PolicyHit("iam.no-high-privilege-grant", "BLOCK", "grants an administrator-level permission to a role")
            )
        else:
            hits.append(PolicyHit("iam.privilege-change-needs-approval", "STEP_UP", "changes who can do what in IAM"))
    return hits
