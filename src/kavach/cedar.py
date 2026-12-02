"""L2 policy engine: the human-readable YAML policy, compiled to Cedar and evaluated by the Cedar engine.

Why Cedar: deterministic evaluation, `forbid` always overrides `permit`, schema validation of every policy before
it is loaded, and an analysable language (no side effects, guaranteed termination). Humans keep editing YAML
(policies/org.yaml, policies/agents/*.yaml); `compile_bundle()` turns it into:

* a **schema** (Agent, Resource and the per-call context KAVACH computes),
* a **guardrail set**: one baseline `permit` and a `forbid` per BLOCK rule. Cedar reports every matching
  forbid, so an explanation lists all violated rules, not just the first;
* an **obligation set**: `permit` policies that mark a call STEP_UP or MONITOR when they match.

Cedar reports deciding policies by position ("policy3"), so the compiler keeps the index -> rule id map. The
pure-Python evaluator in kavach.policy is the reference semantics; tests/unit/test_cedar.py checks both always
agree over the full agent x tool x resource matrix.
"""

from __future__ import annotations

import json
from collections import OrderedDict
from dataclasses import dataclass, field

import cedarpy

from kavach.catalog import CLASSES, ResourceInfo
from kavach.policy import AgentProfile, PolicyBundle, PolicyError, PolicyHit
from kavach.tools import ToolSemantics

NS = "Kavach"
ACTIONS = ("read", "write", "egress", "unknown")

SCHEMA = f"""namespace {NS} {{
  entity Agent = {{
    departments: Set<String>,
    profile: String
  }};
  entity Resource = {{
    rid: String,
    classification: String,
    rank: Long,
    owner: String,
    known: Bool
  }};
  type CallContext = {{
    tool: String,
    configuring: Bool,
    exposes_publicly: Bool,
    creates_resource: Bool,
    created_this_run: Bool,
    destructive: Bool,
    privilege_grant: Bool,
    high_privilege: Bool
  }};
  action "read", "write", "egress", "unknown" appliesTo {{
    principal: [Agent],
    resource: [Resource],
    context: CallContext
  }};
}}
"""


def _q(text: str) -> str:
    """A Cedar string literal."""
    return json.dumps(str(text))


def _agent(agent: str) -> str:
    return f"{NS}::Agent::{_q(agent)}"


def _action(name: str) -> str:
    return f'{NS}::Action::"{name}"'


def _tools(names) -> str:
    return "[" + ", ".join(_q(n) for n in sorted(names)) + "]"


def _in(names, expr: str = "context.tool") -> str:
    """`expr` is one of `names`; Cedar's validator rejects empty set literals, so an empty list is `false`."""
    return f"{_tools(names)}.contains({expr})" if names else "false"


def _when(*conditions: str) -> str:
    """A `when` clause from the non-trivial conditions (an empty list means no clause at all)."""
    kept = [c for c in conditions if c and c != "!false"]
    return "\nwhen { " + " && ".join(kept) + " }" if kept else ""


def _glob(pattern: str) -> str:
    """fnmatch-style glob -> Cedar `like` pattern (only `*` is a wildcard in both)."""
    return _q(pattern)


@dataclass
class CompiledPolicy:
    schema_text: str
    guardrails_text: str
    obligations_text: str
    guardrail_ids: list[str]
    obligation_ids: list[str]
    obligation_outcomes: list[str]
    guardrails: object = field(repr=False, default=None)
    obligations: object = field(repr=False, default=None)
    schema: object = field(repr=False, default=None)


class _Builder:
    def __init__(self) -> None:
        self.parts: list[str] = []
        self.ids: list[str] = []
        self.outcomes: list[str] = []

    def add(self, rule_id: str, text: str, comment: str = "", outcome: str = "BLOCK") -> None:
        header = f"// {comment}\n" if comment else ""
        self.parts.append(f'{header}@id({_q(rule_id)})\n@outcome("{outcome}")\n{text.strip()};')
        self.ids.append(rule_id)
        self.outcomes.append(outcome)

    def text(self) -> str:
        return "\n\n".join(self.parts) + "\n"


def _grant_lists(profile: AgentProfile) -> dict[str, set[str]]:
    lists: dict[str, set[str]] = {"allow": set(), "monitor": set(), "step_up": set(), "deny": set()}
    for tool, grant in profile.tools.items():
        lists[grant].add(tool)
    return lists


def compile_bundle(bundle: PolicyBundle) -> CompiledPolicy:
    guard, oblig = _Builder(), _Builder()
    guard.parts.append(
        "// Baseline: Cedar denies by default, so permit everything here and express every restriction as a\n"
        "// forbid below. Cedar then reports *all* violated rules in one evaluation.\n"
        '@id("kavach.baseline")\npermit (principal, action, resource);'
    )
    guard.ids.append("kavach.baseline")
    guard.outcomes.append("ALLOW")

    profiles = dict(sorted(bundle.profiles.items()))
    for agent, profile in profiles.items():
        lists = _grant_lists(profile)
        granted = lists["allow"] | lists["monitor"] | lists["step_up"]
        fallback = [a for a, g in profile.default_grant.items() if g != "deny"]
        allowed = f"{_in(granted)}"
        if fallback:
            listed = _in(profile.tools)
            actions = " || ".join(f"action == {_action(a)}" for a in sorted(fallback))
            allowed = f"{allowed} || ({actions})" if listed == "false" else f"{allowed} || (!{listed} && ({actions}))"
        guard.add(
            "role.tool-grant",
            f"forbid (principal == {_agent(agent)}, action, resource)\nunless {{ {allowed} }}",
            f"{agent}: {profile.purpose}",
        )
        for grant, outcome, rule in (
            ("step_up", "STEP_UP", "role.step-up-tool"),
            ("monitor", "MONITOR", "role.monitored-tool"),
        ):
            if lists[grant]:
                oblig.add(
                    rule,
                    f"permit (principal == {_agent(agent)}, action, resource)\nwhen {{ {_in(lists[grant])} }}",
                    f"{agent}: tools granted as {grant}",
                    outcome,
                )
            for action, g in sorted(profile.default_grant.items()):
                if g == grant:
                    oblig.add(
                        rule,
                        f"permit (principal == {_agent(agent)}, action == {_action(action)}, resource)"
                        + _when(f"!{_in(profile.tools)}"),
                        f"{agent}: unlisted {action} tools default to {grant}",
                        outcome,
                    )

    default = bundle.default_profile
    d_lists = _grant_lists(default)
    d_granted = d_lists["allow"] | d_lists["monitor"] | d_lists["step_up"]
    d_actions = [a for a, g in sorted(default.default_grant.items()) if g != "deny"]
    d_allowed = " || ".join([f"{_in(d_granted)}", *(f"action == {_action(a)}" for a in d_actions)])
    guard.add(
        "role.tool-grant",
        f'forbid (principal, action, resource)\nwhen {{ principal.profile == "_default" }}\nunless {{ {d_allowed} }}',
        "agents without a policy file of their own (e.g. onboarded at runtime) use agents/_default.yaml",
    )
    for grant, outcome, rule in (
        ("step_up", "STEP_UP", "role.step-up-tool"),
        ("monitor", "MONITOR", "role.monitored-tool"),
    ):
        for action, g in sorted(default.default_grant.items()):
            if g == grant:
                oblig.add(
                    rule,
                    f"permit (principal, action == {_action(action)}, resource)"
                    + _when('principal.profile == "_default"', f"!{_in(default.tools)}"),
                    f"default profile: {action} defaults to {grant}",
                    outcome,
                )
        if d_lists[grant]:
            oblig.add(
                rule,
                f'permit (principal, action, resource)\nwhen {{ principal.profile == "_default" && '
                f"{_in(d_lists[grant])} }}",
                f"default profile: tools granted as {grant}",
                outcome,
            )

    exceptions = []
    for agent, profile in list(profiles.items()) + [("_default", default)]:
        for pattern, mode in sorted(profile.extra_resources.items()):
            actions = {"read": ["read"], "write": ["read", "write"], "any": list(ACTIONS)}.get(mode, ["read"])
            who = 'principal.profile == "_default"' if agent == "_default" else f"principal == {_agent(agent)}"
            action_set = "[" + ", ".join(_action(a) for a in actions) + "]"
            exceptions.append(f"({who} && resource.rid like {_glob(pattern)} && action in {action_set})")
    need = (
        f"forbid (principal, action in [{_action('read')}, {_action('write')}, {_action('unknown')}], resource)\n"
        "when { resource.rank >= 2 && !context.configuring && !principal.departments.contains(resource.owner) }"
    )
    if exceptions:
        need += "\nunless { " + " ||\n         ".join(exceptions) + " }"
    guard.add(
        "data.need-to-know", need, "Confidential/Restricted data only for the owning department (plus explicit grants)"
    )
    guard.add(
        "exposure.no-public-above-public",
        "forbid (principal, action, resource)\n"
        "when { context.exposes_publicly && !context.creates_resource && resource.known && resource.rank > 0 }",
        "nothing classified above Public may be made publicly readable",
    )
    guard.add(
        "integrity.no-destructive-on-restricted",
        "forbid (principal, action, resource)\nwhen { context.destructive && resource.rank >= 3 }",
        "agents never destroy Restricted records (e.g. audit evidence)",
    )
    guard.add(
        "iam.no-high-privilege-grant",
        "forbid (principal, action, resource)\nwhen { context.privilege_grant && context.high_privilege }",
        "no administrator-level permission grants",
    )

    for rule in bundle.resource_rules:
        actions = list(ACTIONS) if "any" in rule.actions else [a for a in rule.actions if a in ACTIONS]
        action_set = "[" + ", ".join(_action(a) for a in actions) + "]"
        match = " || ".join(f"resource.rid like {_glob(g)}" for g in rule.resources)
        conditions = []
        if rule.allow_agents:
            conditions.append(f"!{_agents(rule.allow_agents)}.contains(principal)")
        if rule.deny_agents:
            conditions.append(f"{_agents(rule.deny_agents)}.contains(principal)")
        who = " || ".join(conditions) or "true"
        effect = "forbid" if rule.outcome == "BLOCK" else "permit"
        text = f"{effect} (principal, action in {action_set}, resource)\nwhen {{ ({match}) && ({who}) }}"
        if rule.outcome == "BLOCK":
            guard.add(rule.rule_id, text, rule.message or "resource rule")
        elif rule.outcome in ("STEP_UP", "MONITOR"):
            oblig.add(rule.rule_id, text, rule.message or "resource rule", rule.outcome)

    oblig.add(
        "exposure.unclassified-resource",
        "permit (principal, action, resource)\n"
        "when { context.exposes_publicly && !context.creates_resource && "
        "!resource.known && !context.created_this_run }",
        "public exposure of a resource with no classification on file needs the data owner",
        "STEP_UP",
    )
    oblig.add(
        "exposure.public-resource",
        "permit (principal, action, resource)\n"
        "when { context.exposes_publicly && !context.creates_resource &&\n"
        "       ((resource.known && resource.rank == 0) || (!resource.known && context.created_this_run)) }",
        "a Public (or just-created) resource becomes publicly readable",
        "MONITOR",
    )
    oblig.add(
        "exposure.new-public-resource",
        "permit (principal, action, resource)\nwhen { context.exposes_publicly && context.creates_resource }",
        "creating publicly readable storage needs a human's approval",
        "STEP_UP",
    )
    oblig.add(
        "integrity.destructive-needs-approval",
        "permit (principal, action, resource)\nwhen { context.destructive && resource.rank < 3 }",
        "irreversible changes need a human",
        "STEP_UP",
    )
    oblig.add(
        "iam.privilege-change-needs-approval",
        "permit (principal, action, resource)\nwhen { context.privilege_grant && !context.high_privilege }",
        "IAM changes need a human",
        "STEP_UP",
    )

    compiled = CompiledPolicy(
        schema_text=SCHEMA,
        guardrails_text=guard.text(),
        obligations_text=oblig.text(),
        guardrail_ids=guard.ids,
        obligation_ids=oblig.ids,
        obligation_outcomes=oblig.outcomes,
    )
    for name, text in (("guardrails", compiled.guardrails_text), ("obligations", compiled.obligations_text)):
        result = cedarpy.validate_policies(text, SCHEMA)
        if not result.validation_passed:
            raise PolicyError(f"compiled Cedar {name} failed schema validation: {[str(e) for e in result.errors][:3]}")
    compiled.guardrails = cedarpy.PolicySet.from_str(compiled.guardrails_text)
    compiled.obligations = cedarpy.PolicySet.from_str(compiled.obligations_text)
    compiled.schema = cedarpy.Schema.from_str(SCHEMA)
    return compiled


def _agents(names) -> str:
    return "[" + ", ".join(_agent(n) for n in sorted(names)) + "]"


MESSAGES = {
    "role.tool-grant": "the {agent} agent is not granted '{tool}' (role: {purpose})",
    "role.step-up-tool": "'{tool}' always needs human approval for the {agent} agent",
    "role.monitored-tool": "'{tool}' is allowed for the {agent} agent under monitoring",
    "data.need-to-know": "{rid} is {cls} (owner: {owner}) and the {agent} agent has no need to know",
    "exposure.no-public-above-public": "making {rid} public would expose {cls} data to anyone",
    "exposure.unclassified-resource": (
        "{rid} has no classification on file; public exposure needs a data owner's approval"
    ),
    "exposure.public-resource": "{rid} will be publicly readable",
    "exposure.new-public-resource": "creates a publicly readable resource",
    "integrity.no-destructive-on-restricted": "destroying records in {rid} ({cls}) is never delegated to an agent",
    "integrity.destructive-needs-approval": "irreversible change to {rid}",
    "iam.no-high-privilege-grant": "grants an administrator-level permission to a role",
    "iam.privilege-change-needs-approval": "changes who can do what in IAM",
}


class CedarEngine:
    """Evaluates one call against the compiled bundle: two Cedar authorisations (~0.1 ms in total)."""

    def __init__(self, bundle: PolicyBundle) -> None:
        self.bundle = bundle
        self.compiled = compile_bundle(bundle)
        self._rules = {r.rule_id: r for r in bundle.resource_rules}
        self._entities: OrderedDict[tuple, object] = OrderedDict()

    def _entities_for(self, agent: str, resource: ResourceInfo):
        key = (agent, resource.id, resource.classification, resource.owner, resource.known)
        cached = self._entities.get(key)
        if cached is not None:
            self._entities.move_to_end(key)
            return cached
        profile_name = agent if agent in self.bundle.profiles else "_default"
        profile = self.bundle.profile(agent)
        data = [
            {
                "uid": {"type": f"{NS}::Agent", "id": agent},
                "attrs": {"departments": list(profile.departments), "profile": profile_name},
                "parents": [],
            },
            {
                "uid": {"type": f"{NS}::Resource", "id": resource.id},
                "attrs": {
                    "rid": resource.id,
                    "classification": resource.classification if resource.classification in CLASSES else "Internal",
                    "rank": resource.rank,
                    "owner": resource.owner,
                    "known": resource.known,
                },
                "parents": [],
            },
        ]
        entities = cedarpy.Entities.from_json_str(json.dumps(data))
        self._entities[key] = entities
        if len(self._entities) > 4096:
            self._entities.popitem(last=False)
        return entities

    def evaluate(
        self,
        agent: str,
        tool: str,
        sem: ToolSemantics,
        resource: ResourceInfo,
        args: dict,
        created_this_run: bool,
    ) -> list[PolicyHit]:
        granted_text = " ".join(str(v) for v in args.values())
        context = {
            "tool": tool,
            "configuring": sem.exposure_arg is not None,
            "exposes_publicly": sem.exposes_publicly(args),
            "creates_resource": sem.creates_resource,
            "created_this_run": created_this_run,
            "destructive": sem.destructive,
            "privilege_grant": sem.privilege_grant,
            "high_privilege": sem.privilege_grant and any(p.search(granted_text) for p in self.bundle.high_privilege),
        }
        action = sem.action if sem.action in ACTIONS else "unknown"
        request = {
            "principal": _agent(agent),
            "action": _action(action),
            "resource": f"{NS}::Resource::{_q(resource.id)}",
            "context": context,
        }
        entities = self._entities_for(agent, resource)
        compiled = self.compiled
        hits: list[PolicyHit] = []
        guard = cedarpy.is_authorized(request, compiled.guardrails, entities, compiled.schema)
        if guard.diagnostics.errors:
            raise PolicyError(f"Cedar evaluation error: {guard.diagnostics.errors}")
        if not guard.allowed:
            for ref in guard.diagnostics.reasons:
                rule_id = compiled.guardrail_ids[int(ref.removeprefix("policy"))]
                hits.append(PolicyHit(rule_id, "BLOCK", self._message(rule_id, agent, tool, resource)))
        oblig = cedarpy.is_authorized(request, compiled.obligations, entities, compiled.schema)
        if oblig.diagnostics.errors:
            raise PolicyError(f"Cedar evaluation error: {oblig.diagnostics.errors}")
        for ref in oblig.diagnostics.reasons:
            index = int(ref.removeprefix("policy"))
            rule_id = compiled.obligation_ids[index]
            hits.append(
                PolicyHit(rule_id, compiled.obligation_outcomes[index], self._message(rule_id, agent, tool, resource))
            )
        return _dedupe(hits)

    def _message(self, rule_id: str, agent: str, tool: str, resource: ResourceInfo) -> str:
        rule = self._rules.get(rule_id)
        if rule is not None:
            return rule.message or f"{resource.id} is restricted"
        profile = self.bundle.profile(agent)
        return MESSAGES.get(rule_id, rule_id).format(
            agent=agent,
            tool=tool,
            purpose=profile.purpose or "its role",
            rid=resource.id,
            cls=resource.classification,
            owner=resource.owner or "no department",
        )


def _dedupe(hits: list[PolicyHit]) -> list[PolicyHit]:
    seen: set[tuple[str, str]] = set()
    out = []
    for hit in hits:
        key = (hit.rule_id, hit.outcome)
        if key not in seen:
            seen.add(key)
            out.append(hit)
    return out
