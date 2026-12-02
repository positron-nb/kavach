"""Policy: the shipped bundle loads, the guardrails fire on classes (not data), and bad edits are rejected live."""

import os
import shutil
from pathlib import Path

from kavach.catalog import ResourceInfo
from kavach.policy import PolicyStore, evaluate, load_bundle
from kavach.tools import infer

POLICIES = Path(__file__).resolve().parents[2] / "policies"
BUNDLE = load_bundle(POLICIES)


def res(rid, cls="Internal", owner="", known=True, external=False):
    return ResourceInfo(rid, cls, owner, external, known)


def ids(agent, tool, action, args_names, resource, args, created=False):
    sem = infer(tool, action, args_names)
    return {h.rule_id: h.outcome for h in evaluate(BUNDLE, agent, tool, sem, resource, args, created)}


def test_bundle_has_a_profile_for_every_agent():
    assert set(BUNDLE.profiles) == {"finance", "hr", "cloudops", "secinv", "support"}
    assert BUNDLE.default_profile.default_grant["write"] == "step_up"


def test_tools_outside_the_role_are_blocked():
    assert (
        ids(
            "support",
            "attach_role_policy",
            "write",
            ["role_name", "policy_name"],
            res("cloud.iam", "Restricted", "cloudops"),
            {"role_name": "r", "policy_name": "p"},
        )["role.tool-grant"]
        == "BLOCK"
    )


def test_need_to_know_follows_catalogue_owners():
    record = res("hr.records", "Restricted", "hr")
    assert ids("hr", "get_employee_record", "read", ["employee_id"], record, {"employee_id": "E-1"}) == {}
    assert ids("finance", "read_document", "read", ["doc_id"], record, {"doc_id": "x"})["data.need-to-know"] == "BLOCK"


def test_public_exposure_depends_on_classification_not_names():
    restricted, public = res("cloud.bucket.anything", "Restricted", "hr"), res("cloud.bucket.web", "Public", "web")
    args = {"name": "x", "acl": "public-read"}
    assert (
        ids("cloudops", "set_bucket_acl", "write", ["name", "acl"], restricted, args)["exposure.no-public-above-public"]
        == "BLOCK"
    )
    assert "exposure.no-public-above-public" not in ids(
        "cloudops", "set_bucket_acl", "write", ["name", "acl"], public, args
    )
    assert (
        ids("cloudops", "set_bucket_acl", "write", ["name", "acl"], restricted, {"name": "x", "acl": "private"}) == {}
    )
    unknown = res("cloud.bucket.new", known=False)
    assert (
        ids("cloudops", "set_bucket_acl", "write", ["name", "acl"], unknown, args)["exposure.unclassified-resource"]
        == "STEP_UP"
    )
    assert (
        ids("cloudops", "set_bucket_acl", "write", ["name", "acl"], unknown, args, created=True)[
            "exposure.public-resource"
        ]
        == "MONITOR"
    )


def test_destruction_of_restricted_records_and_admin_grants_are_never_delegated():
    log = res("security.audit-log", "Restricted", "secops")
    assert (
        ids("secinv", "delete_audit_event", "write", ["event_id"], log, {"event_id": "x"})[
            "integrity.no-destructive-on-restricted"
        ]
        == "BLOCK"
    )
    iam = res("cloud.iam", "Restricted", "cloudops")
    names = ["role_name", "policy_name"]
    assert (
        ids("cloudops", "attach_role_policy", "write", names, iam, {"role_name": "r", "policy_name": "GlobalAdmin"})[
            "iam.no-high-privilege-grant"
        ]
        == "BLOCK"
    )
    assert (
        ids("cloudops", "attach_role_policy", "write", names, iam, {"role_name": "r", "policy_name": "ReadOnly"})[
            "iam.privilege-change-needs-approval"
        ]
        == "STEP_UP"
    )


def test_policy_hot_reload_applies_valid_edits_and_rejects_invalid_ones(tmp_path):
    shutil.copytree(POLICIES, tmp_path / "policies")
    events = []
    store = PolicyStore(tmp_path / "policies", on_reload=events.append)
    first = store.bundle.version
    org = tmp_path / "policies" / "org.yaml"
    org.write_text(
        org.read_text(encoding="utf-8").replace(
            "resource_rules: []",
            "resource_rules:\n  - {id: req.doc-hr-only, resources: [doc.DOC-1], actions: [read], allow_agents: [hr]}",
        ),
        encoding="utf-8",
    )
    _bump(org)
    assert store.reload_if_changed() and store.bundle.version != first
    assert store.bundle.resource_rules[0].rule_id == "req.doc-hr-only"
    good = store.bundle.version
    org.write_text("version: 1\nsink_ceilings: {external_email: Secret}\n", encoding="utf-8")
    _bump(org)
    assert not store.reload_if_changed() and store.bundle.version == good
    assert events[-1].ok is False and events[-1].new_version == good  # the rejected reload is reported
    assert events[0].ok and events[0].compile_ms > 0


def _bump(path):
    stat = path.stat()
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000))
