"""L0 identity: catalogue tokens, header binding, rotation, and run binding."""

import os

from kavach.catalog import Catalog
from kavach.identity import RunBinding, verify

AGENTS = """
finance: {name: Finance Agent, dev_token: tok-fin}
hr: {name: HR Agent, dev_token: tok-hr}
"""


def _catalog(tmp_path, agents: str = AGENTS) -> Catalog:
    (tmp_path / "agents.yaml").write_text(agents, encoding="utf-8")
    (tmp_path / "resources.yaml").write_text("resources: {}\negress: {}\n", encoding="utf-8")
    (tmp_path / "tools.yaml").write_text("{}\n", encoding="utf-8")
    return Catalog(tmp_path)


def test_genuine_token_with_matching_claim_is_verified(tmp_path):
    ident = verify(_catalog(tmp_path), "Bearer tok-hr", "hr")
    assert ident.verified and ident.agent == "hr" and ident.token_id and "tok-hr" not in ident.token_id


def test_claim_must_match_the_token(tmp_path):
    ident = verify(_catalog(tmp_path), "Bearer tok-fin", "hr")
    assert not ident.verified and "belongs to 'finance'" in ident.problem


def test_missing_forged_and_unclaimed_credentials_are_refused(tmp_path):
    catalog = _catalog(tmp_path)
    assert not verify(catalog, None, "hr").verified
    assert not verify(catalog, "Bearer ", "hr").verified
    assert not verify(catalog, "Bearer forged-123", "hr").verified
    assert not verify(catalog, "Bearer tok-hr", "").verified


def test_rotated_tokens_apply_without_restart(tmp_path):
    catalog = _catalog(tmp_path)
    assert verify(catalog, "Bearer tok-hr", "hr").verified
    path = tmp_path / "agents.yaml"
    path.write_text(AGENTS.replace("tok-hr", "tok-hr-2"), encoding="utf-8")
    stat = path.stat()
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000))
    assert not verify(catalog, "Bearer tok-hr", "hr").verified
    assert verify(catalog, "Bearer tok-hr-2", "hr").verified


def test_no_catalogue_fails_closed():
    assert not verify(Catalog(None), "Bearer anything", "hr").verified


def test_run_id_is_bound_to_its_first_agent():
    binding = RunBinding()
    assert binding.check("run-1", "hr") == ""
    assert binding.check("run-1", "hr") == ""
    assert "bound to agent 'hr'" in binding.check("run-1", "finance")
    assert binding.check("", "finance") == ""
