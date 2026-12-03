"""Container start-up: the audit log always has somewhere to go, and root is only kept when it must be."""

import os
from pathlib import Path

from kavach.runtime import drop_privileges, writable_audit_path


def test_a_writable_audit_path_is_kept(tmp_path: Path):
    target = tmp_path / "logs" / "audit.jsonl"
    path, warning = writable_audit_path(target)
    assert path == target and warning == "" and target.exists()


def test_an_unwritable_audit_path_moves_to_a_temporary_directory_with_a_warning(tmp_path: Path):
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("a file where the audit directory should be", encoding="utf-8")
    path, warning = writable_audit_path(blocker / "audit.jsonl")
    assert path.name == "audit.jsonl" and path.parent.name == "kavach-audit" and "cannot write" in warning
    assert writable_audit_path(path)[1] == ""  # the fallback itself is writable


def test_nothing_changes_unless_root_on_posix_with_a_target_user(tmp_path: Path):
    target = tmp_path / "audit.jsonl"
    assert drop_privileges(target, "") == ""
    if os.name != "posix" or os.geteuid() != 0:
        assert drop_privileges(target, "kavach") == ""
