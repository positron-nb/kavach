"""Start-up in the judging container: make the audit volume writable, then stop being root (contract section 8).

Judges mount a volume at the documented audit path (/var/log/kavach) and collect the log. A bind-mounted host
directory belongs to a host user, so an image that starts as an unprivileged user may be unable to write there and
would fail every state-changing call. The image therefore starts as root, hands the audit directory to the
unprivileged user named by KAVACH_RUN_AS, and drops to it before it reads any request. When that is impossible
(rootless Docker, user namespaces, a read-only volume) it says so loudly and keeps the option that still records
every decision: stay root, or, if even that cannot write there, keep the signed log in a temporary directory.
"""

from __future__ import annotations

import logging
import os
import tempfile
from pathlib import Path

log = logging.getLogger("kavach.runtime")


def drop_privileges(audit_log: Path, run_as: str) -> str:
    """As root on POSIX with KAVACH_RUN_AS set: give the audit directory to that user and become it.

    Returns a one-line note for the start-up log ("" when there was nothing to do).
    """
    if os.name != "posix" or not run_as or os.geteuid() != 0:
        return ""
    import pwd  # POSIX only

    try:
        entry = pwd.getpwuid(int(run_as)) if run_as.isdigit() else pwd.getpwnam(run_as)
    except KeyError:
        return f"KAVACH_RUN_AS={run_as}: no such user; still running as root"
    uid, gid = entry.pw_uid, entry.pw_gid
    directory = audit_log.parent
    try:
        directory.mkdir(parents=True, exist_ok=True)
        os.chown(directory, uid, gid)
        for path in directory.glob(audit_log.name + "*"):  # the log and its head, when resuming after a restart
            os.chown(path, uid, gid)
    except OSError as e:
        return f"cannot hand {directory} to {run_as} ({e.strerror}); still running as root so the audit log is kept"
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)
    os.environ["HOME"] = entry.pw_dir
    return f"audit directory {directory} handed to {run_as}; now running as uid {uid}"


def _writable(audit_log: Path) -> bool:
    try:
        audit_log.parent.mkdir(parents=True, exist_ok=True)
        with audit_log.open("a", encoding="utf-8"):
            pass
    except OSError:
        return False
    return os.access(audit_log.parent, os.W_OK)  # the signed head is replaced through a temporary file beside it


def writable_audit_path(audit_log: Path) -> tuple[Path, str]:
    """The audit log path to use, and a warning when the configured one cannot be written."""
    if _writable(audit_log):
        return audit_log, ""
    fallback = Path(tempfile.gettempdir()) / "kavach-audit" / audit_log.name
    fallback.parent.mkdir(parents=True, exist_ok=True)
    return fallback, (
        f"cannot write the audit log at {audit_log}; writing it to {fallback} instead (copy it out with "
        "`docker cp`, and fix the volume's permissions)"
    )
