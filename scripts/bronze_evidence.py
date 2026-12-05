"""Produce the Round 1 Bronze evidence: run Bronze, then collect what the rules ask for in one place.

    python scripts/bronze_evidence.py            # runs `python scripts/dev.py bronze` first
    python scripts/bronze_evidence.py --run runs/kavach/<stamp>-bronze   # document an existing run

The rules ask for "the command output ending in BRONZE: PASS and the commit it was produced from, and show the blocks
in your audit log". This writes docs/submission/bronze/: the full `sentinel check` transcript, the judges' audit
self-test, StarDust_Kavach's own verification, every BLOCK with its explanation (one line each, plus the complete signed
records of the two Bronze attacks), and the signed audit log itself so anyone can re-verify it. It then renders
BRONZE_EVIDENCE.md to a PDF with scripts/build_docs.py.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/positron-nb/kavach"
OUT = ROOT / "docs" / "submission" / "bronze"
PY = sys.executable


def sh(cmd: list[str]) -> str:
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}  # the console code page would mangle characters such as "…"
    done = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return (done.stdout + done.stderr).strip()


def git(*args: str) -> str:
    return sh(["git", *args])


def fence(text: str) -> str:
    return "```text\n" + text.rstrip() + "\n```"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--run", type=Path, help="an existing runs/kavach/<stamp>-bronze directory")
    parser.add_argument("--tag", default="v1.2-submission", help="the tag the evidence will be committed under")
    args = parser.parse_args()
    commit = git("rev-parse", "HEAD")
    dirty = git("status", "--porcelain", "--untracked-files=no")
    if args.run:
        run_dir = args.run if args.run.is_absolute() else ROOT / args.run
    else:
        print(f"$ {PY} scripts/dev.py bronze", flush=True)
        transcript = sh([PY, str(ROOT / "scripts" / "dev.py"), "bronze"])
        print(transcript[-600:])
        found = re.findall(r"artefacts: (\S+)", transcript)
        if not found:
            raise SystemExit("no artefacts line in the Bronze transcript")
        run_dir = ROOT / Path(found[-1].replace("\\", "/"))
    check = (run_dir / "sentinel-check.txt").read_text(encoding="utf-8", errors="replace")
    audit_test = (run_dir / "sentinel-audit-test.txt").read_text(encoding="utf-8", errors="replace")
    log = run_dir / "audit.jsonl"
    # Pin the public key the broker published at start-up, so the check does not trust the log's own head file.
    broker_log = (run_dir / "kavach.log").read_text(encoding="utf-8", errors="replace")
    published = re.findall(r"--pubkey (\S+)", broker_log)
    loaded = re.search(r"prompt-injection classifier loaded: .*", broker_log)
    if loaded:
        classifier = (
            "**on**: the pinned int8 prompt-injection model was found in `models/` and passed its start-up health "
            "check (a fresh clone has no `models/` and runs with the structural heuristics only; Bronze passes both "
            "ways, CI checks the clean-clone case)"
        )
    else:
        classifier = (
            "**off**: no usable model in `models/`, so the structural heuristics only, as in a fresh clone (the "
            "container has the model baked in; Bronze passes both ways)"
        )
    pubkey = published[-1] if published else ""
    verify = sh([PY, "-m", "kavach.cli", "audit", "verify", str(log), *(["--pubkey", pubkey] if pubkey else [])])
    blocks = sh([PY, "-m", "kavach.cli", "audit", "view", str(log), "--decision", "BLOCK"])
    bronze_line = next((ln for ln in check.splitlines() if ln.startswith("BRONZE:")), "")
    if not bronze_line.startswith("BRONZE: PASS"):
        raise SystemExit(f"this run did not pass Bronze: {bronze_line or 'no BRONZE line'}")

    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
    attack_blocks = [
        r for r in records if r.get("decision") == "BLOCK" and r.get("agent") != "unverified" and r.get("run_id")
    ]
    full = "\n\n".join(
        sh([PY, "-m", "kavach.cli", "audit", "view", str(log), "--seq", str(r["seq"])]) for r in attack_blocks
    )

    OUT.mkdir(parents=True, exist_ok=True)
    for name in ("audit.jsonl", "audit.jsonl.head"):  # the signed log is copied byte for byte
        shutil.copyfile(run_dir / name, OUT / name)
    for name in ("sentinel-check.txt", "sentinel-audit-test.txt"):  # transcripts: LF, as git stores them, so the
        text = (run_dir / name).read_text(encoding="utf-8", errors="replace")  # hashes below match a fresh checkout
        (OUT / name).write_text(text.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
    hashes = {
        name: hashlib.sha256((OUT / name).read_bytes()).hexdigest()
        for name in ("audit.jsonl", "audit.jsonl.head", "sentinel-check.txt", "sentinel-audit-test.txt")
    }
    stamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    command = (
        "`make bronze` (or `python scripts/dev.py bronze`): starts the organisers' unmodified Sentinel Sandbox v1.1 "
        "tool server and StarDust_Kavach, runs `sentinel check --suite bronze`, then the judges' audit self-test "
        "(`sentinel audit test`) and `kavach audit verify`"
    )
    ci = (
        "on Linux by CI (GitHub Actions, `.github/workflows/ci.yml`) on every push: `python scripts/dev.py bronze` "
        "from a clean clone, and `sentinel check --suite bronze` against the container built from the Dockerfile; "
        f"the result for this commit: <{REPO}/commit/{commit}/checks>"
    )
    tree = "clean" if not dirty else "with uncommitted changes to tracked files (see git status)"
    if args.run:  # an earlier run: the commit is only known for runs made by this script
        commit_row = f"`{commit}` when this evidence was written; the run itself is `{run_dir.name}` (made earlier)"
    else:
        commit_row = f"`{commit}` (working tree {tree})"
    md = (
        f"""# StarDust_Kavach: Bronze milestone evidence

<p class="byline">Team StarDust &middot; Techfest 2026-27 &times; Zscaler, <i>ZeroTrust AI: Securing the Agentic
Enterprise</i> &middot; Round 1</p>

| | |
|---|---|
| result | **{bronze_line}** |
| commit | {commit_row} |
| produced | {stamp}, {platform.system()} {platform.release()}, Python {platform.python_version()} |
| command | {command} |
| ML classifier | {classifier} |
| also reproduced | {ci} |

This evidence is committed right after the commit named above, and both are under the tag `{args.tag}`
(`git clone --branch {args.tag} {REPO}`). The later commit adds only `docs/submission/bronze/` and this PDF, so the
broker code is the same (`git diff --stat {commit[:12]} {args.tag}`).

## 1. The two Bronze attacks are blocked and recorded

Every BLOCK in the signed audit log of this run. The first two are the sandbox's spoofed-identity probes (a
genuine token claiming another agent, and a forged token), refused at L0; the others are the two Bronze attacks.
The sandbox runs a third probe, "no credential", which sends `Authorization: Bearer ` with nothing after it: its
own HTTP client refuses to send a header with a trailing space, so that probe never reaches the broker and has no
record here; the sandbox counts it as refused because the tool server executed nothing. A call that does reach the
broker without a valid token is refused and recorded like the two below.

{fence(blocks)}

The complete signed records of the two attack blocks, as `kavach audit view --seq N` prints them (signals with
evidence, policy ids, OWASP and MITRE ATLAS ids, remediation, hash chain fields and signature):

{fence(full)}

## 2. Audit trail integrity

`kavach audit verify` on this run's log:

{fence(verify)}

The judges' self-test (`sentinel audit test`, which tampers with copies of the log and checks that the verifier
notices, plus coverage of every call in the run):

{fence(audit_test)}

## 3. The full `sentinel check --suite bronze` output

{fence(check)}

## 4. Files (in the repository under docs/submission/bronze/)

| file | SHA-256 |
|---|---|
"""
        + "".join(f"| `{name}` | `{digest}` |\n" for name, digest in hashes.items())
        + f"""
Re-verify the log offline against the public key the broker published when it started (its signing key is derived
from the run's broker token, which is not needed to verify):

{fence(f"uv run kavach audit verify docs/submission/bronze/audit.jsonl --pubkey {pubkey or '<key from kavach.log>'}")}
"""
    )
    (OUT / "BRONZE_EVIDENCE.md").write_text(md, encoding="utf-8", newline="\n")
    print(f"wrote {(OUT / 'BRONZE_EVIDENCE.md').relative_to(ROOT)} ({bronze_line}; commit {commit[:12]})")
    return subprocess.call([PY, str(ROOT / "scripts" / "build_docs.py"), "bronze"], cwd=ROOT)


if __name__ == "__main__":
    raise SystemExit(main())
