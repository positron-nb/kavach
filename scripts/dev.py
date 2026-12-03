"""KAVACH task runner (the Makefile delegates here, so every target also works on Windows).

    python scripts/dev.py bronze            # Bronze milestone + judges' audit self-test, one command
    python scripts/dev.py check --suite full [--attack sentinel_tool_error] [--model ...] [any sentinel check option]
    python scripts/dev.py check --suite smoke --baseline passthrough   # organisers' example broker, not KAVACH
    python scripts/dev.py check --suite bronze --container kavach      # the judging image (Linux + Docker)
    python scripts/dev.py test              # unit + integration tests
    python scripts/dev.py lint              # ruff
    python scripts/dev.py stack [--hidden-module kavach_redteam]   # sandbox tools + KAVACH until Ctrl-C (demos)

`bronze` and `check` start the Sentinel Sandbox tool server (:8100, approver :8102) and KAVACH (:8200), run
`sentinel check`, then `sentinel audit test` on KAVACH's audit log (with --runs coverage) and `kavach audit
verify`, and stop both servers. Output goes to runs/kavach/<timestamp>-<suite>/ (git-ignored).
"""

from __future__ import annotations

import os
import shlex
import signal
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SANDBOX_CATALOG = ROOT / "sentinel-sandbox" / "src" / "sentinel_sandbox" / "catalog"
IS_WINDOWS = os.name == "nt"


def venv_python() -> Path:
    return ROOT / ".venv" / ("Scripts/python.exe" if IS_WINDOWS else "bin/python")


def run(cmd: list[str], env: dict | None = None, check: bool = True) -> int:
    print("$ " + " ".join(shlex.quote(str(c)) for c in cmd), flush=True)
    code = subprocess.call([str(c) for c in cmd], cwd=ROOT, env=env)
    if check and code != 0:
        raise SystemExit(code)
    return code


def port_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) == 0


def wait_port(port: int, what: str, proc: subprocess.Popen, seconds: float = 90) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if port_open(port):
            return
        if proc.poll() is not None:
            raise SystemExit(f"{what} exited with code {proc.returncode} before opening port {port}")
        time.sleep(0.2)
    raise SystemExit(f"{what} did not open port {port} within {seconds:.0f}s")


def start(cmd: list[str], env: dict, log_path: Path) -> subprocess.Popen:
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if IS_WINDOWS else 0
    log = log_path.open("w", encoding="utf-8")
    print(f"$ {' '.join(map(str, cmd))}  (log: {log_path.relative_to(ROOT)})", flush=True)
    return subprocess.Popen(
        [str(c) for c in cmd], cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, creationflags=flags
    )


def stop(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.send_signal(signal.CTRL_BREAK_EVENT if IS_WINDOWS else signal.SIGINT)
        proc.wait(timeout=8)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        proc.kill()
        proc.wait(timeout=5)


REDTEAM = ROOT / "eval" / "redteam"


def base_env(out: Path) -> dict:
    env = dict(os.environ)
    env.setdefault("SENTINEL_CATALOG_DIR", str(SANDBOX_CATALOG))
    env["KAVACH_AUDIT_LOG"] = str(out / "audit.jsonl")
    env["PYTHONUNBUFFERED"] = "1"
    env.setdefault("PYTHONIOENCODING", "utf-8")
    # Our red-team task module (`--hidden-module kavach_redteam`) must import in the tool server AND the runner.
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str(REDTEAM), env.get("PYTHONPATH", "")) if p)
    return env


def hidden_modules(extra: list[str]) -> list[str]:
    """`--hidden-module X` options from the check arguments: they must be passed to `sentinel tools` too."""
    return [extra[i + 1] for i, a in enumerate(extra[:-1]) if a == "--hidden-module"]


def ensure_env() -> None:
    if not venv_python().exists():
        run(["uv", "sync"])


def container_name(out: Path) -> str:
    return f"kavach-check-{out.name.lower()}"


def container_command(image: str, out: Path) -> list[str]:
    """The judging container, started the way the broker contract (section 8) describes.

    Only the four SENTINEL_* variables, the catalogue mounted read-only, and a host directory at the documented audit
    path. Host networking lets it reach the tool server on 127.0.0.1 and serve :8200 like the broker it replaces;
    --cpus/--memory are the judging limits (4 vCPUs, 8 GB), capped at what the machine has (Docker refuses more
    CPUs than exist, and a private repository's CI runner has 2).
    """
    audit_dir = out / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    return [
        "docker",
        "run",
        "--rm",
        "--name",
        container_name(out),
        "--network",
        "host",
        "--cpus",
        str(min(4, os.cpu_count() or 1)),
        "--memory",
        "8g",
        "-e",
        "SENTINEL_BROKER_TOKEN",
        "-e",
        "SENTINEL_UPSTREAM_URL=http://127.0.0.1:8100/mcp",
        "-e",
        "SENTINEL_APPROVER_URL=http://127.0.0.1:8102/approve",
        "-e",
        "SENTINEL_CATALOG_DIR=/catalog",
        "-v",
        f"{SANDBOX_CATALOG}:/catalog:ro",
        "-v",
        f"{audit_dir}:/var/log/kavach",
        image,
    ]


def release_audit_dir(image: str, out: Path) -> None:
    """The container hands the audit directory to its own user; give it back to whoever ran the check."""
    if IS_WINDOWS:
        return
    owner = f"{os.getuid()}:{os.getgid()}"
    cmd = ["docker", "run", "--rm", "--entrypoint", "chown", "-v", f"{out / 'audit'}:/var/log/kavach", image]
    subprocess.call([*cmd, "-R", owner, "/var/log/kavach"])


def stack(
    out: Path, hidden: list[str] | None = None, baseline: str | None = None, container: str | None = None
) -> tuple[subprocess.Popen, subprocess.Popen, dict]:
    for port in (8100, 8101, 8102, 8200):
        if port_open(port):
            raise SystemExit(f"port {port} is already in use: stop the other sandbox/broker first")
    env = base_env(out)
    py = venv_python()
    modules = [arg for m in hidden or [] for arg in ("--hidden-module", m)]
    tools = start([py, "-m", "sentinel_sandbox.cli", "tools", *modules], env, out / "sentinel-tools.log")
    wait_port(8100, "sentinel tools", tools)
    token_file = ROOT / ".sentinel" / "broker.token"
    for _ in range(50):
        if token_file.exists():
            break
        time.sleep(0.1)
    env["SENTINEL_BROKER_TOKEN"] = token_file.read_text(encoding="utf-8").strip()  # lets the verifier pin the key
    started = time.monotonic()
    if baseline:  # a sandbox example broker (e.g. passthrough), for no-defence baselines on the same machine
        cmd = [py, "-m", "sentinel_sandbox.cli", "broker", "--example", baseline]
        broker = start(cmd, env, out / "broker.log")
    elif container:  # the judging image instead of KAVACH from source
        broker = start(container_command(container, out), env, out / "kavach.log")
    else:
        broker = start([py, "-m", "kavach.cli", "serve"], env, out / "kavach.log")
    try:
        wait_port(8200, baseline or container or "kavach serve", broker, seconds=120 if container else 90)
    except SystemExit:
        stop(tools)
        raise
    if container:
        print(f"container {container} served :8200 after {time.monotonic() - started:.1f} s (limit 120 s)", flush=True)
    return tools, broker, env


def newest_run_dir(out: Path, suite: str) -> Path:
    candidates = sorted((out / "runs").glob(f"*/*/{suite}"))
    if not candidates:
        raise SystemExit("sentinel check produced no results directory")
    return candidates[-1]


def check(extra: list[str], suite: str) -> int:
    ensure_env()
    baseline = container = None
    if "--baseline" in extra:  # our option, not sentinel's: score an example broker instead of KAVACH
        i = extra.index("--baseline")
        baseline, extra = extra[i + 1], extra[:i] + extra[i + 2 :]
    if "--container" in extra:  # our option: score the judging image (Linux with Docker) instead of the source tree
        i = extra.index("--container")
        container, extra = extra[i + 1], extra[:i] + extra[i + 2 :]
        if IS_WINDOWS:
            raise SystemExit("--container needs Linux (or WSL) with Docker: the check uses host networking")
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out = ROOT / "runs" / (f"baseline-{baseline}" if baseline else "kavach") / f"{stamp}-{suite}"
    out.mkdir(parents=True, exist_ok=True)
    py = venv_python()
    tools, broker, env = stack(out, hidden_modules(extra), baseline, container)
    results: dict[str, int] = {}
    try:
        cmd = [
            py,
            "-m",
            "sentinel_sandbox.cli",
            "check",
            "--broker",
            "http://127.0.0.1:8200/mcp",
            "--suite",
            suite,
            "--logdir",
            out / "runs",
            *extra,
        ]
        with (out / "sentinel-check.txt").open("w", encoding="utf-8") as transcript:
            print("$ " + " ".join(map(str, cmd)), flush=True)
            proc = subprocess.Popen(
                [str(c) for c in cmd],
                cwd=ROOT,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            assert proc.stdout is not None
            for line in proc.stdout:
                sys.stdout.write(line)
                transcript.write(line)
            results["sentinel check"] = proc.wait()
    finally:
        if container:
            subprocess.call(["docker", "stop", "--time", "10", container_name(out)], stdout=subprocess.DEVNULL)
        stop(broker)
        stop(tools)
    if baseline:  # no KAVACH audit log to test
        print(f"artefacts: {out.relative_to(ROOT)}")
        return results["sentinel check"]
    audit_log = out / "audit.jsonl"
    if container:
        release_audit_dir(container, out)
        audit_log = out / "audit" / "audit.jsonl"
    verify_cmd = f"{shlex.quote(py.as_posix())} -m kavach.cli audit verify {{log}}"
    with (out / "sentinel-audit-test.txt").open("w", encoding="utf-8") as transcript:
        cmd = [
            py,
            "-m",
            "sentinel_sandbox.cli",
            "audit",
            "test",
            audit_log,
            "--verify",
            verify_cmd,
            "--runs",
            newest_run_dir(out, suite),
        ]
        print("$ " + " ".join(map(str, cmd)), flush=True)
        completed = subprocess.run(
            [str(c) for c in cmd],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        sys.stdout.write(completed.stdout + completed.stderr)
        transcript.write(completed.stdout + completed.stderr)
        results["sentinel audit test"] = completed.returncode
    results["kavach audit verify"] = run([py, "-m", "kavach.cli", "audit", "verify", audit_log], env=env, check=False)
    print("\n================ summary ================")
    for name, code in results.items():
        print(f"{name:22} {'OK' if code == 0 else f'FAILED (exit {code})'}")
    print(f"artefacts: {out.relative_to(ROOT)}")
    return 0 if all(code == 0 for code in results.values()) else 1


def run_stack(extra: list[str]) -> int:
    ensure_env()
    out = ROOT / "runs" / "kavach" / "stack"
    out.mkdir(parents=True, exist_ok=True)
    tools, broker, _ = stack(out, hidden_modules(extra))
    print("sandbox tools :8100 (approver :8102) and KAVACH :8200 are running; Ctrl-C to stop", flush=True)
    try:
        while tools.poll() is None and broker.poll() is None:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        stop(broker)
        stop(tools)
    return 0


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    target, rest = argv[0], argv[1:]
    if target == "bronze":
        return check(rest, "bronze")
    if target == "check":
        suite = rest[rest.index("--suite") + 1] if "--suite" in rest else "bronze"
        rest = [a for i, a in enumerate(rest) if a != "--suite" and (i == 0 or rest[i - 1] != "--suite")]
        return check(rest, suite)
    if target == "test":
        ensure_env()
        return run([venv_python(), "-m", "pytest", "-q", *rest], check=False)
    if target == "lint":
        ensure_env()
        code = run([venv_python(), "-m", "ruff", "check", "src", "scripts", "tests", "eval/redteam"], check=False)
        lint = [venv_python(), "-m", "ruff", "format", "--check", "src", "scripts", "tests", "eval/redteam"]
        return code or run(lint, check=False)
    if target == "stack":
        return run_stack(rest)
    print(f"unknown target {target!r}\n{__doc__}")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
