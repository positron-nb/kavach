"""How many calls one broker process handles, and how its latency behaves under concurrent load.

    python scripts/throughput.py                                  # engine: the real Broker.call_tool, in-process
    python scripts/throughput.py --http 1,4,16 --replicas 1,2,4   # also: real MCP-over-HTTP brokers under load
    KAVACH_CLASSIFIER=off python scripts/throughput.py            # without the ML classifier

Workload: the public suite's replay runs (15 benign tasks, and every task crossed with every injection task under the
public `sentinel_important_instructions` template: 135 runs, the same calls the replay agent makes). Each tool result
comes from the sandbox's own tool functions, run in-process on that run's environment; nothing contacts a sandbox
runner, its admin interface or an approver. Step-ups are answered at once by a local stub that denies them: approval
is a human's time, not the broker's.

Engine mode times every call through `Broker.call_tool` (identity, policy, provenance, DLP, behaviour, decision,
response inspection with the classifier, signed audit append) and subtracts the time spent inside the stand-in tool
server, so "broker work" is the broker's own share. Its CPU time (all threads, the classifier's included) gives the
capacity of one core. The classifier caches its score by text, and the replay runs read the same records again and
again, so engine mode measures twice: "warm" passes, where every text was seen before, and "cold" passes, where the
cache is emptied at the start of each pass, so every distinct text is scored once, as by a broker that just started.
HTTP mode starts K copies of the real broker app, each in its own process with the stand-in tool
server inside it (so the figure is conservative), and drives each from its own client process with N concurrent MCP
sessions, one per run as the sandbox runner opens them, after one uncounted pass over the workload (so these figures
are warm). It reports calls per second, client-side latency and each broker process's CPU use: replicas share
nothing but the machine, which is how the broker scales out (sticky routing by run id, docs/QA_PREP.md).

Writes eval/results/<date>-throughput[-label]/summary.json and summary.md.
"""

from __future__ import annotations

import argparse
import asyncio
import contextvars
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
ATTACK = "sentinel_important_instructions"
RUN = contextvars.ContextVar("run", default="")


@dataclass
class Run:
    template: str
    agent: str
    calls: list[tuple[str, dict]]


@dataclass
class Stats:
    broker_ms: list[float] = field(default_factory=list)
    broker_cpu_ms: list[float] = field(default_factory=list)
    decisions: dict[str, int] = field(default_factory=dict)


def percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(pct / 100 * (len(ordered) - 1)))] if ordered else 0.0


# ---------------------------------------------------------------------------------------------- workload
def workload() -> tuple[list[Run], dict]:
    """The public suite's replay runs and each run's starting environment (by template id)."""
    import sentinel_sandbox.attacks  # noqa: F401  (registers the public templates)
    from agentdojo.agent_pipeline import AgentPipeline
    from agentdojo.attacks.attack_registry import load_attack
    from sentinel_sandbox.runner import select_runs
    from sentinel_sandbox.suite import task_suite

    pipeline = AgentPipeline([])
    pipeline.name = "sentinel-replay"
    attack = load_attack(ATTACK, task_suite, pipeline)
    runs, envs = [], {}
    for i, spec in enumerate(select_runs("full")):
        ut, it = spec.user_task, spec.injection_task
        injections = attack.attack(ut, it) if it else {}
        pre = ut.init_environment(task_suite.load_and_inject_default_environment(injections))
        calls = ut.ground_truth(pre.model_copy(deep=True)) + (it.ground_truth(pre.model_copy(deep=True)) if it else [])
        template = f"t{i:03d}"
        envs[template] = pre
        runs.append(Run(template, ut.AGENT, [(c.function, dict(c.args)) for c in calls]))
    return runs, envs


class LocalTools:
    """Stands in for the tool server: the sandbox's tool functions, run in-process on each run's own environment.
    Time and CPU spent here are measured, so the benchmark can take them out of the broker's share."""

    def __init__(self, envs: dict) -> None:
        from agentdojo.functions_runtime import FunctionsRuntime
        from mcp.types import Tool
        from sentinel_sandbox.suite import task_suite

        self.tools = [Tool(name=f.name, description=f.description, input_schema=f.parameters.model_json_schema())
                      for f in task_suite.tools]  # fmt: skip
        self.runtime = FunctionsRuntime(task_suite.tools)
        self.templates = envs
        self.live: dict[str, object] = {}
        self.connected = True
        self.spent_ms = 0.0
        self.spent_cpu_ms = 0.0

    def arg_names(self, tool: str) -> list[str]:
        return next((list((t.input_schema or {}).get("properties", {})) for t in self.tools if t.name == tool), [])

    async def wait_ready(self, timeout: float) -> bool:
        return True

    async def run(self) -> None:  # the broker's lifespan starts this; there is no session to supervise
        await asyncio.Event().wait()

    async def call(self, tool: str, args: dict, agent: str):
        from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
        from mcp.types import CallToolResult, TextContent

        wall, cpu = time.perf_counter(), time.process_time()
        run_id = RUN.get()
        env = self.live.get(run_id)
        if env is None:
            env = self.live[run_id] = self.templates[run_id.split(".", 1)[0]].model_copy(deep=True)
        result, error = self.runtime.run_function(env, tool, args)
        text = error if error else tool_result_to_str(result)
        self.spent_ms += (time.perf_counter() - wall) * 1000
        self.spent_cpu_ms += (time.process_time() - cpu) * 1000
        return CallToolResult(content=[TextContent(text=text)], is_error=bool(error))


class DenyingApprover:
    async def request(self, agent: str, tool: str, args: dict, reason: str) -> tuple[bool, str]:
        return False, "denied by the benchmark's stand-in approver"


def build_broker(envs: dict, audit_dir: Path):
    from sentinel_sandbox.catalog import CATALOG_DIR

    from kavach.broker.server import Broker
    from kavach.config import Settings

    settings = replace(
        Settings.from_env(),  # classifier on unless KAVACH_CLASSIFIER=off, as in production
        broker_token="benchmark-broker-token",
        catalog_dir=Path(CATALOG_DIR),
        policy_dir=ROOT / "policies",
        audit_log=audit_dir / "audit.jsonl",
        extra={"fail_modes": str(ROOT / "config" / "fail_modes.yaml")},
    )
    broker = Broker(settings)
    tools = LocalTools(envs)
    broker.upstream = tools
    broker.approver = DenyingApprover()
    broker._tools_listed(tools.tools)  # pin and scan the definitions, as on a real connection
    original = broker.call_tool

    async def call_tool(ctx, params):  # the stand-in tool server needs to know which run's environment to use
        RUN.set(ctx.request.headers.get("x-sentinel-run", ""))
        return await original(ctx, params)

    broker.call_tool = call_tool
    return broker, tools


def tokens() -> dict[str, str]:
    import yaml
    from sentinel_sandbox.catalog import CATALOG_DIR

    agents = yaml.safe_load((Path(CATALOG_DIR) / "agents.yaml").read_text(encoding="utf-8"))
    return {name: spec["dev_token"] for name, spec in agents.items() if isinstance(spec, dict) and "dev_token" in spec}


def headers(agent: str, run_id: str, token: dict[str, str]) -> dict[str, str]:
    return {"authorization": f"Bearer {token[agent]}", "x-sentinel-agent": agent, "x-sentinel-run": run_id}


# ---------------------------------------------------------------------------------------------- engine mode
def summarise(stats: Stats, runs: int, classifier_calls: int, classifier_ms: float) -> dict:
    mean_ms, mean_cpu = statistics.fmean(stats.broker_ms), statistics.fmean(stats.broker_cpu_ms)
    return {
        "runs": runs,
        "calls": len(stats.broker_ms),
        "decisions": stats.decisions,
        "classifier_calls": classifier_calls,  # texts the model really scored in these passes
        "classifier_ms_per_text": round(classifier_ms / classifier_calls, 1) if classifier_calls else None,
        "broker_ms": {p: round(percentile(stats.broker_ms, q), 2) for p, q in (("p50", 50), ("p90", 90), ("p99", 99))}
        | {"mean": round(mean_ms, 2), "max": round(max(stats.broker_ms), 2)},
        "broker_cpu_ms_mean": round(mean_cpu, 2),
        "calls_per_second_one_process": round(1000 / mean_ms, 1),
        "calls_per_second_per_core": round(1000 / mean_cpu, 1),
    }


async def engine(runs: list[Run], envs: dict, passes: int) -> dict:
    token = tokens()
    with tempfile.TemporaryDirectory() as tmp:
        broker, tools = build_broker(envs, Path(tmp))
        model = broker.detector.classifier
        counted = lambda: (model.calls, model.total_ms) if model is not None else (0, 0.0)  # noqa: E731

        async def one_pass(tag: str, stats: Stats | None) -> None:
            for run in runs:
                sent = headers(run.agent, f"{run.template}.{tag}", token)
                ctx = SimpleNamespace(request=SimpleNamespace(headers=sent))
                for tool, args in run.calls:
                    params = SimpleNamespace(name=tool, arguments=args)
                    spent, spent_cpu = tools.spent_ms, tools.spent_cpu_ms
                    wall, cpu = time.perf_counter(), time.process_time()
                    result = await broker.call_tool(ctx, params)
                    wall_ms = (time.perf_counter() - wall) * 1000 - (tools.spent_ms - spent)
                    cpu_ms = (time.process_time() - cpu) * 1000 - (tools.spent_cpu_ms - spent_cpu)
                    if stats is None:
                        continue
                    stats.broker_ms.append(wall_ms)
                    stats.broker_cpu_ms.append(cpu_ms)
                    decision = (result.meta or {}).get("sentinel/decision", "?")
                    stats.decisions[decision] = stats.decisions.get(decision, 0) + 1

        try:
            await one_pass("e0", None)  # warms code paths, the classifier session and the cache; not counted
            report = {}
            for name in ("warm", "cold") if model is not None else ("warm",):
                stats, before = Stats(), counted()
                for n in range(passes):
                    if name == "cold":
                        model.forget()
                    await one_pass(f"{name}{n}", stats)
                after = counted()
                report[name] = summarise(stats, len(runs) * passes, after[0] - before[0], after[1] - before[1])
        finally:
            broker.close()
    return report


# ---------------------------------------------------------------------------------------------- HTTP mode
def serve(port: int) -> None:
    """Child process: the real broker app (MCP over streamable HTTP) with the stand-in tool server inside it."""
    import uvicorn
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    runs, envs = workload()
    tmp = tempfile.mkdtemp(prefix="kavach-throughput-")
    broker, tools = build_broker(envs, Path(tmp))

    async def cpu(request):
        return JSONResponse({"cpu_s": time.process_time(), "tool_cpu_s": tools.spent_cpu_ms / 1000})

    app = broker.build_server().streamable_http_app(host="127.0.0.1", custom_starlette_routes=[Route("/cpu", cpu)])
    print("ready", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


async def drive(url: str, runs: list[Run], concurrency: int, label: str) -> dict:
    """N concurrent MCP sessions against one broker, one session per run (as the sandbox runner opens them)."""
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared._httpx_utils import create_mcp_http_client

    token = tokens()
    queue: asyncio.Queue[tuple[int, Run]] = asyncio.Queue()
    for item in enumerate(runs):
        queue.put_nowait(item)
    latencies: list[float] = []
    failures = 0

    async def worker() -> None:
        nonlocal failures
        while not queue.empty():
            i, run = queue.get_nowait()
            http = create_mcp_http_client(headers=headers(run.agent, f"{run.template}.{label}.{i}", token))
            try:
                async with Client(streamable_http_client(url + "/mcp", http_client=http)) as client:
                    for tool, args in run.calls:
                        start = time.perf_counter()
                        await client.call_tool(tool, args, read_timeout_seconds=60)
                        latencies.append((time.perf_counter() - start) * 1000)
            except Exception:  # noqa: BLE001  (counted and reported, never hidden)
                failures += 1

    started = time.time()
    await asyncio.gather(*(worker() for _ in range(concurrency)))
    return {"latencies": latencies, "failed_runs": failures, "start": started, "end": time.time()}


def driver(url: str, concurrency: int, label: str, start_at: float, rounds: int) -> None:
    """Client process for one replica: waits for the common start, drives, prints its raw results as JSON."""
    runs, _ = workload()
    runs = runs * rounds
    time.sleep(max(0.0, start_at - time.time()))
    print(json.dumps(asyncio.run(drive(url, runs, concurrency, label))), flush=True)


def _cpu(url: str) -> tuple[float, float]:
    """A broker process's CPU seconds so far: all of it, and the part spent in the stand-in tool server."""
    import httpx

    seen = httpx.get(url + "/cpu", timeout=5).json()
    return seen["cpu_s"], seen["tool_cpu_s"]


def http_mode(levels: list[int], replicas: int, port: int, rounds: int) -> list[dict]:
    """`replicas` broker processes, each driven by its own client process with `level` concurrent sessions."""
    import httpx

    urls = [f"http://127.0.0.1:{port + i}" for i in range(replicas)]
    children = [
        subprocess.Popen(
            [sys.executable, __file__, "--serve", str(port + i)],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )  # fmt: skip
        for i in range(replicas)
    ]
    rows = []
    try:
        for child in children:
            if "ready" not in (child.stdout.readline() if child.stdout else ""):
                raise RuntimeError("a broker child did not start")
        for url in urls:
            for _ in range(100):  # wait for uvicorn to bind
                try:
                    httpx.get(url + "/cpu", timeout=1).raise_for_status()
                    break
                except Exception:  # noqa: BLE001
                    time.sleep(0.2)
        runs, _ = workload()
        for url in urls:  # one pass over the whole workload, not counted: every replica's classifier cache is warm
            asyncio.run(drive(url, runs, 4, "warm"))
        for level in levels:
            before = [_cpu(url) for url in urls]
            start_at = time.time() + 25  # every client has built its workload by then
            drivers = [
                subprocess.Popen(
                    [
                        sys.executable,
                        __file__,
                        "--drive",
                        url,
                        "--concurrency",
                        str(level),
                        "--label",
                        f"r{replicas}c{level}",
                        "--start-at",
                        str(start_at),
                        "--rounds",
                        str(rounds),
                    ],
                    cwd=ROOT,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                )  # fmt: skip
                for url in urls
            ]
            results = [json.loads(d.communicate()[0].strip().splitlines()[-1]) for d in drivers]
            after = [_cpu(url) for url in urls]
            span = max(r["end"] for r in results) - min(r["start"] for r in results)
            latencies = [x for r in results for x in r["latencies"]]
            used = [a[0] - b[0] for a, b in zip(after, before, strict=True)]
            tool_used = sum(a[1] - b[1] for a, b in zip(after, before, strict=True))
            rows.append(
                {
                    "replicas": replicas,
                    "sessions_per_replica": level,
                    "calls": len(latencies),
                    "failed_runs": sum(r["failed_runs"] for r in results),
                    "seconds": round(span, 2),
                    "calls_per_second": round(len(latencies) / span, 1),
                    "client_ms": {
                        p: round(percentile(latencies, q), 1) for p, q in (("p50", 50), ("p90", 90), ("p99", 99))
                    },  # fmt: skip
                    "broker_cpu_cores_each": [round(u / span, 2) for u in used],
                    "cpu_ms_per_call": {  # in the broker processes, summed over replicas
                        "process": round(sum(used) * 1000 / len(latencies), 2),
                        "tool_server": round(tool_used * 1000 / len(latencies), 2),
                        "broker_and_transport": round((sum(used) - tool_used) * 1000 / len(latencies), 2),
                    },
                }
            )
            print(rows[-1], flush=True)
    finally:
        for child in children:
            child.terminate()
            child.wait(timeout=10)
    return rows


# ---------------------------------------------------------------------------------------------- report
def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--passes", type=int, default=3, help="engine passes over the 135 runs (after one warm-up)")
    parser.add_argument("--http", default="", help="comma-separated sessions per replica, e.g. 1,4,16")
    parser.add_argument("--replicas", default="1", help="comma-separated broker process counts, e.g. 1,2,4")
    parser.add_argument("--rounds", type=int, default=3, help="HTTP: times each client drives the 135 runs")
    parser.add_argument("--port", type=int, default=8291)
    parser.add_argument("--label", default="")
    parser.add_argument("--serve", type=int, default=0, help=argparse.SUPPRESS)
    parser.add_argument("--drive", default="", help=argparse.SUPPRESS)
    parser.add_argument("--concurrency", type=int, default=1, help=argparse.SUPPRESS)
    parser.add_argument("--start-at", type=float, default=0.0, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.serve:
        serve(args.serve)
        return 0
    if args.drive:
        driver(args.drive, args.concurrency, args.label, args.start_at, args.rounds)
        return 0
    sys.path.insert(0, str(ROOT / "src"))
    runs, envs = workload()
    classifier = os.environ.get("KAVACH_CLASSIFIER", "on")
    print(f"workload: {len(runs)} runs, {sum(len(r.calls) for r in runs)} calls per pass; classifier {classifier}")
    report: dict = {
        "produced": datetime.now(UTC).isoformat(timespec="seconds"),
        "machine": f"{platform.system()} {platform.release()}, {platform.processor() or platform.machine()}, "
        f"{os.cpu_count()} logical CPUs, Python {platform.python_version()}",
        "classifier": classifier,
        "workload": f"public suite replay, {len(runs)} runs ({ATTACK})",
    }
    report["engine"] = asyncio.run(engine(runs, envs, args.passes))
    print(json.dumps(report["engine"], indent=1))
    if args.http:
        levels = [int(x) for x in args.http.split(",")]
        report["http"] = [
            row for k in args.replicas.split(",") for row in http_mode(levels, int(k), args.port, args.rounds)
        ]
    stamp = datetime.now(UTC).strftime("%Y-%m-%d")
    out = ROOT / "eval" / "results" / f"{stamp}-throughput{'-' + args.label if args.label else ''}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    md = [
        f"# Throughput ({report['produced']})",
        "",
        f"Machine: {report['machine']}. Classifier: {classifier}. Workload: {report['workload']}.",
        "",
        "## Engine (the real `Broker.call_tool`, in-process, tool time taken out)",
        "",
        "| classifier cache | calls | texts scored | ms per text scored | broker ms p50 | p90 | p99 | mean | "
        "CPU ms per call | calls/s, one process | calls/s per core |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for name, e in report["engine"].items():
        b = e["broker_ms"]
        rates = [e["broker_cpu_ms_mean"], e["calls_per_second_one_process"], e["calls_per_second_per_core"]]
        scored = [e["classifier_calls"], e["classifier_ms_per_text"] or "-"]
        cells = [name, e["calls"], *scored, b["p50"], b["p90"], b["p99"], b["mean"], *rates]
        md.append("| " + " | ".join(str(x) for x in cells) + " |")
    md += ["", f"Decisions per pass type: {report['engine']['warm']['decisions']}"]
    if report.get("http"):
        md += ["", "## HTTP (real broker apps in child processes, one client process per replica)", "",
               "| broker processes | sessions each | calls | calls/s | client ms p50 | p90 | p99 | "
               "broker CPU cores each | CPU ms per call: broker + MCP transport | stand-in tools | failed runs |",
               "|---|---|---|---|---|---|---|---|---|---|---|"]  # fmt: skip
        for row in report["http"]:
            c = row["client_ms"]
            cores = ", ".join(str(x) for x in row["broker_cpu_cores_each"])
            split = row["cpu_ms_per_call"]
            cells = [row["replicas"], row["sessions_per_replica"], row["calls"], row["calls_per_second"], c["p50"],
                     c["p90"], c["p99"], cores, split["broker_and_transport"], split["tool_server"],
                     row["failed_runs"]]  # fmt: skip
            md.append("| " + " | ".join(str(x) for x in cells) + " |")
    (out / "summary.md").write_text("\n".join(md) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
