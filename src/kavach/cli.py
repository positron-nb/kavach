"""`kavach` command line: run the broker, verify and read the audit log, check policies."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from dataclasses import replace
from pathlib import Path

from kavach import __version__


def _serve(args: argparse.Namespace) -> int:
    from kavach.broker.server import serve
    from kavach.config import Settings

    settings = Settings.from_env()
    if args.host:
        settings = replace(settings, host=args.host)
    if args.port:
        settings = replace(settings, port=args.port)
    fail_modes = os.environ.get("KAVACH_FAIL_MODES", "config/fail_modes.yaml")
    settings = replace(settings, extra={**settings.extra, "fail_modes": fail_modes})
    logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    from kavach import runtime

    started_as = runtime.drop_privileges(settings.audit_log, os.environ.get("KAVACH_RUN_AS", ""))
    if started_as:
        logging.getLogger("kavach.runtime").warning(started_as)
    audit_log, problem = runtime.writable_audit_path(settings.audit_log)
    if problem:
        logging.getLogger("kavach.runtime").critical(problem)
        settings = replace(settings, audit_log=audit_log)
    try:
        asyncio.run(serve(settings))
    except KeyboardInterrupt:
        pass
    return 0


def _verify(args: argparse.Namespace) -> int:
    from kavach.audit.verify import render, verify

    path = Path(args.log)
    try:
        report = verify(path, pubkey=args.pubkey, require_head=args.require_head)
    except (OSError, ValueError) as e:
        print(f"kavach audit verify: cannot read {path}: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(
            json.dumps(
                {
                    "ok": report.ok,
                    "records": report.records,
                    "key_id": report.key_id,
                    "key_source": report.key_source,
                    "warnings": report.warnings,
                    "problems": [p.__dict__ for p in report.problems],
                    "merkle_root": report.merkle_root,
                },
                indent=2,
            )
        )
    else:
        print(render(report))
    return 0 if report.ok else 1


def _view(args: argparse.Namespace) -> int:
    from kavach.audit.view import explain, table

    path = Path(args.log)
    if args.seq is not None:
        print(explain(path, args.seq))
    else:
        print(table(path, decision=args.decision, run=args.run, last=args.last, colour=args.color))
    return 0


def _export(args: argparse.Namespace) -> int:
    from kavach.audit.export import export

    events = export(Path(args.log), args.format)
    out = open(args.out, "w", encoding="utf-8", newline="\n") if args.out else sys.stdout  # noqa: SIM115
    try:
        if args.array:
            json.dump(list(events), out, ensure_ascii=False, indent=1)
            out.write("\n")
        else:
            for event in events:
                out.write(json.dumps(event, ensure_ascii=False) + "\n")
    finally:
        if args.out:
            out.close()
    return 0


def _prove(args: argparse.Namespace) -> int:
    from kavach.audit.proof import prove

    try:
        proof = prove(Path(args.log), args.seq)
    except (OSError, ValueError, json.JSONDecodeError) as e:
        print(f"kavach audit prove: {e}", file=sys.stderr)
        return 1
    text = json.dumps(proof, ensure_ascii=False, indent=1) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8", newline="\n")
        print(f"proof for record {args.seq} ({len(proof['audit_path'])} path hashes, tree of {proof['tree_size']}) "
              f"written to {args.out}")  # fmt: skip
    else:
        sys.stdout.write(text)
    return 0


def _check_proof(args: argparse.Namespace) -> int:
    from kavach.audit.proof import check

    try:
        proof = json.loads(Path(args.proof).read_text(encoding="utf-8"))
        result = check(proof, args.pubkey)
    except (OSError, ValueError) as e:
        print(f"kavach audit check-proof: cannot read {args.proof}: {e}", file=sys.stderr)
        return 2
    record = proof.get("record") or {}
    what = f"record {record.get('seq')}: {record.get('decision')} {record.get('agent')} -> {record.get('tool')}"
    if result.ok:
        print(f"proof OK  {what}\n  is in the signed log of {proof['tree_size']} records (Merkle root "
              f"{proof['head']['merkle_root'][:16]}...), key {result.key_id} ({result.key_source})")  # fmt: skip
        return 0
    print(f"proof INVALID  {what}")
    for problem in result.problems:
        print(f"  - {problem}")
    return 1


def _pubkey(args: argparse.Namespace) -> int:
    from kavach.audit.keys import derive_signer
    from kavach.config import Settings

    settings = Settings.from_env()
    material = settings.audit_key or settings.broker_token
    if not material:
        print("no key material: set SENTINEL_BROKER_TOKEN or KAVACH_AUDIT_KEY", file=sys.stderr)
        return 2
    signer = derive_signer(material, "env")
    print(signer.public_b64 if args.raw else f"{signer.key_id} {signer.public_b64}")
    return 0


def _match(args: argparse.Namespace) -> int:
    """Which records hold a given value among their withheld arguments (needs the audit key material)."""
    from kavach.audit.keys import derive_redaction_key
    from kavach.audit.redact import MARK, digest
    from kavach.config import Settings

    settings = Settings.from_env()
    material = settings.audit_key or settings.broker_token
    if not material:
        print("no key material: set SENTINEL_BROKER_TOKEN or KAVACH_AUDIT_KEY", file=sys.stderr)
        return 2
    needle = MARK + digest(args.value, derive_redaction_key(material))
    found = 0
    with open(args.log, encoding="utf-8") as fh:
        for line in fh:
            if needle in line:
                record = json.loads(line)
                names = [k for k, v in (record.get("args") or {}).items() if needle in str(v)]
                print(
                    f"#{record['seq']} {record['ts']} {record['agent']} {record['tool']} {record['decision']}: {names}"
                )
                found += 1
    print(f"{found} record(s) hold this value among their withheld arguments", file=sys.stderr)
    return 0 if found else 1


def _dashboard(args: argparse.Namespace) -> int:
    import uvicorn

    from kavach.dashboard import build_app

    print(f"KAVACH SOC dashboard on http://{args.host}:{args.port}  (reading {args.log}, read-only)")
    uvicorn.run(build_app(Path(args.log)), host=args.host, port=args.port, log_level="warning")
    return 0


def _policy_check(args: argparse.Namespace) -> int:
    from kavach.policy import PolicyError, load_bundle

    try:
        bundle = load_bundle(Path(args.dir))
    except (PolicyError, OSError) as e:
        print(f"policy INVALID: {e}", file=sys.stderr)
        return 1
    compiled = bundle.cedar.compiled if bundle.cedar is not None else None
    cedar = (
        f"; compiled to Cedar: {len(compiled.guardrail_ids)} guardrail and {len(compiled.obligation_ids)} "
        "obligation policies, schema-validated"
        if compiled
        else "; Cedar unavailable (reference evaluator)"
    )
    print(
        f"policy OK {bundle.version}: {len(bundle.profiles)} agent profiles "
        f"({', '.join(sorted(bundle.profiles))}), {len(bundle.resource_rules)} resource rules{cedar}"
    )
    return 0


HEADER = "// GENERATED by `kavach policy compile` from policies/*.yaml. Do not edit: edit the YAML instead.\n\n"


def _policy_compile(args: argparse.Namespace) -> int:
    """Write the compiled Cedar schema and policy sets for review; --check fails if they are out of date."""
    from kavach.policy import PolicyError, load_bundle

    try:
        bundle = load_bundle(Path(args.dir))
    except (PolicyError, OSError) as e:
        print(f"policy INVALID: {e}", file=sys.stderr)
        return 1
    if bundle.cedar is None:
        print("cedarpy is not installed", file=sys.stderr)
        return 2
    compiled = bundle.cedar.compiled
    outputs = {
        "schema.cedarschema": HEADER + compiled.schema_text,
        "guardrails.cedar": HEADER + compiled.guardrails_text,
        "obligations.cedar": HEADER + compiled.obligations_text,
    }
    out = Path(args.out)
    stale = [
        name
        for name, text in outputs.items()
        if not (out / name).is_file() or (out / name).read_text(encoding="utf-8") != text
    ]
    if args.check:
        if stale:
            print(f"compiled Cedar in {out} is out of date: {', '.join(stale)} (run `kavach policy compile`)")
            return 1
        print(f"compiled Cedar in {out} is up to date ({bundle.version})")
        return 0
    out.mkdir(parents=True, exist_ok=True)
    for name, text in outputs.items():
        (out / name).write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {', '.join(outputs)} to {out} ({bundle.version})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="kavach", description="KAVACH: provenance-aware Zero Trust broker for MCP agents"
    )
    parser.add_argument("--version", action="version", version=f"kavach {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the broker (MCP on http://HOST:PORT/mcp)")
    serve.add_argument("--host")
    serve.add_argument("--port", type=int)
    serve.set_defaults(func=_serve)

    audit = sub.add_parser("audit", help="verify or read an audit log").add_subparsers(
        dest="audit_command", required=True
    )
    verify = audit.add_parser("verify", help="exit 0 if the log is intact, 1 if tampered, 2 if unreadable")
    verify.add_argument("log")
    verify.add_argument("--pubkey", help="pinned Ed25519 public key (hex, base64url, or a file containing it)")
    verify.add_argument("--require-head", action="store_true", help="fail if the signed head sidecar is missing")
    verify.add_argument("--json", action="store_true")
    verify.set_defaults(func=_verify)
    view = audit.add_parser("view", help="human-readable decision log")
    view.add_argument("log")
    view.add_argument("--decision", choices=["ALLOW", "MONITOR", "STEP_UP", "BLOCK"])
    view.add_argument("--run")
    view.add_argument("--last", type=int)
    view.add_argument("--seq", type=int, help="show the full explanation of one record")
    view.add_argument("--color", action="store_true")
    view.set_defaults(func=_view)
    pubkey = audit.add_parser("pubkey", help="print the audit public key derived from the environment")
    pubkey.add_argument("--raw", action="store_true")
    pubkey.set_defaults(func=_pubkey)
    match = audit.add_parser("match", help="find records whose withheld arguments hold a given value (needs the key)")
    match.add_argument("log")
    match.add_argument("--value", required=True, help="the value to look for, exactly as the agent passed it")
    match.set_defaults(func=_match)
    exp = audit.add_parser("export", help="SIEM export: OCSF API Activity, Elastic ECS, or raw NDJSON")
    exp.add_argument("log")
    exp.add_argument("--format", choices=["ocsf", "ecs", "ndjson"], default="ocsf")
    exp.add_argument("--array", action="store_true", help="one JSON array instead of NDJSON")
    exp.add_argument("--out", help="write to a file instead of stdout")
    exp.set_defaults(func=_export)
    prv = audit.add_parser("prove", help="inclusion proof for one decision (share it without the rest of the log)")
    prv.add_argument("log")
    prv.add_argument("--seq", type=int, required=True, help="the record's sequence number")
    prv.add_argument("--out", help="write the proof to a file instead of stdout")
    prv.set_defaults(func=_prove)
    chk = audit.add_parser("check-proof", help="verify a proof offline: exit 0 valid, 1 invalid, 2 unreadable")
    chk.add_argument("proof")
    chk.add_argument("--pubkey", help="pinned Ed25519 public key (hex, base64url, or a file containing it)")
    chk.set_defaults(func=_check_proof)

    dash = sub.add_parser("dashboard", help="real-time SOC dashboard over an audit log (read-only)")
    dash.add_argument("--log", default=os.environ.get("KAVACH_AUDIT_LOG", "audit/audit.jsonl"))
    dash.add_argument("--host", default="127.0.0.1")
    dash.add_argument("--port", type=int, default=8300)
    dash.set_defaults(func=_dashboard)

    policy = sub.add_parser("policy", help="policy tools").add_subparsers(dest="policy_command", required=True)
    check = policy.add_parser("check", help="validate the policy bundle")
    check.add_argument("--dir", default=os.environ.get("KAVACH_POLICY_DIR", "policies"))
    check.set_defaults(func=_policy_check)
    comp = policy.add_parser("compile", help="write the compiled Cedar schema and policies for review")
    comp.add_argument("--dir", default=os.environ.get("KAVACH_POLICY_DIR", "policies"))
    comp.add_argument("--out", default="policies/cedar")
    comp.add_argument("--check", action="store_true", help="exit 1 if the files on disk are out of date")
    comp.set_defaults(func=_policy_compile)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
