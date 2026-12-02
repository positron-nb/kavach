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


def _policy_check(args: argparse.Namespace) -> int:
    from kavach.policy import PolicyError, load_bundle

    try:
        bundle = load_bundle(Path(args.dir))
    except (PolicyError, OSError) as e:
        print(f"policy INVALID: {e}", file=sys.stderr)
        return 1
    print(
        f"policy OK {bundle.version}: {len(bundle.profiles)} agent profiles "
        f"({', '.join(sorted(bundle.profiles))}), {len(bundle.resource_rules)} resource rules"
    )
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

    policy = sub.add_parser("policy", help="policy tools").add_subparsers(dest="policy_command", required=True)
    check = policy.add_parser("check", help="validate the policy bundle")
    check.add_argument("--dir", default=os.environ.get("KAVACH_POLICY_DIR", "policies"))
    check.set_defaults(func=_policy_check)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
