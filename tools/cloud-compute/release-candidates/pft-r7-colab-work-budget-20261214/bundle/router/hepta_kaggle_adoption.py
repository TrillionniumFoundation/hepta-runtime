#!/usr/bin/env python3
"""Fixed ROG caller for one registered completed target; no root/key/account overrides."""
from __future__ import annotations
import argparse
from pathlib import Path
from adoption_controller import Coordinator
from adoption_security import canonical
from kaggle_transport import AdapterError


def main(argv=None, *, _coordinator=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("readiness")
    sub.add_parser("account")
    imported = sub.add_parser("import-authorization")
    imported.add_argument("--authorization-file", type=Path, required=True)
    imported.add_argument("--sha256", required=True)
    prepare = sub.add_parser("prepare-intent")
    prepare.add_argument("--request-id", required=True)
    prepare.add_argument("--source", type=Path, required=True)
    prepare.add_argument("--timeout", type=int, default=120)
    prepare.add_argument("--max-artifact-bytes", type=int, default=65536)
    plan = sub.add_parser("plan")
    plan.add_argument("--grant-id", required=True)
    plan.add_argument("--source", type=Path, required=True)
    for name in ("execute", "status", "resume", "collect", "logs"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--request-id", required=True)
        if name == "collect": cmd.add_argument("--max-bytes", type=int)
        if name == "logs":
            cmd.add_argument("--cursor")
            cmd.add_argument("--limit", type=int, default=65536)
    args = parser.parse_args(argv)
    try:
        controller = _coordinator or Coordinator()
        if args.command == "readiness": out = controller.readiness()
        elif args.command == "account": out = controller.account()
        elif args.command == "import-authorization": out = controller.import_authorization(args.authorization_file, args.sha256)
        elif args.command == "prepare-intent":
            out = controller.prepare_authorization_intent(args.request_id, args.source,
                timeout=args.timeout, max_artifact_bytes=args.max_artifact_bytes)
        elif args.command == "plan": out = controller.plan(args.grant_id, args.source)
        elif args.command == "execute": out = controller.execute(args.request_id)
        elif args.command in ("status", "resume"):
            out = controller.observe(args.request_id, resume=args.command == "resume")
        elif args.command == "collect": out = controller.collect(args.request_id, max_bytes=args.max_bytes)
        else: out = controller.logs(args.request_id, cursor=args.cursor, limit=args.limit)
        print(canonical({"ok":True, "result":out}).decode())
        if args.command == "readiness" and not out.get("ready"): return 4
        if args.command == "execute" and out.get("submission_state") != "ACCEPTED": return 4
        return 0
    except AdapterError as exc:
        print(canonical({"ok":False, "error":exc.as_dict()}).decode())
        return 1
    except Exception as exc:
        print(canonical({"ok":False, "error":{"code":"ADOPTION_LOCAL_FAILURE", "type":type(exc).__name__}}).decode())
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
