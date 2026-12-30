# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Local example. Read one explicit job, discover tools, and check the response before printing."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stage import verify
from verify import Audit, DESCRIBE, PLAN, MACHINE, rpc, need, close_client


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--home",type=Path,required=True)
    p.add_argument("--sample",choices=list(MACHINE),help="use the server sample instead of stdin")
    opt,args = p.parse_known_args()
    home = opt.home.resolve(strict=True)
    verify(home)
    sys.argv[1:] = args
    sys.path.insert(0,str(home))
    import paired
    env = paired.paths()
    need(not env.replay, "replay argument")
    from hepta.hia_program_tools import decode_json
    from tools.hia_agent_native_transport import MCPStdio
    client = MCPStdio([sys.executable, "-IB", str(home/"paired_server.py"), *args])
    try:
        tools = client.rpc("tools/list", {})["tools"]
        need([item["name"] for item in tools] == [DESCRIBE,PLAN], "tool list")
        failed, manifest = rpc(client,DESCRIBE,{})
        need(not failed and set(manifest["targets"]) == set(MACHINE), "manifest")
        audit = Audit(env,home,manifest)
        if opt.sample:
            job = dict(manifest["sample"],target=opt.sample)
        else:
            data = sys.stdin.buffer.read(131073)
            need(len(data) <= 131072, "input byte limit")
            job = decode_json(data)
            need(type(job) is dict and job.get("target") in tuple(MACHINE), "explicit target")
        failed, result = rpc(client,PLAN,job)
        if failed:
            need(result.get("status") in ("unknown","rejected") and "object_base64" not in result,
                 "unexpected error")
        else:
            need(result["status"] == "ok", "tool status")
            audit.record(job,result)
    finally:
        close_client(client)
    print(json.dumps(result, sort_keys=True, indent=2, allow_nan=False))
    return 2 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
