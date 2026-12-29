# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Local four-tool bridge for the frozen HIA recommendation and fused assembler.

Use only a trusted Hepta checkout and Python environment. No network,
worker, deployment, slot changes, library loading or arbitrary code inputs.
"""
import argparse
import asyncio
from base64 import b64encode
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server


HEAD = "47b4604ace857f726c42e679b1e7b8ff871d4439"
PROFILE = "hepta.runtime.fused-loop.v1"
PREFIX = "hia_fused_"


def trusted(directory):
    if not sys.flags.isolated or not sys.dont_write_bytecode or sys.flags.optimize:
        raise ValueError("use python3 -IB")
    root = directory.resolve(strict=True)
    def git(*args):
        return subprocess.check_output(["/usr/bin/git",*args],cwd=root,timeout=30,
                                       env={"PATH":"/usr/bin:/bin","GIT_OPTIONAL_LOCKS":"0"}).strip()
    if Path(os.fsdecode(git("rev-parse","--show-toplevel")))!=root or (
            git("rev-parse","HEAD")!=HEAD.encode() or git("status","--porcelain")):
        raise ValueError("use the documented clean checkout")
    sys.path.insert(0,str(root/"experiments/hia_portable_agent"))
    import loop_stdio as api
    import fused_loop as native
    return api,native


def options():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--hepta",type=Path,required=True)
    cli.add_argument("--assembler",type=Path,required=True)
    return cli.parse_args()


class Bridge:
    def __init__(self,opts):
        api,native = trusted(opts.hepta)
        self.api,self.native = api,native
        compiler = api.loop.fixed(opts.assembler.resolve(strict=True),api.loop.COMPILER,2<<20)
        self.reference = api.Loop(opts.assembler)
        with TemporaryDirectory() as scratch:
            self.program = native.build_pipeline(compiler,Path(scratch))
        self.requests = {
            "guide":("Start here. Read grammar, fixed target and explicit reduction choices.",{}),
            "inspect":("Inspect source and context with the HIA policy. Review the proposal.",api.INSPECT),
            "build":("Confirm the entire proposal. Return verified ET_REL and ET_DYN bytes.",api.BUILD),
            "check":("Reproduce the pair and confirm client-computed digests.",api.VERIFY),
        }

    def dispatch(self,name,args):
        a = self.api
        op = name.removeprefix(PREFIX)
        a.check(name==PREFIX+op and op in self.requests,"unknown_tool")
        a.check(set(args)==set(self.requests[op][1]),"fields")
        if op=="guide":
            guide = self.reference.dispatch(a.PREFIX+"guide",args)
            return dict(guide,requires_confirmed_policy=True,
                        note="Explicit opt-in to the frozen HIA policy. Inspect before building. "
                             "Use the separate Hepta loop service to choose the other strategy.")
        if op=="inspect":
            return self.reference.dispatch(a.PREFIX+"inspect",args)
        req = {k:args[k] for k in a.BUILD}
        expected = a.proposed(req["source"],req["mode"],req["strategy"])
        a.check(a.encoded(req)==a.encoded(expected),"request_identity")
        _,core,width,plan = a.analyze(req["source"])
        with TemporaryDirectory() as scratch:
            decision,binding,obj,lib = self.native.build(
                self.program,core,width,plan,req["mode"],Path(scratch))
        a.check(decision["strategy"]==req["strategy"],"policy_disagreement")
        report = a.receipt(req,obj,lib)
        a.check(report["proof"]==binding,"binding_disagreement")
        digests = dict(object_sha256=a.pin(obj),image_sha256=a.pin(lib),
                       receipt_sha256=a.pin(a.encoded(report)))
        if op=="check":
            a.check(all(digests[k]==args[k] for k in a.DIGESTS),"client_digest_mismatch")
            return dict(status="rechecked",receipt=report,**digests)
        return dict(status="verified",receipt=report,**digests,
                    object_base64=b64encode(obj).decode(),image_base64=b64encode(lib).decode())


async def serve(opts):
    os.umask(0o077)
    bridge = Bridge(opts)
    a = bridge.api
    app = Server("hepta-runtime-hia-fused",version="1.0.0",instructions="Start with hia_fused_guide.")
    lock = asyncio.Lock()

    @app.list_tools()
    async def tools():
        return [a.tool(PREFIX+name,doc,schema) for name,(doc,schema) in bridge.requests.items()]

    @app.call_tool()
    async def handle(name,arguments):
        async with lock:
            try:
                out = bridge.dispatch(name,arguments)
            except a.Rejected as error:
                out = error.fields
            except Exception:
                out = dict(status="rejected",reason="tool_or_proof_failure")
        out = dict(out,schema=PROFILE,hepta=HEAD,pipeline_sha256=bridge.native.PROGRAM,**a.AUTHORITY)
        return types.CallToolResult(isError=out["status"]=="rejected",structuredContent=out,
            content=[types.TextContent(type="text",text=json.dumps(out,sort_keys=True,allow_nan=False))])

    async with stdio_server() as (reader,writer):
        await app.run(reader,writer,app.create_initialization_options())


if __name__=="__main__":
    asyncio.run(serve(options()))
