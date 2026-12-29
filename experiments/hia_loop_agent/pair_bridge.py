# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Local Linux pair assembler. It never invokes a returned executable."""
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


HEAD = "a3b05d17d91020620cb13b0b07c62a414d56752e"
PROFILE = "hepta.runtime.paired-loop.v1"
PREFIX = "hia_pair_"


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
    import inspect_loop_pair as native
    return api,native


def options():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--hepta",type=Path,required=True)
    cli.add_argument("--assembler",type=Path,required=True)
    return cli.parse_args()


CONTEXT = dict(x86_target="x86_64-linux",arm_target="aarch64-linux",
               format="static-elf64",rows=32768,record_bytes=48,stdout_bytes=8)
PRODUCTS = ("x86","a64","frame","arm_object")
DIGESTS = tuple(k+"_sha256" for k in (*PRODUCTS,"receipt"))


def request(a,text,mode,strategy):
    raw,core,width,plan = a.analyze(text)
    a.check(mode in a.loop.base.MODES and strategy in a.loop.STRATEGIES,"explicit_choice")
    return dict(source=text,source_sha256=a.pin(raw),core_sha256=core.sha256,
                width=width,plan=plan,mode=mode,strategy=strategy,**CONTEXT)


SELFHOST = "1c92bc0efa3059bbecb4a8ccbb64eab6ae655d2ae38bf1aa5b65f453d5a50367"


def load_compiler(a,path):
    with path.resolve(strict=True).open("rb") as f:
        image = f.read((5<<20)+1)
    a.check(0<len(image)<=5<<20 and a.pin(image) in (SELFHOST,a.loop.COMPILER),"assembler_identity")
    return image


def build_native(a,gate,compiler,wd):
    """Reproduce the same fixed six ELF files across three HIA input forms."""
    a.check(a.pin(compiler)==SELFHOST,"selfhost_assembler")
    dual = gate.dual
    arm,fused,advisor = dual.armfile,dual.fused,a.policy
    docs = [
        ("standalone_x86_loop",dual.SOURCE,dual.CORE,dual.NORMALIZED,dual.PROGRAM),
        ("standalone_arm_loop",arm.SOURCE,arm.CORE,arm.NORMALIZED,arm.PROGRAM),
        ("fused_loop",fused.SOURCE,fused.CORE,fused.NORMALIZED,fused.PROGRAM),
        ("frozen_arm_loop",*dual.arm.SOURCES[1][1:5]),
        ("inspect_loop_pair",gate.SOURCE,gate.CORE,gate.NORMAL,gate.PROGRAM),
        ("recommend_loop",advisor.SOURCE,advisor.CORE,advisor.NORMALIZED,advisor.SELECTOR),
    ]
    out = []
    for name,source,identity,normal,pin in docs:
        raw = a.loop.fixed(gate.HERE/(name+".hepta"),source,131072)
        doc = a.loop.assemble_program(raw)
        text = a.loop.render_assembly(doc).encode()
        a.check(doc.sha256==identity and a.pin(text)==normal and
                a.loop.assemble_program(text).canonical_bytes==doc.canonical_bytes,"core_identity")
        if name=="fused_loop":
            a.check(raw==fused.reconstruct(),"fused_source")
        forms = [a.loop.invoke(compiler,body,wd) for body in (raw,text,doc.canonical_bytes)]
        a.check(forms[0]==forms[1]==forms[2] and a.pin(forms[0])==pin,"tool_image")
        out.append(forms[0])
    return tuple(out[:4]),out[4],out[5]


def tools(a,gate,compiler):
    with TemporaryDirectory() as work:
        wd = Path(work)
        if a.pin(compiler)==SELFHOST:
            return build_native(a,gate,compiler,wd)
        return (gate.dual.build_tools(compiler,wd),gate.rebuild(compiler,wd),
                a.policy.build_selector(compiler,wd))


def advice(a,selector):
    class ReadOnly(a.Loop):
        def __init__(self):
            self.selector = selector
            a.policy.record_bytes()

        def dispatch(self,name,args):
            a.check(name in (a.PREFIX+"guide",a.PREFIX+"inspect"),"advice_only")
            return super().dispatch(name,args)

    return ReadOnly()


def bounds(a):
    for bits in (32,64):
        for arity in range(2,7):
            a.bound._check_reads(bits,arity)


def receipt(a,gate,inspector,req,products,wd,compiler):
    expected = request(a,req["source"],req["mode"],req["strategy"])
    a.check(a.encoded(req)==a.encoded(expected),"request_identity")
    raw,core,width,plan = a.analyze(req["source"])
    x86,a64,frame,arm_object = products
    report = gate.bind(inspector,core,width,plan,req["mode"],frame,arm_object,x86,a64,wd)
    a.check(report["binding"]["strategy"]==req["strategy"],"policy_disagreement")
    return dict(**report,context=CONTEXT,source_sha256=a.pin(raw),compiler=compiler,
                companion_hashes=[a.pin(frame),a.pin(arm_object)],
                emitters=[gate.dual.PROGRAM,gate.dual.armfile.PROGRAM])


class Bridge:
    def __init__(self,opts):
        a,gate = trusted(opts.hepta)
        self.api,self.native = a,gate
        compiler = load_compiler(a,opts.assembler)
        self.assembler = a.pin(compiler)
        self.producers,self.inspector,selector = tools(a,gate,compiler)
        self.reference = advice(a,selector)
        bounds(a)
        build = {k:v for k,v in a.BUILD.items() if k not in a.CONTEXT}
        build.update({k:{"const":v} for k,v in CONTEXT.items()})
        self.requests = {
            "guide":("Read the supported source format, two Linux targets and table layout.",{}),
            "inspect":("Read the HIA policy proposal for an explicit reduction.",a.INSPECT),
            "build":("Confirm both targets, plan and policy. Get both files and companions.",build),
            "check":("Rebuild and compare the five client digests.",dict(build,**{k:a.HASH for k in DIGESTS})),
        }

    def dispatch(self,name,args):
        a,gate = self.api,self.native
        op = name.removeprefix(PREFIX)
        a.check(name==PREFIX+op and op in self.requests,"unknown_tool")
        a.check(set(args)==set(self.requests[op][1]),"fields")
        if op=="guide":
            guide = self.reference.dispatch(a.PREFIX+"guide",args)
            return dict(guide,context=CONTEXT,requires_confirmed_policy=True,
                        input="1572864 bytes then EOF. 32768 rows of six little-endian u64 words. "
                              "Use the low width bits in the first n columns.",
                        output="Exit 0 plus exactly one little-endian u64. u32 values are zero extended.",
                        note="Explicit paired Linux batch programs. Inspect before building. "
                             "Policy measured on x86 only. No execution or installation.")
        if op=="inspect":
            ref = self.reference.dispatch(a.PREFIX+"inspect",args)
            mode,text = args["mode"],args["source"]
            proposed = request(a,text,mode,ref["hint"]["strategy"])
            # The original hint also identifies an object and shared library.
            # Relabel those as companions to avoid confusing them with ET_EXEC.
            return dict(status=ref["status"],proposed_build=proposed,policy=ref["policy"],
                        selector=ref["selector"],x86_companion_hint=ref["hint"])
        req = {k:args[k] for k in self.requests["build"][1]}
        expected = request(a,req["source"],req["mode"],req["strategy"])
        a.check(a.encoded(req)==a.encoded(expected),"request_identity")
        _,core,w,plan = a.analyze(req["source"])
        packet = gate.advisor.query(core,w,plan,req["mode"])
        with TemporaryDirectory() as scratch:
            wd = Path(scratch)
            products = tuple(a.loop.invoke(t,packet,wd) for t in self.producers)
            report = receipt(a,gate,self.inspector,req,products,wd,self.assembler)
        digests = dict(zip(DIGESTS,map(a.pin,(*products,a.encoded(report))),strict=True))
        if op=="check":
            a.check(all(digests[k]==args[k] for k in DIGESTS),"client_digest_mismatch")
            return dict(status="rechecked",receipt=report,**digests)
        data = {k+"_base64":b64encode(v).decode("ascii")
                for k,v in zip(PRODUCTS,products,strict=True)}
        return dict(status="verified",receipt=report,**digests,**data)


async def serve(opts):
    os.umask(0o077)
    bridge = Bridge(opts)
    a = bridge.api
    app = Server("hepta-runtime-hia-pair",version="1.0.0",instructions="Start with hia_pair_guide.")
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
        out = dict(out,schema=PROFILE,hepta=HEAD,inspector_sha256=bridge.native.PROGRAM,**a.AUTHORITY)
        return types.CallToolResult(isError=out["status"]=="rejected",structuredContent=out,
            content=[types.TextContent(type="text",text=json.dumps(out,sort_keys=True,allow_nan=False))])

    async with stdio_server() as (reader,writer):
        await app.run(reader,writer,app.create_initialization_options())


if __name__=="__main__":
    asyncio.run(serve(options()))
