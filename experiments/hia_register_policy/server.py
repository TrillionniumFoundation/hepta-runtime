# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Private stdio tools. Explicit inputs only. No linking, deployment or generated-code execution."""
import json
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from plan import paths, request, require, sha

VERSION="2025-03-26"
DESCRIBE="hia_register_describe"
PLAN="hia_register_plan"
TOOLS=[
    dict(name=DESCRIBE,description="Read the checked scalar domain and a complete sample job.",
         inputSchema=dict(type="object",properties={},additionalProperties=False)),
    dict(name=PLAN,description="Plan one pure u32 function and compare decoded object returns. Never executes the candidate.",
         inputSchema=dict(type="object",required=["source","objective","profile"],additionalProperties=False,
          properties=dict(source=dict(type="string",minLength=1,maxLength=16384),
                          objective=dict(type="string",enum=["text_bytes","weighted_instructions"]),
                          profile=dict(type="array",minItems=1,maxItems=64,
                            items=dict(type="array",minItems=2,maxItems=7,
                              items=dict(type="integer",minimum=0,maximum=4294967295))),
                          proposals=dict(type="array",maxItems=4,
                                         items=dict(type="string",maxLength=4096)),
                          source_sha256=dict(type="string",pattern="^[0-9a-f]{64}$"),
                          rollback=dict(type="boolean"),
                          max_text=dict(type="integer",minimum=1,maximum=65536))))
]


def manifest(env):
    return dict(status="ok",sample=json.loads((HERE/"job.json").read_text()),
                backend="Linux x86-64 SysV ET_REL",
                assembler=sha(env.hia.read_bytes()),register_assembler=sha(env.reg.read_bytes()),
                language="HIA v1/v2, v8/v9, 1 pure export, 1-6 u32 arguments, 1 u32 return",
                profile="Rows [weight, x1, ... xn], 1..1000000 weight. Ranking only.",
                scope="Acyclic total integer functions. Equivalence covers modeled u32 return only.",
                operations=["const","int.add.wrap","int.sub.wrap","int.mul.wrap","bit.and","bit.or",
                            "bit.xor","bit.not","bool.and","bool.or","bool.not","compare.eq","compare.ne",
                            "compare.lt","compare.gt","compare.ge","compare.le","select","branch","jump","ret"],
                schedule="Optional HIAREG01 text. First line HIAREG01 <arity> <export>. End with ret and LF.",
                format="active object in object_base64, verify active_sha256 before use",
                limits="16 KiB UTF-8 source, 16 blocks, 64 Core ops, no spills. No deployment or execution.")


def tool(data,failed=False):
    text=json.dumps(data,sort_keys=True,separators=(",",":"),allow_nan=False)
    return dict(result=dict(isError=failed,content=[dict(type="text",text=text)],structuredContent=data))


def error(code,detail):
    return dict(error=dict(code=code,message=detail))


class Service:
    def __init__(self,env):
        self.env=env
        self.phase="new"

    def route(self,method,args):
        if method=="ping":
            return {"result":{}}
        if method=="initialize" and self.phase=="new":
            offered=args.get("protocolVersion")
            if type(offered) is not str or type(args.get("clientInfo")) is not dict or type(args.get("capabilities")) is not dict:
                return error(-32602,"initialize parameters")
            version=offered if offered in (VERSION,"2025-06-18","2025-11-25") else VERSION
            self.phase="initialize"
            return dict(result=dict(protocolVersion=version,capabilities=dict(tools=dict(listChanged=False)),
                                    serverInfo=dict(name="hia-register",version="1")))
        if self.phase!="ready":
            return error(-32600,"initialize first")
        if method=="tools/list":
            return dict(result=dict(tools=TOOLS))
        if method!="tools/call":
            return error(-32601,"unknown method")
        name=args.get("name")
        params=args.get("arguments",{})
        if name not in (DESCRIBE,PLAN) or type(params) is not dict:
            return error(-32602,"tool name or arguments")
        try:
            if name==DESCRIBE:
                require(not params,"no arguments")
                return tool(manifest(self.env))
            return tool(dict(status="ok",**request(params,self.env)))
        except (ValueError,OverflowError,UnicodeError,RecursionError):
            return tool(dict(status="rejected",reason="outside_contract_or_unverified",installed=False),True)
        except (TimeoutError,subprocess.TimeoutExpired,OSError):
            return tool(dict(status="unknown",reason="assembler_unavailable",installed=False),True)


def reply(key,payload):
    print(json.dumps(dict(jsonrpc="2.0",id=key,**payload),allow_nan=False,separators=(",",":")),flush=True)


def main():
    env=paths()
    require(not env.replay,"use plan.py for replay")
    from hepta.hia_program_tools import decode_json
    server=Service(env)
    while True:
        raw=sys.stdin.buffer.readline(262145)
        if not raw:
            break
        if len(raw)>262144:
            reply(None,error(-32600,"line limit"))
            break
        try:
            msg=decode_json(raw)
        except (ValueError,RecursionError):
            reply(None,error(-32700,"invalid JSON"))
            continue
        if (type(msg) is not dict or msg.get("jsonrpc")!="2.0" or type(msg.get("method")) is not str
                or ("id" in msg and type(msg["id"]) not in (str,int))):
            reply(None,error(-32600,"invalid request"))
            continue
        if "id" not in msg:
            if msg["method"]=="notifications/initialized" and server.phase=="initialize":
                server.phase="ready"
            continue
        args=msg.get("params",{})
        if type(args) is not dict:
            reply(msg["id"],error(-32602,"expected object"))
        else:
            reply(msg["id"],server.route(msg["method"],args))


if __name__=="__main__":
    main()
