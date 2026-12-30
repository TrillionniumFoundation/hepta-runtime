# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded stdio transport for the HIA tools. No file or network tools."""
from base64 import b64encode
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
EXPECTED = {}
LINE = 4 << 20
VERSIONS = ("2025-11-25","2025-06-18","2025-03-26","2024-11-05")


def unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate field")
    return result


def invalid(token):
    raise ValueError("number")


def dumps(value):
    return json.dumps(value,separators=(",",":"),allow_nan=False)


def error(rid,code,msg):
    return dict(jsonrpc="2.0",id=rid,error=dict(code=code,message=msg))


def arguments(schema,args):
    fields = schema["properties"]
    b.need(type(args) is dict and set(args) == set(fields),"argument_names")
    for key,s in fields.items():
        value = args[key]
        if s["type"] == "string":
            b.need(type(value) is str and s.get("minLength",0) <= len(value) <= s.get("maxLength",LINE)
                   and ("pattern" not in s or re.fullmatch(s["pattern"],value))
                   and ("enum" not in s or value in s["enum"]),"invalid_"+key)
        else:
            b.need(type(value) is int and s["minimum"] <= value <= s.get("maximum",(1<<53)-1)
                   and value % s.get("multipleOf",1) == 0,"invalid_"+key)


class Session:
    def __init__(self):
        self.state = self.generation = 0
        self.current = None
        self.host = b.Backend(EXPECTED)
        self.tools = {r["name"]:r for r in b.catalog()}

    def read(self,args):
        b.need(self.current is not None and args["generation"] == self.generation,"generation")
        obj,meta = self.current
        b.need(meta["sha256"] == args["sha256"],"identity")
        span = meta["areas"][args["area"]]
        pos = args["offset"]
        b.need(pos < span["bytes"],"past_end")
        end = min(pos+b.PAGE,span["bytes"])
        off = span["offset"]
        piece = obj[off+pos:off+end]
        return dict(**args,status="ok",area_sha256=span["sha256"],page_sha256=b.digest(piece),
                    bytes=len(piece),data=b64encode(piece).decode("ascii"),
                    next_offset=end if end < span["bytes"] else None)

    def execute(self,name,args):
        build = name not in (b.DESCRIBE,b.READ)
        if build:
            self.current = None
            self.generation += 1
        arguments(self.tools[name]["inputSchema"],args)
        if name == b.DESCRIBE:
            return self.host.describe()
        if name == b.READ:
            return self.read(args)
        if name == b.COMPARE:
            item = self.host.compare(args)
        elif name == b.BIND:
            item = self.host.bind(args)
        else:
            item = self.host.emit(args["source"],args["target"])
        item[1]["generation"] = self.generation
        self.current = item
        return item[1]

    def call(self,name,args):
        try:
            value = self.execute(name,args)
        except b.Refusal as exc:
            value = dict(status="rejected",reason=str(exc))
        except (ValueError,TypeError,KeyError,IndexError,OverflowError,RecursionError,OSError,
                struct.error,subprocess.TimeoutExpired):
            value = dict(status="rejected",reason="unsupported_or_limit")
        return dict(isError=value["status"]!="ok",structuredContent=value,
                    content=[dict(type="text",text=dumps(value))])

    def process(self,msg):
        if type(msg) is not dict or msg.get("jsonrpc") != "2.0" or type(msg.get("method")) is not str:
            return error(None,-32600,"Invalid request")
        method,p = msg["method"],msg.get("params",{})
        if "id" not in msg:
            if method=="notifications/initialized" and type(p) is dict and self.state == 1:
                self.state = 2
            return None
        rid = msg["id"]
        if type(rid) not in (int,str) or (type(rid) is str and len(rid)>256):
            return error(None,-32600,"Invalid id")
        if type(p) is not dict:
            return error(rid,-32602,"Invalid params")
        if method == "initialize":
            ver = p.get("protocolVersion")
            if self.state or type(ver) is not str or any(type(p.get(k)) is not dict for k in ("clientInfo","capabilities")):
                return error(rid,-32602,"Invalid initialization")
            self.state = 1
            result = dict(protocolVersion=ver if ver in VERSIONS else VERSIONS[0],
                          serverInfo=dict(name="hia-arm64-standalone",version="1.0.0"),
                          capabilities=dict(tools=dict(listChanged=False)))
        elif method == "ping":
            result = {}
        elif self.state != 2:
            return error(rid,-32002,"Not initialized")
        elif method == "tools/list" and not set(p)-{"_meta"}:
            result = dict(tools=list(self.tools.values()))
        elif method == "tools/call" and type(p.get("name")) is str and p["name"] in self.tools and not set(p)-{"_meta","name","arguments"}:
            result = self.call(p["name"],p.get("arguments",{}))
        elif method in ("tools/call","tools/list"):
            return error(rid,-32602,"Invalid tool or parameters")
        else:
            return error(rid,-32601,"Method not found")
        return dict(id=rid,jsonrpc="2.0",result=result)


def main():
    global b
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and EXPECTED):
        raise SystemExit("use python3 -ISB on the installed server")
    if ROOT.stat().st_uid != os.getuid() or ROOT.stat().st_mode & 0o077:
        raise SystemExit("require private directory")
    for name,stamp in EXPECTED.items():
        path = ROOT/name
        if path.is_symlink() or sha256(path.read_bytes()).hexdigest() != stamp:
            raise SystemExit("identity mismatch")
    sys.path.insert(0,str(ROOT))
    import backend as b
    session = Session()
    while line := sys.stdin.buffer.readline(LINE+1):
        if len(line)>LINE:
            while line and not line.endswith(b"\n"):
                line = sys.stdin.buffer.readline(LINE+1)
            response = error(None,-32600,"Input limit")
        else:
            try:
                msg = json.loads(line.decode("utf-8"),object_pairs_hook=unique,parse_constant=invalid)
            except (UnicodeError,ValueError,RecursionError):
                response = error(None,-32700,"Parse error")
            else:
                response = session.process(msg)
        if response is not None:
            print(dumps(response),flush=True)


if __name__ == "__main__":
    main()
