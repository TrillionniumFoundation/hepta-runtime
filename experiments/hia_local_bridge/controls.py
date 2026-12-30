# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise discovery, paging, cache replacement, wire and assembly refusals over real pipes."""
import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from client import ASSEMBLE, DESCRIBE, READ, Client, IMAGE, check, digest


def protocol(home):
    def message(i, method, params=None):
        obj = dict(jsonrpc="2.0",method=method,params=params or {})
        if i is not None:
            obj["id"] = i
        return json.dumps(obj).encode()
    init = dict(protocolVersion="2025-06-18",clientInfo=dict(name="wire",version="1"),capabilities={})
    lines = [b'{', b'{"id":1,"id":2}', b" "*(7*1048576+50), message(True,"ping"),
             message(3,"tools/list"), message(4,"initialize",init), message(5,"tools/list"),
             message(None,"notifications/initialized"), message(6,"tools/list"),
             message(7,"initialize",init), message(8,"other"), message(9,"tools/call",dict(name="unknown")),
             message(10,"ping")]
    result = subprocess.run([sys.executable,"-IBS",str(home/"server.py")],input=b"\n".join(lines)+b"\n",
                            capture_output=True,timeout=20,check=True,env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
    data = [json.loads(row) for row in result.stdout.splitlines()]
    errors = [row.get("error",{}).get("code") for row in data]
    check(not result.stderr and errors == [-32700,-32700,-32600,-32600,-32002,None,-32002,None,-32602,-32601,-32602,None],
          "protocol errors")
    check([r["id"] for r in data] == [None,None,None,None,3,4,5,6,7,8,9,10]
          and data[5]["result"]["protocolVersion"]=="2025-06-18" and len(data[7]["result"]["tools"])==3
          and data[-1]["result"]=={}, "notification and request correlation")
    return errors


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ("root","home"):
        p.add_argument("--"+flag,type=lambda x: Path(x).resolve(strict=True),required=True)
    args = p.parse_args()
    refused = Counter()
    with Client(args.root,args.home) as c:
        from jsonschema import Draft202012Validator
        validators = {}
        for name,tool in c.catalog.items():
            schema = tool["inputSchema"]
            Draft202012Validator.check_schema(schema)
            validators[name] = Draft202012Validator(schema)
        def bad(name, data, reason):
            reply = c.call(name,data,reject=True)
            check(reply["reason"]==reason, (name,reply,reason))
            refused[reason]+=1
        def ticket(meta,**extra):
            data = dict(generation=meta["generation"],sha256=meta["sha256"],area="artifact",offset=0)
            data.update(extra)
            return data
        params = c.description["example"]
        validators[ASSEMBLE].validate(params)
        source = params["source"]
        a,raw,code = c.fetch(params)
        check(raw.startswith(b"\x7fELF") and code, "expected object")
        validators[READ].validate(ticket(a))
        b,windows,second = c.fetch(dict(mode="elf",source=source.replace("\n","\r\n")))
        check(a["source_sha256"]!=b["source_sha256"] and raw==windows and code==second, "CRLF bytes")
        bad(READ,ticket(a),"stale")
        bad(READ,ticket(b,sha256="0"*64),"stale")
        bad(READ,ticket(b,generation=True),"stale")
        bad(READ,ticket(b,area="other"),"area")
        for offset in (-4096,1,4096,True):
            bad(READ,ticket(b,offset=offset),"offset")
        check(c.read(b,"text")==code,"read failure consumed artifact")
        bad(ASSEMBLE,dict(mode="elf",source="hia-asm.v1 invalid\n"),"native_rejected")
        bad(READ,ticket(b),"no_artifact")
        for data in [dict(params,path="irrelevant"),dict(params,command="irrelevant"),dict(params,exports=["work"]),
                     dict(mode="elf",source=1),dict(mode="elf",source="")]:
            check(not validators[ASSEMBLE].is_valid(data),"invalid shape accepted by schema")
            bad(ASSEMBLE,data,"arguments")
        for text in ("HIABLD01","HBE1","HBC0","HBJ1","HBR1","./example.hepta"):
            bad(ASSEMBLE,dict(mode="elf",source=text),"expected_assembly")
        for text in (source[:-1]+"\r",source+"#v1\n",source.replace("work","w\tork")):
            bad(ASSEMBLE,dict(mode="elf",source=text),"native_rejected")
        bad(ASSEMBLE,dict(params,mode="flat"),"format")
        bad(ASSEMBLE,dict(params,mode="unknown"),"mode")
        bad(ASSEMBLE,dict(params,mode="core-elf"),"expected_json")
        explicit = dict(mode="exports",source=source.replace("exports(work)\n",""),
                        exports=["work"],max_bytes_per_buffer=2573)
        validators[ASSEMBLE].validate(explicit)
        check(c.fetch(explicit)[1]==raw, "HBE1 bound bytes")
        for change in ({"exports":["work","work"]},{"exports":["bad\nname"]},{"exports":[]},
                       {"max_bytes_per_buffer":True},{"max_bytes_per_buffer":0}):
            bad(ASSEMBLE,dict(explicit,**change),"exports")
        large = source.ljust(1048576)
        check(c.fetch(dict(mode="elf",source=large))[1]==raw,"1 MiB admission")
        bad(ASSEMBLE,dict(mode="elf",source=large+" "),"input_size")
        bad(ASSEMBLE,dict(explicit,source=large),"input_size")
        bad(ASSEMBLE,dict(mode="core-elf",source="{}".ljust(262141)),"input_size")
        nominal = (args.root/"examples/hia_program/partial_record.hepta").read_bytes().decode()
        mid,core,none = c.fetch(dict(mode="nominal-core",source=nominal))
        check(none is None, "Core cannot have machine pages")
        bad(READ,ticket(mid,area="text"),"area")
        lowered = c.fetch(dict(mode="core-elf",source=core.decode()))[1]
        direct = c.fetch(dict(mode="nominal-elf",source=nominal))[1]
        check(lowered==direct and not c.conn.stderr(), "nominal round trip")
        report = dict(assembler=IMAGE,catalog=sorted(c.catalog),protocol=c.conn.initialized["protocolVersion"],
                      receipt=a, tool_errors=refused,rpc_requests=c.conn.counter,nominal_core_sha256=digest(core),
                      nominal_object_sha256=digest(direct), native_limit=1048576, application_outputs_executed=False)
    report["other_connection"] = protocol(args.home)
    print(json.dumps(report,sort_keys=True,indent=2))


if __name__ == "__main__":
    main()
