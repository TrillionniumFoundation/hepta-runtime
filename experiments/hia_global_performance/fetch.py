# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Assemble a closed set from the original Core, then fetch the actual six-target Linux results."""
import json
from pathlib import Path
import subprocess
import sys

import z3 as z

sys.path.insert(0,str(Path(__file__).resolve().parent))
from corpus import FIXED,TARGET,digest,dump,need,pin,size


def identity(archive,six,kit,seed,machine):
    pin(seed,"e4ff3f3972a052a4e970d83ae7d7e51a434264fa495b41531f80c828bcc5b1c9")
    pin(machine/"machine.py","a9efc051845025f717f3fb246e0535a21d3cb8c5a43e52e1200b6147a51c63eb")
    pin(six/"choose.py","f0af6cafec3ac6163ee7d9cc86c7201496807d116f1d5bbb062c85b5c02d8c3e")
    pin(kit/"SHA256SUMS","d7c2ad612c8268304987a66e28221505104f3fa6d462fb59cb57e6c6f02a2653")
    subprocess.run(["sha256sum","--check","--strict","--quiet","SHA256SUMS"],cwd=kit,check=True)
    for path,key in (
        ("cases.py","651b51e50e87148a04a8c5a280b010526b6997636675abb001c3e3ec5bed10b4"),
        ("graph.py","d9fce718c1f750bd3161ef631349a60161786a6d4b788c7aa1a31c1ba5cca213"),
        ("vm.py","64b78c651fde8982f7b3cac587907e10221b5a30f65efe693ffa7ad0affa8010"),
        ("pair.json","ceed5105e83b9eaafe42adc35d3fabb806265f97b8152973596097e6e0e54885"),
        ("results.json","28994f87087e37b5e5d60037aa025d5e47b395609e511135d79b30de1be86040"),
        ("pair_report.json","1afcc133ab2aadfb5ab3fde10808dcf69784ce62c15fe9330315c844b04ededb")):
        pin(archive/path,key)


def derive(key,args):
    if key.startswith("static"):
        return z.BitVecVal(254 if key=="static_depth" else 255,32)
    a = args[0]
    if key=="pair":
        return 3*(a+args[1])+10
    if key=="branch":
        return z.If(args[1]&1==1,a+1,(a+1)*2)
    b = a+(-3 if key.startswith("depth") else 1 if key=="call8" else 2)
    return b&255 if "8" in key else b


def collect(hepta,rt,archive,six,kit,seed,machine,work):
    identity(archive,six,kit,seed,machine)
    sys.path[:0] = [str(archive),str(hepta),str(machine)]
    from graph import setup,select_for,Graph,verify_text,query
    from cases import cases
    from hepta.hia_agent_assembly import render_assembly,assemble_program
    from originals import decode
    from vm import args as typed
    from hepta.hia_program import execute_program
    records = {v["case"]:v for v in json.loads((archive/"results.json").read_bytes())["cases"]}
    request = json.loads((archive/"pair.json").read_bytes())
    pair = json.loads((archive/"pair_report.json").read_bytes())
    batch = [*cases(hepta,rt),("pair",request["original"].encode(),request["flow"],request["plans"])]
    items = {}
    with setup(hepta,six,kit) as c:
        import register_check
        platforms = c.description["verify_proposal"]["targets"]
        need(len(set(platforms))==6 and TARGET in platforms,"platform list")
        for name,raw,leaf,plans in batch:
            key, = [k for k,row in FIXED.items() if row["name"]==name]
            row = FIXED[key]
            need(digest(raw)==row["source"],"fixed input")
            expected = pair if key=="pair" else records[name]["targets"]
            ref, = [v for v in expected if v["target"]==TARGET]
            need((ref["flow_sha256"],ref["selected_sha256"])==(row["flow"],row["chosen"]),"recorded images")
            g = Graph(raw)
            source = render_assembly(g.program.as_dict()).encode()
            need(assemble_program(source).canonical_bytes==g.program.canonical_bytes,"notation round trip")
            original = subprocess.check_output([seed],input=source,timeout=15)
            need(digest(original)==row["original"] and len(g.inputs)==size(key),key)
            words = [z.BitVec(f"w{i}",64) for i in range(size(key))]
            args = [z.Extract(31,0,v) for v in words]
            expected_value = g.result(args)
            need(query(derive(key,args)!=expected_value,words) is None,"mathematical oracle")
            meta,chosen = select_for(c,raw,leaf.encode(),TARGET,plans,1)
            need(meta["action"]=="ProvedReturn" and chosen is not None and digest(chosen)==row["chosen"],key)
            original_value,trace = decode(original,meta,words)
            need(query(original_value!=z.ZeroExt(32,expected_value),words) is None,"original ABI")
            _,flow,body = c.fetch(dict(mode="flow",source=leaf,target=TARGET))
            need(digest(flow)==row["flow"] and flow[64:64+len(body)]==body,"flow image")
            verify_text(body,TARGET,args,expected_value)
            leaf_graph = Graph(leaf.encode())
            flat_source = render_assembly(leaf_graph.program.as_dict()).encode()
            need(assemble_program(flat_source).canonical_bytes==leaf_graph.program.canonical_bytes,"leaf notation")
            flat = subprocess.check_output([seed],input=flat_source,timeout=15)
            need(digest(flat)==row["flat"],"same-backend leaf image")
            scope = dict(input_types=leaf_graph.inputs,output_type=leaf_graph.output,
                         export=leaf_graph.name,calls=0)
            flat_value,reduced = decode(flat,scope,words)
            need(query(flat_value!=z.ZeroExt(32,expected_value),words) is None,"flat vs call graph")
            images = dict(original=original,flat=flat,flow=flow,chosen=chosen)
            if key=="pair":
                tries = meta["selection"]["attempts"]
                need(tries[0]["reason"]=="different_return" and meta["selection"]["index"]==2,"pair plans")
                alt,data = select_for(c,raw,leaf.encode(),TARGET,[plans[1]],1)
                need(alt["selection"]["index"]==0 and digest(data)==row["product"],"pair multiply")
                images["product"] = data
            if plans:
                notes = meta["selection"]
                need(notes["attempts"][notes["index"]]["proof"]=="live_u32_return","live result")
            else:
                need(flow==chosen and not args,"constant")
            names = {}
            for k,obj in images.items():
                if k in ("chosen","product") and plans:
                    actual,info = register_check.decode(obj,meta["symbol"],words)
                    need(query(actual!=z.ZeroExt(32,expected_value),words) is None,"register vs Core")
                filename = f"{key}_{k}.o"
                (work/filename).write_bytes(obj)
                names[k] = g.name if k=="original" else meta["symbol"]
            checks = 0
            if size(key)==0:
                vectors = [()]
            elif size(key)==1:
                vectors = [(i,) for i in [*range(256),256,257,2**31,2**32-1]]
            else:
                domain = [0,1,2,3,127,128,255,256,2**31,2**32-1]
                vectors = [(x,y) for x in domain for y in domain]
            for vs in vectors:
                ans = execute_program(g.program,g.name,typed(vs,g.inputs))
                val = derive(key,[z.BitVecVal(v,32) for v in vs])
                need(ans["status"]=="returned" and int(ans["result"])==z.simplify(val).as_long(),"VM")
                checks+=1
            items[key] = dict(meta={k:meta[k] for k in ("source_sha256","checked_core_sha256","proposal_sha256",
                          "input_types","output_type","adapter","flow_text","selected_text","decision","solver")},
                          vm=checks,exports=names,trace=trace,reduced=reduced)
            print(key,trace,checks,flush=True)
    need(set(items)==set(FIXED),"complete input set")
    dump(work/"checks.json",dict(target=TARGET,platforms=platforms,items=items))


if __name__=="__main__":
    collect(*(Path(v).resolve(strict=True) for v in sys.argv[1:]))
