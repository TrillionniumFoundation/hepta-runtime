# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Regenerate the prior HIA proposals from raw inputs, then check and assemble the new plans."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from pins import TOOLS,ELFS,digest,pinned,require


def examine(key,original,candidate,folder,graphs,rows,large=False):
    from hepta.hia_agent_buffers import reference_observation
    from cases import expected
    from range_machine import replay
    count = 0
    for name,src,cap,space in rows:
        args = [src,bytes((i*53+165)&255 for i in range(cap)),b"x"*space]
        target = expected(key,args)
        query = dict(function="f0",arguments=[{"bytes_hex":s.hex()} for s in args])
        for core in (original,candidate):
            result = reference_observation(core,query,(("f0",1<<20),),steps=10000000,heap=0)
            require(result["status"]=="returned" and result["values"]==[target[0]]
                    and [r["sha256"] for r in result["buffers"]]==list(map(digest,target[1])),
                    key+" VM "+name)
        if not large:
            reference = None
            for label,graph in graphs.items():
                value,buffers,events,_ = replay(graph,args)
                require((value,buffers)==target,"instruction replay "+label+" "+name)
                projection = [[e for e in events if e[0]==kind] for kind in ("read","write")]
                if reference is None:
                    reference = projection
                require(projection==reference,"ordered projection "+label+" "+name)
        count += 1
    return count


def main():
    hepta,runtime,hia,prior,bench,work = [Path(x).resolve(strict=True) for x in sys.argv[1:]]
    sys.path[:0] = [str(prior),str(bench),str(hepta)]
    from hepta.hia_agent_assembly import assemble_program
    from build import read_report
    from plans import prepare,emit,TOOL
    from audit import audit
    from proposal import propose
    from obligations import ranges,grouped_width
    from workloads import extra,boundaries
    from range_machine import decode
    from proposal import pack_window
    prior_data = read_report(prior)
    pinned(hia,TOOL)
    for mode,pin in TOOLS.items():
        pinned(work/mode,pin)
    roots = {"Hepta":hepta,"hepta-runtime":runtime}
    report = dict(range_checks=ranges(),tool_sha256=TOOLS,programs={})
    for key in ELFS:
        folder = work/key
        folder.mkdir(mode=0o700)
        row,original,_ = prepare(key,roots,folder,hia)
        previous = prior_data["cases"][key]
        for label,record in row["artifacts"].items():
            require(all(previous["artifacts"][label][k]==v for k,v in record.items()),"prior artifact")
        bulk = audit(key,folder,hia)
        before = assemble_program((folder/"bulk.asm").read_bytes())
        candidate,counts = propose(before,key)
        if key=="wire":
            report["scan_checks"] = grouped_width(candidate)
        # Directly exercise refusal to widen a non-contiguous sequence.
        from proposal import WINDOWS
        name,view,base,width = WINDOWS[key][0]
        b = next(b for b in before.as_dict()["functions"][0]["blocks"] if b["id"]==name)
        stores = [op for op in b["ops"] if op["op"]=="buffer.store"]
        stores[1]["args"][1] = stores[0]["args"][1]
        try:
            pack_window(b,view,base,width)
        except ValueError:
            pass
        else:
            raise ValueError("non-contiguous write accepted")
        artifacts = dict(base=row["artifacts"]["base"],bulk=bulk)
        graphs = {"bulk":decode(folder/"bulk.flat")[0]}
        for mode,pin in ELFS[key].items():
            tool = hia if mode=="word" else work/mode
            data = emit(tool,folder,mode,candidate)
            require(data["elf"]==pin,"unreviewed candidate image")
            graphs[mode],data["decoded"] = decode(folder/(mode+".flat"))
            artifacts[mode] = data
        coverage = examine(key,original,candidate,folder,graphs,extra(key))
        large = examine(key,original,candidate,folder,graphs,boundaries(),True) if key=="wire" else 0
        report["programs"][key] = dict(source=previous["path"],source_sha256=previous["sha256"],
            word_groups=counts,artifacts=artifacts,vm_and_replay=coverage,additional_vm=large,
            noncontiguous_store="refused")
        print(key,counts,coverage,large,flush=True)
    (work/"checked.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")


if __name__=="__main__":
    main()
