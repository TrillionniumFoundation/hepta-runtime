# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check the new generic lowering separately from the Runtime parent selection."""
import json
from pathlib import Path
import signal
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from pins import TOOLS,pinned,require,digest

INVENTORY = "a751fa35b86b85d19a6a4f1d59f3222cd791e878a3fe9e4ac49a3fd06ab6bad4"


def fixtures():
    from tools.hia_selfhost_bulk import bulk_cases,fixture_source,oracle
    rows = list(bulk_cases())
    for n in (*range(66),71,96,127,128,129,257,4097):
        rows.append(dict(id="unaligned_"+str(n),opcode="buffer.copy_range",values=[3,5,n],
                         source_hex=bytes((i*19+13)&255 for i in range(5+n)).hex(),
                         initial_hex=(b"?"*(n+3)).hex(),prior_store=True))
    for row in rows:
        trap,final = oracle(row)
        yield (row["id"],fixture_source(row),bytes.fromhex(row["source_hex"]),
               bytes.fromhex(row["initial_hex"]),final,None if trap else 0)
    for read in ("le","be"):
        for write in ("le","be"):
            for sl,dl in ((9,11),(8,11),(9,10)):
                text = f"""hia-asm.v1 hepta.hia.program.v9 wordcopy
fn f0(s:readbuf,d:mutbuf,w:mutbuf) -> (u32) effects(read,write,trap) entry(b0)
block b0(s:readbuf,d:mutbuf,w:mutbuf)
  first:usize = const() {{"value":0}}
  prior:u8 = const() {{"value":107}}
  _ = buffer.store(d,first,prior)
  a:usize = const() {{"value":1}}
  b:usize = const() {{"value":3}}
  v:u64 = buffer.load.u64.{read}(s,a)
  _ = buffer.store.u64.{write}(d,b,v)
  low:u32 = int.cast(v) {{"mode":"wrap"}}
  ret(low)
end
"""
                src = bytes(range(sl))
                before = b"x"*dl
                after = bytearray(before)
                after[0] = 107
                status = None
                if sl>=9 and dl>=11:
                    v = int.from_bytes(src[1:9],"little" if read=="le" else "big")
                    after[3:11] = v.to_bytes(8,"little" if write=="le" else "big")
                    status = v&0xffffffff
                yield f"word_{read}_{write}_{sl}_{dl}",text.encode(),src,before,bytes(after),status


def main():
    hepta,work = [Path(x).resolve(strict=True) for x in sys.argv[1:3]]
    sys.path.insert(0,str(hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_agent_buffers import reference_observation
    from tools.qualify_hia_selfhost import invoke,CHILD
    from tools.hia_selfhost_bulk import bulk_refusals
    pinned(CHILD,"e7558d8f5d2adbae94125666f551df223546ecd078c2eccd8c56448af4c4400d")
    pinned(hepta/"tools/hia_selfhost_bulk.py","076a2cd18fe0594957523343ff862a2a355a32cc417958eedca4f964ea23b661")
    for mode,pin in TOOLS.items():
        pinned(work/mode,pin)
    store = work/"controls"
    store.mkdir(exist_ok=True)
    rows = list(fixtures())
    records = {}
    trap_count = 0
    for name,source,src,initial,final,status in rows:
        core = assemble_program(source)
        call = {"function":"f0","arguments":[{"bytes_hex":s.hex()} for s in (src,initial,b"xx")]}
        vm = reference_observation(core,call,(("f0",1048576),),steps=1_000_000,heap=0)
        result = vm.get("values",[None])[0]
        require(vm["status"]==("trapped" if status is None else "returned")
                and (status is not None or vm["trap_code"]=="bounds")
                and status==result and vm["buffers"][1]["sha256"]==digest(final),"fixture VM "+name)
        if status is None:
            trap_count+=1
        records[name] = dict(core=core.sha256,images={})
        for mode in TOOLS:
            image = subprocess.check_output([work/mode],input=source,timeout=5)
            records[name]["images"][mode] = digest(image)
            (store/(name+"-"+mode+".flat")).write_bytes(image)
        if name.startswith("move_within"):
            require(records[name]["images"]["indexed"]==records[name]["images"]["hybrid"],
                    "move must not enter the disjoint-copy path")
    key = digest(json.dumps(records,sort_keys=True,separators=(",",":")).encode())
    refused = bulk_refusals()
    for source in refused.values():
        for mode in TOOLS:
            process = subprocess.run([work/mode],input=source,capture_output=True,timeout=5)
            require(process.returncode==2 and not process.stdout,"typed rejection")
    print(key,len(rows),trap_count,len(refused),flush=True)
    if "--native" not in sys.argv:
        return
    require(key==INVENTORY,"unknown fixture objects")
    for name,_,src,initial,final,status in rows:
        for mode in TOOLS:
            image = store/(name+"-"+mode+".flat")
            pinned(image,records[name]["images"][mode])
            r,data = invoke(store,name+"-"+mode,image,src,capacity=len(initial),workspace_size=2,
                            output_initial=initial,workspace_fill=120,observe_trap_writes=True)
            require(r["shared_output_observation"]["available"] and data==final,"output prefix "+name)
            if status is None:
                require(r["status"]=="child_failed" and r["returncode"]==-signal.SIGILL,"trap "+name)
            else:
                require(r["status"]=="returned" and r["source_unchanged"] and r["result_u64"]==status,
                        "fixture return "+name)
    summary = dict(inventory_sha256=key,cases=len(rows),native=len(rows)*len(TOOLS),
                   expected_sigill=trap_count*len(TOOLS),refusals=len(refused)*len(TOOLS))
    (work/"controls.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print(summary)


if __name__=="__main__":
    main()
