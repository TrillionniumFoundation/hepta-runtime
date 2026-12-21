"""Freeze original support data and independent BFS expectations; no HIA build."""
from pathlib import Path
from collections import deque
import gzip
import hashlib
import json
import math
import os
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from generate import MAGIC, OUT_MAGIC, MAX_N, MAX_E, NONE, source_text

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = ROOT.parent / "residual_value_exposure"
KEY = "wsp0b80-hia-support-edit-reach-20261221-v1"
COMPILE_SOURCE = Path("/workspace/scratch/4f65de059a71/native_f32_box/compiler")


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def put(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    need(path.read_bytes() == raw, "full created-byte readback")
    return {"path": str(path), "bytes": len(raw), "sha256": digest(raw)}


def jsonbytes(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False)+"\n").encode()


def pack(rows, changed, root):
    n, e = len(rows), sum(map(len, rows))
    need(1 <= n <= MAX_N and e <= MAX_E and 0 <= root < n, "fixture envelope")
    out = bytearray(struct.pack("<8Q",MAGIC,1,n,e,root,24,8,0))
    start = 0
    for i, row in enumerate(rows):
        out.extend(struct.pack("<3Q",start,start+len(row),int(i in changed)))
        start += len(row)
    out.extend(b"".join(struct.pack("<Q",child) for row in rows for child in row))
    return bytes(out)


def bfs(rows, changed, root):
    """Queue exploration, deliberately different from native topological scan."""
    seen, queue = {root}, deque([root])
    edge_visits = 0
    while queue:
        i = queue.popleft()
        for child in rows[i]:
            edge_visits += 1
            if child not in seen:
                seen.add(child)
                queue.append(child)
    hits = sorted(seen & set(changed))
    result = struct.pack("<8Q",OUT_MAGIC,1,len(rows),root,len(seen),len(hits),
                         hits[0] if hits else NONE,1)
    result += struct.pack("<%dQ"%len(rows),*[int(i in seen) for i in range(len(rows))])
    return result, {"reachable": sorted(seen), "changed_reachable": hits,
                    "queue_nodes": len(seen), "queue_edges": edge_visits}


def main():
    start_cpu, start_wall = time.process_time_ns(), time.monotonic_ns()
    need(not (ROOT/"PREPARATION_RESULT.json").exists(), "one preparation")
    original_protocol = json.loads((ORIGINAL/"PROTOCOL.json").read_text())
    pins = {}
    for name in ("world.json.gz","e6_actions.u8","planned_actions.u8"):
        raw = (ORIGINAL/"inputs"/name).read_bytes()
        old = original_protocol["inputs"][name]
        need(len(raw)==old["bytes"] and digest(raw)==old["sha256"],"original complete identity "+name)
        pins[name] = put(ROOT/"inputs"/name, raw)
    world = json.loads(gzip.decompress((ROOT/"inputs/world.json.gz").read_bytes()))
    actions = (ROOT/"inputs/e6_actions.u8").read_bytes()
    candidate = (ROOT/"inputs/planned_actions.u8").read_bytes()
    n, root = len(world["states"]), world["root"]
    need(n==278 and root==0 and len(actions)==len(candidate)==n,"fixed actual axis")
    changed = {i for i,(a,b) in enumerate(zip(actions,candidate)) if a!=b}
    need(changed=={11,14,17,20},"complete original action difference")
    records=[]
    support_binding={"originals":pins,"changed":sorted(changed),"root":root,"laws":{}}
    def add(name, wire, expected, status, detail):
        records.append({"name":name,"status":status,"wire":put(ROOT/"inputs"/(name+".wire"),wire),
                        "expected":put(ROOT/"inputs"/(name+".expected"),expected),
                        "detail":detail})
    for law in ("independent","learned"):
        raw_law=world["raw_laws"][law]
        rows=[]
        source_edges=[]
        for i,action in enumerate(actions):
            mask=world["masks"][i]
            need(len(mask)==6 and all(type(x) is bool for x in mask) and mask[action]
                 and mask[candidate[i]],"both original actions legal")
            selected=[]
            if action not in (0,4,5):
                need(action in (1,2,3),"continuation action")
                raw_edges=raw_law["edges"][i][action-1]
                need(raw_edges,"selected row nonempty")
                for j,(mass,child,fee) in enumerate(raw_edges):
                    need(type(mass) in (int,float) and math.isfinite(mass) and mass>=0,
                         "nonnegative finite saved mass")
                    need(type(child) is int and i<child<n and
                         world["states"][child]["tick"]==world["states"][i]["tick"]+1,
                         "original strict DAG")
                    word=struct.unpack("<Q",struct.pack("<d",mass))[0]
                    positive=(word&0x7fffffffffffffff)!=0
                    need(positive==(mass>0),"bit support agrees with original numeric sign")
                    source_edges.append({"state":i,"action":action,"edge":j,"child":child,
                                         "raw_mass_word":word,"selected_positive":positive})
                    if positive:selected.append(child)
                need(selected,"selected positive support")
            rows.append(selected)
        wire=pack(rows,changed,root)
        expected,detail=bfs(rows,changed,root)
        detail.update(nodes=n,positive_edges=sum(map(len,rows)),changed=sorted(changed),
                      source="original exposed iid00, e6 selected actions, raw positive masses")
        add("actual_"+law,wire,expected,0,detail)
        support_binding["laws"][law]={"selected_edge_bindings":source_edges,
                                      "positive_edges":sum(map(len,rows)),"BFS":detail}
    fixtures=[("diamond_duplicate",[[1,2,2],[3],[3],[4],[]],{3},0),
              ("terminal_root",[[],[2],[]],{2},0),
              ("nonzero_root",[[1],[2],[3],[],[]],{0,3,4},2),
              ("single_changed_root",[[]],{0},0)]
    for name,rows,changes,r in fixtures:
        exp,detail=bfs(rows,changes,r)
        add(name,pack(rows,changes,r),exp,0,detail)
    base=pack([[1],[]],{1},0)
    bad=[]
    bad.append(("short_wire",base[:-1],1))
    raw=bytearray(base);struct.pack_into("<Q",raw,64+24*2,0)
    bad.append(("backward_edge",bytes(raw),5))
    raw=bytearray(base);struct.pack_into("<Q",raw,64+16,2)
    bad.append(("bad_changed_flag",bytes(raw),4))
    raw=bytearray(base);struct.pack_into("<Q",raw,64+24,0)
    bad.append(("noncontiguous_csr",bytes(raw),4))
    for name,wire,status in bad:add(name,wire,b"\xa5"*(64+2*8),status,{"normal_preflight_refusal":True})
    need(len(records)==10,"fixed ten cases")
    target=put(ROOT/"source/support_edit_reach.hepta",source_text().encode())
    compiler=[]
    for path in sorted(COMPILE_SOURCE.rglob("*")):
        if path.is_file() and path.suffix in (".py",".json"):
            need(not path.is_symlink(),"regular compiler source")
            raw=path.read_bytes()
            compiler.append(put(ROOT/"compiler"/path.relative_to(COMPILE_SOURCE),raw))
    binding=put(ROOT/"SUPPORT_BINDING.json",jsonbytes(support_binding))
    cases=put(ROOT/"CASES.json",jsonbytes(records))
    result={"schema":"hepta.hia.support-reach.prepare.v1","key":KEY,"originals":pins,
            "generated_hia":target,"source_generation_calls":1,"compiler_files":compiler,
            "support_binding":binding,"cases":cases,"native_calls":0,"compiler_calls":0,
            "BFS_calls":6,"model_calls":0,"value_DP_calls":0,
            "preparation_CPU_ns":time.process_time_ns()-start_cpu,
            "preparation_wall_ns":time.monotonic_ns()-start_wall}
    put(ROOT/"PREPARATION_RESULT.json",jsonbytes(result))
    print(json.dumps({"key":KEY,"source":target,"case_count":len(records),
                      "compiler_files":len(compiler),"native_calls":0},sort_keys=True))


if __name__=="__main__":main()
