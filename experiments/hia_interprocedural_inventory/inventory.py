# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Classify every tracked .hepta input in the specified snapshots. No target code generation."""
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import sys


def sha(data):
    return sha256(data).hexdigest()


def wire(value):
    return json.dumps(value,sort_keys=True,separators=(",",":")).encode()+b"\n"


def scan(pair):
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program import verify_program
    root,path = pair
    raw = path.read_bytes()
    row = dict(path=path.relative_to(root).as_posix(),sha256=sha(raw))
    data = json.loads(raw) if raw.lstrip().startswith(b"{") else None
    try:
        core = verify_program(data) if data is not None else assemble_program(raw)
    except ValueError as exc:
        row["class"] = "unverified"
        row["error"] = type(exc).__name__
        return row
    doc = core.as_dict()
    functions = doc["functions"]
    table = {f["name"]:f for f in functions}
    edges = {k:[o["attrs"]["function"] for b in f["blocks"] for o in b["ops"] if o["op"]=="call"]
             for k,f in table.items()}
    row.update(functions=len(functions),calls=sum(map(len,edges.values())),
               exports=len(doc.get("exports",[])),schema=doc["schema"].rsplit(".",1)[-1])
    # Distinguish the whole-file policy from individual pure roots in mixed sources.
    pure = {f["name"] for f in functions if not f["effects"]}
    candidates = {name for name in pure if edges[name] and all(t in pure for t in edges[name])}
    callers = []
    for name in sorted(candidates):
        seen,stack = set(),[name]
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            if current not in pure:
                break
            stack.extend(edges[current])
        if seen<=pure:
            callers.append(name)
    row.update(pure_callers=len(callers),exported_pure_callers=len(set(callers)&set(doc.get("exports",[]))))
    if len(functions)<=1:
        group = "one_or_none"
    elif not row["calls"]:
        group = "no_call"
    elif any(f["effects"] for f in functions):
        group = "declared_effects"
    elif row["exports"]!=1:
        group = "export_count"
    elif doc["schema"] not in ("hepta.hia.program.v8","hepta.hia.program.v9"):
        group = "schema"
    else:
        entry, = doc["exports"]
        sig = table[entry]
        row.update(entry=entry,arity=len(sig["params"]),public_first=entry==functions[0]["name"])
        reachable = set()
        pending = [entry]
        while pending:
            key = pending.pop()
            if key in reachable:
                continue
            reachable.add(key)
            pending.extend(edges[key])
        row["reachable"] = len(reachable)
        ty = sig["returns"][0] if len(sig["returns"])==1 else None
        if not edges[entry]:
            group = "no_public_call"
        elif any(len(f["blocks"])!=1 or f["blocks"][0]["term"]["op"]!="ret" for f in functions):
            group = "control_flow"
        elif ty not in ("u8","u32") or any(f["returns"]!=[ty] or len(f["params"])!=int(
                f["name"]!=entry or row["arity"]!=0) or any(a["type"]!=ty for a in f["params"])
                for f in functions):
            group = "signature"
        elif any(o["op"] not in ("const","call","int.add.wrap","int.sub.wrap")
                 or len(o["out"])!=1 or o["out"][0]["type"]!=ty
                 for f in functions for b in f["blocks"] for o in b["ops"]):
            group = "other_ops"
        else:
            group = ("static_" if not row["arity"] else "unary_")+ty
    row["class"] = group
    return row


def main():
    hepta,runtime,directory = map(lambda arg:Path(arg).resolve(strict=True),sys.argv[1:])
    sys.path.insert(0,str(hepta))
    reference = (hepta/"experiments/hia_runtime_corpus/sources.jsonl").read_text().splitlines()
    expected = {name:sha for name,sha,_ in map(json.loads,reference)}
    if len(expected)!=791:
        raise ValueError("runtime inventory")
    result = {}
    with ProcessPoolExecutor(max_workers=3) as pool:
        for label,root in (("Hepta",hepta),("hepta-runtime",runtime)):
            files = sorted(root.rglob("*.hepta"))
            if any(f.is_symlink() or not f.is_file() for f in files):
                raise ValueError("regular files required")
            rows = list(pool.map(scan,((root,f) for f in files),chunksize=2))
            inventory = {r["path"]:r["sha256"] for r in rows}
            if label=="hepta-runtime" and inventory!=expected:
                raise ValueError("different Runtime sources")
            if label=="Hepta" and len(files)!=562:
                raise ValueError("expected Hepta snapshot with 562 paths")
            cases = {r["path"]:r["sha256"] for r in rows if r["class"].startswith(("unary_","static_"))}
            details = b"".join(wire(row) for row in rows)
            (directory/(label+".jsonl")).write_bytes(details)
            result[label] = dict(paths=len(files),distinct_sha256=len(set(inventory.values())),
                        inventory_sha256=sha(wire(inventory)),rows_sha256=sha(details),
                        mixed_with_pure_roots=sum(r["class"]=="declared_effects" and r.get("pure_callers",0)>0 for r in rows),
                        mixed_with_exported_pure_roots=sum(r["class"]=="declared_effects" and
                                                  r.get("exported_pure_callers",0)>0 for r in rows),
                        classes=dict(Counter(row["class"] for row in rows)),candidates=cases)
    print(json.dumps(result,indent=2,sort_keys=True))


if __name__=="__main__":
    main()
