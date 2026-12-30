# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Filter verified input paths by explicit sites. This step emits no native code."""
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import sys

SNAPSHOTS = {
    "Hepta":"9b48fdb7c3ea1e9b514c15436356f68ead4c674e5b0483efdc3a771a54ba1d6d",
    "hepta-runtime":"0fcb3e53bbaaa748dc29283dcca200bd685917aa38dfa3541b65393e2679d5ee",
}
PROFILE = ["readbuf","mutbuf","mutbuf"]


def digest(raw):
    return sha256(raw).hexdigest()


def inspect(item):
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program import verify_program
    root,row = item
    path = row["path"]
    raw = (root/path).read_bytes()
    if row["sha256"]!=digest(raw):
        raise ValueError(path)
    is_json = raw.lstrip().startswith(b"{")
    try:
        core = verify_program(json.loads(raw)) if is_json else assemble_program(raw)
    except ValueError:
        return "unverified"
    d = core.as_dict()
    fns = {f["name"]:f for f in d["functions"]}
    ops = {k:[o for b in f["blocks"] for o in b["ops"]] for k,f in fns.items()}
    calls = {k:[o["attrs"]["function"] for o in body if o["op"]=="call"] for k,body in ops.items()}
    if len(fns)<2:
        return "one_or_none"
    if not any(calls.values()):
        return "no_calls"
    if not any(f["effects"] for f in fns.values()):
        return "no_declared_effects"
    leaves = {k for k,f in fns.items() if not calls[k] and len(f["blocks"])==1
              and f["blocks"][0]["term"]["op"]=="ret"}
    first = d["functions"][0]
    profile = [p["type"] for p in first["params"]]==PROFILE and first["returns"]==["u32"]
    targets = Counter(t for body in calls.values() for t in body if t in leaves)
    selected = [k for k in targets if k in calls[first["name"]]]
    read = sum(n for k,n in targets.items() if any(o["op"]=="buffer.load" for o in ops[k]))
    write = sum(n for k,n in targets.items() if any(o["op"]=="buffer.store" for o in ops[k]))
    return dict(path=path,sha256=row["sha256"],n=len(raw),kernel=profile,json=is_json,
                sites=sum(targets.values()),read=read,write=write,first_targets=len(selected),
                first_sites=sum(t in leaves for t in calls[first["name"]]),functions=len(fns))


def main():
    hepta,runtime,out = [Path(x).resolve(strict=True) for x in sys.argv[1:]]
    sys.path.insert(0,str(hepta))
    with ProcessPoolExecutor(max_workers=3) as pool:
        for label,root in zip(SNAPSHOTS,(hepta,runtime),strict=True):
            paths = sorted(root.rglob("*.hepta"))
            if any(p.is_symlink() or not p.is_file() for p in paths):
                raise ValueError("regular inputs required")
            hashes = {p.relative_to(root).as_posix():digest(p.read_bytes()) for p in paths}
            data = json.dumps(hashes,sort_keys=True,separators=(",",":")).encode()+b"\n"
            if digest(data)!=SNAPSHOTS[label]:
                raise ValueError("inventory "+label)
            src = ({"path":p,"sha256":h} for p,h in hashes.items())
            results = list(pool.map(inspect,((root,r) for r in src),chunksize=2))
            rows = [r for r in results if isinstance(r,dict)]
            print(label,"excluded",dict(Counter(r for r in results if isinstance(r,str))))
            output = "".join(json.dumps(r,sort_keys=True,separators=(",",":"))+"\n" for r in rows)
            (out/(label+".jsonl")).write_bytes(output.encode())
            print(label,len(rows),digest(output.encode()),{k:sum(bool(r[k]) for r in rows) for k in
                  ("sites","kernel","first_targets","read","write")},
                  "kernel_with_leaf",sum(r["kernel"] and r["first_targets"]>0 for r in rows),flush=True)


if __name__=="__main__":
    main()
