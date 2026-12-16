# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Exact one-shot source carrier admission; no external source imports."""
import hashlib,json,sys,types
raw=sys.stdin.buffer.read(1048577)
if len(raw)!=549136 or hashlib.sha256(raw).hexdigest()!="a339325c06b36bf3652bba8b7039b3806c0c10270f5308d8201823698003e5df":
    raise ValueError("frozen staging carrier differs")
def pairs(items):
    out={}
    for key,value in items:
        if key in out:raise ValueError("duplicate carrier key")
        out[key]=value
    return out
package=json.loads(raw,object_pairs_hook=pairs)
files={row["path"]:row for row in package["files"]}
if len(files)!=len(package["files"]):raise ValueError("duplicate carrier path")
for name in ("control/common.py","control/stage.py"):
    item=files[name]
    source=item["content"].encode("utf-8")
    if len(source)!=item["bytes"] or hashlib.sha256(source).hexdigest()!=item["sha256"]:
        raise ValueError("sealed staging program differs")
if len(sys.argv)!=2:raise ValueError("publication argument required")
module=types.ModuleType("common")
exec(compile(files["control/common.py"]["content"],"<sealed-common>","exec"),module.__dict__)
sys.modules["common"]=module
scope={"__name__":"_sealed_wsp_stage_"}
exec(compile(files["control/stage.py"]["content"],"<sealed-stage>","exec"),scope)
scope["main"](package,sys.argv[1])
