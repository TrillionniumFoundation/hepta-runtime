#!/usr/bin/env python3
"""Time only the unchanged data-only ledger relation construction."""
import ast
import difflib
import hashlib
import json
from pathlib import Path
import time

root = Path(__file__).resolve().parent
reader = (root / "final-reader.py").read_bytes()
tree = ast.parse(reader)
helpers = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in {"require", "fusion_replay"}]
assert len(helpers) == 2
scope = {}
exec(compile(ast.Module(body=helpers, type_ignores=[]), "<original-data-replay>", "exec"), scope)
old = (root / "success/previous-ledger.json").read_bytes()
new = (root / "success/REA_6_8_0_LEDGER_R9_CANDIDATE.json").read_bytes()
row = json.loads((root / "original-ledger-relation-row.json").read_bytes())
def pin(raw):
    return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
assert {**pin(old),"mode":0o644} == row["current"]
native = scope["fusion_replay"](old,row["native_to_current_edits"],reverse=True)
assert {**pin(native),"mode":0o644} == row["native"]
assert scope["fusion_replay"](native,row["native_to_current_edits"],reverse=False) == old
left,right=native.decode().splitlines(keepends=True),new.decode().splitlines(keepends=True)
start=time.monotonic()
edits=[{"native_lines":[a,b],"current_lines":[c,d],"native_text":"".join(left[a:b]),"current_text":"".join(right[c:d])}
       for kind,a,b,c,d in difflib.SequenceMatcher(a=left,b=right,autojunk=False).get_opcodes() if kind!="equal"]
seconds=time.monotonic()-start
assert scope["fusion_replay"](native,edits,reverse=False) == new
assert scope["fusion_replay"](new,edits,reverse=True) == native
result={"schema":"hepta.runtime.r9-original-ledger-relation-author-timing.v1",
        "reader":pin(reader),"original_R8_page_git_blob":"e2cace650a02ef038bf686e1c4d6fc63b9b1b1a6",
        "native":pin(native),"previous":pin(old),"current":pin(new),
        "native_lines":len(left),"current_lines":len(right),"full_original_SequenceMatcher_autojunk_false":True,
        "seconds":seconds,"edits":len(edits),"full_original_bidirectional_byte_replay":True,
        "scope":"ordinary JSON ledger author only; no native execution or new195 qualification",
        "outer_standalone_limit_seconds":60,"production_original_300_60_limits_unchanged":True}
(root/"ledger-relation-timing.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
(root/"current-ledger-full-relation.json").write_text(json.dumps({"current":{**pin(new),"mode":0o644},"native":row["native"],"native_to_current_edits":edits},sort_keys=True,indent=2)+"\n")
print(json.dumps(result,sort_keys=True),flush=True)

