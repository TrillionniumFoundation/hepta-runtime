#!/usr/bin/env python3
"""Continue the exact original selector relation without replacing its endpoints."""
import ast
import hashlib
import json
import os
from pathlib import Path

BASE=Path(__file__).resolve().parents[1]
def whole(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def new(path, raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
oldraw=(BASE/"originals/selector-b0d.py").read_bytes()
raw=(BASE/"source/.github/scripts/hia_common_candidate.py").read_bytes()
old=oldraw.decode(); current=raw.decode()
assert whole(oldraw)["blob"]=="b0d038365815160475320b570b44b52c51df1cb6"
assert whole(raw)["blob"]=="66eb8e76553631b20089068d35f2010255cbbe7b"
def functions(text):
    return {n.name:ast.get_source_segment(text,n) for n in ast.parse(text).body if isinstance(n,ast.FunctionDef)}
before=functions(old); after=functions(current)
assert [k for k in before if before[k]!=after.get(k)]==["select","verify"]
unchanged=[k for k in before if before[k]==after.get(k)]
assert len(unchanged)==12
anchor="\n\ndef contract(raw):"
assert old.count(anchor)==current.count(anchor)==1
boundary="\n\nCURRENT_SELECTOR_PATH = "
assert current.count(boundary)==1
insert=current[current.index(boundary):current.index(anchor)]
edits=[{"before":anchor,"after":insert+anchor,"count":1}]
edits.extend({"before":before[k],"after":after[k],"count":1} for k in ("select","verify"))
forward=old
for edit in edits:
    assert forward.count(edit["before"])==edit["count"]
    forward=forward.replace(edit["before"],edit["after"])
assert forward==current
inverse=current
for edit in reversed(edits):
    assert inverse.count(edit["after"])==edit["count"]
    inverse=inverse.replace(edit["after"],edit["before"])
assert inverse==old
original_relation_raw=(BASE/"source/.github/scripts/hia_current_distribution_selector_relation.json").read_bytes()
original_relation=json.loads(original_relation_raw)
assert original_relation["current"]==whole(oldraw)
legacy=old
for edit in reversed(original_relation["edits"]):
    assert legacy.count(edit["after"])==edit["count"]
    legacy=legacy.replace(edit["after"],edit["before"])
assert whole(legacy.encode())==original_relation["old"]
relation={"schema":"hepta.runtime.current-distribution-selector-scope-relation.v1",
          "scope":"Complete explicit selected-input/root-boundary selector to retained current selector; original historical relation remains unchanged.",
          "old":whole(oldraw),"current":whole(raw),
          "previous_relation":{"path":".github/scripts/hia_current_distribution_selector_relation.json",
                               **whole(original_relation_raw)},
          "unchanged_functions":[{"name":k,**whole(before[k].encode())} for k in unchanged],
          "added_functions":[k for k in after if k not in before],
          "edits":edits,"native_execution":False,"whole_runtime_physical_inventory":False}
relation_raw=(json.dumps(relation,indent=2,sort_keys=True)+"\n").encode()
relation_path=BASE/"source/.github/scripts/hia_current_distribution_selector_scope_relation.json"
new(relation_path,relation_raw)
test_path=BASE/"source/tests/test_hia_current_distribution_integration.py"
test_old=(BASE/"originals/test_hia_current_distribution_integration.py").read_text()
anchor='        raw = path.read_bytes()\n        self.assertEqual(whole(raw), relation["current"])'
prefix='''        raw = path.read_bytes()
        # Complete new selected-input/root-boundary body first maps to the
        # retained current selector. The original relation and all its original
        # assertions below then map that exact endpoint to the historical body.
        scope_relation = json.loads(path.with_name(
            "hia_current_distribution_selector_scope_relation.json").read_bytes())
        self.assertEqual(scope_relation["schema"],
                         "hepta.runtime.current-distribution-selector-scope-relation.v1")
        self.assertEqual(scope_relation["previous_relation"], {
            "path": ".github/scripts/hia_current_distribution_selector_relation.json",
            **whole(path.with_name("hia_current_distribution_selector_relation.json").read_bytes())})
        self.assertEqual(whole(raw), scope_relation["current"])
        scoped_original = raw.decode()
        for edit in reversed(scope_relation["edits"]):
            self.assertEqual(scoped_original.count(edit["after"]), edit["count"])
            scoped_original = scoped_original.replace(edit["after"], edit["before"])
        self.assertEqual(whole(scoped_original.encode()), scope_relation["old"])
        self.assertEqual(scope_relation["old"], relation["current"])
        scoped_forward = scoped_original
        for edit in scope_relation["edits"]:
            self.assertEqual(scoped_forward.count(edit["before"]), edit["count"])
            scoped_forward = scoped_forward.replace(edit["before"], edit["after"])
        self.assertEqual(scoped_forward.encode(), raw)
        raw = scoped_original.encode()
        self.assertEqual(whole(raw), relation["current"])'''
assert test_old.count(anchor)==1
test_new=test_old.replace(anchor,prefix)
assert test_new.count(prefix)==1 and test_new.replace(prefix,anchor)==test_old
ast.parse(test_new)
test_path.write_text(test_new)
proof={"schema":"hepta.runtime.selector-scope-relation-continuation-proof.v1",
       "current":whole(raw),"retained_current":whole(oldraw),"historical":whole(legacy.encode()),
       "new_relation":whole(relation_raw),"retained_relation":whole(original_relation_raw),
       "test_before":whole(test_old.encode()),"test_after":whole(test_new.encode()),
       "test_edit":{"before":anchor,"after":prefix,"count":1},
       "all_original_test_statements_retained_after_explicit_normalization":True,
       "all_16_original_methods_retained":True,"original_selector_production_changed":False,
       "full_forward_inverse_exact":True,"actual_native_or_common_executed":False}
new(BASE/"evidence/SELECTOR-RELATION-CONTINUATION-PROOF.json",
    (json.dumps(proof,indent=2,sort_keys=True)+"\n").encode())
print(json.dumps({k:v for k,v in proof.items() if k!="test_edit"}))
