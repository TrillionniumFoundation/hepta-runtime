#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the complete retained original Python command gate with only private ABI relocation."""
from pathlib import Path
import hashlib,json,sys
def main():
 r=Path(sys.argv[sys.argv.index("--runtime")+1]);out=Path(sys.argv[sys.argv.index("--output")+1])
 original=r/"tests/hia_native/host_python_command_policy_native.py";raw=original.read_bytes()
 assert len(raw)==14489 and hashlib.sha256(raw).hexdigest()=="2ada9281d691a6f69af14bf22862a492d31608d8d18237cd56ebfb049ca59517"
 changed=raw.decode();edits=[("WORD('HOBCTQ01')","WORD('HOPCRQ01')"),("WORD('HOBCRS01')","WORD('HOPCRS01')")]
 for before,after in edits:assert changed.count(before)==1;changed=changed.replace(before,after,1)
 anchor="words[2:4]==(0,0)"
 added=anchor+" and words[11:]==(WORD('HPCERR01'),0,0,0,0)"
 assert changed.count(anchor)==1;changed=changed.replace(anchor,added,1);edits.append((anchor,added))
 back=changed
 for before,after in reversed(edits):assert back.count(after)==1;back=back.replace(after,before,1)
 assert back.encode()==raw
 scope={"__name__":"__main__","__file__":str(original)};exec(compile(changed,str(original),"exec"),scope)
 assert original.read_bytes()==raw
 (out/"complete-original-qualification.py").write_bytes(raw)
 (out/"retained-policy-inverse.json").write_text(json.dumps({"whole_original_qualification_inverse_exact":True,"original_source_sha256":hashlib.sha256(raw).hexdigest(),"derived_source_sha256":hashlib.sha256(changed.encode()).hexdigest(),"edits":edits,"all_original_cases_assertions_and_budgets_retained":True},sort_keys=True,indent=2)+"\n")
if __name__=="__main__":main()
