#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normal full native construction for the explicit public Process successor.

The whole original checked driver is retained and inverse-bound. Its native
root, D3, packer, all-source capture and complete-buffer checks are unchanged.
"""
from pathlib import Path
import hashlib,sys
sys.dont_write_bytecode=True
PRIOR_SHA="0a58de64d571a703473b8b61b0918b4b99b0c46d50ac3052bd9fd794fd250606"
def main():
 source=Path(__file__).resolve().with_name("build_public_process_controller.py")
 raw=source.read_bytes();assert hashlib.sha256(raw).hexdigest()==PRIOR_SHA
 text=raw.decode();changes=[]
 def change(before,after):
  nonlocal text
  assert text.count(before)==1,(before,text.count(before))
  changes.append((before,after));text=text.replace(before,after,1)
 change('author=r/"authoring/process_owner/bridge_author.py"','author=r/"authoring/process_owner/author_public_transition.py"')
 change('composition=json.loads((derived/"process_bridge_composition.json").read_bytes())',
        'composition=json.loads((derived/"process_public_transition_composition.json").read_bytes())\n for name,want in composition["runtime_inputs"].items():capture(r/name,want)\n capture(r/"scripts/build_public_process_controller.py")')
 change('spec=importlib.util.spec_from_file_location("process_controller_normal_author",author)',
        'spec=importlib.util.spec_from_file_location("process_controller_normal_author",r/"authoring/process_owner/bridge_author.py")')
 inverse=text
 for before,after in reversed(changes):inverse=inverse.replace(after,before,1)
 assert inverse.encode()==raw
 namespace={"__name__":"process_public_transition_complete_build","__file__":str(Path(__file__).resolve())}
 exec(compile(text,str(source),"exec"),namespace);namespace["main"]()
if __name__=="__main__":main()
