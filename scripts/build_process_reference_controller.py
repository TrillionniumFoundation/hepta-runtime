#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normal full native construction of the explicit record-first controller."""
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
  assert text.count(before)==1,(before[:100],text.count(before));changes.append((before,after));text=text.replace(before,after,1)
 change('author=r/"authoring/process_owner/bridge_author.py"','author=r/"authoring/process_owner/author_reference_controller.py"')
 change('actual=r/"scripts/runtime_process_controller.S" if q.suffix==".S"','actual=r/"scripts/runtime_process_reference_controller.S" if q.suffix==".S"')
 # This occurrence also participates in the independent complete ELF template check.
 change('prefix_bytes,holes=module.template(r/"scripts/runtime_process_controller.S",roles)','prefix_bytes,holes=module.template(r/"scripts/runtime_process_reference_controller.S",roles)')
 change('composition=json.loads((derived/"process_bridge_composition.json").read_bytes())',
  'composition=json.loads((derived/"process_reference_controller_composition.json").read_bytes())\n for name,want in composition["runtime_inputs"].items():capture(r/name,want)\n capture(r/"scripts/build_public_process_controller.py")')
 change('spec=importlib.util.spec_from_file_location("process_controller_normal_author",author)',
  'spec=importlib.util.spec_from_file_location("process_controller_normal_author",r/"authoring/process_owner/bridge_author.py")')
 start=text.index(" # Keep the v8 projection");end=text.index(" # Original v9",start);before=text[start:end]
 body=before[before.index(" command="):]
 body=body.replace('"projection"','d3_role').replace('prefix+"-projection"','prefix+"-"+d3_role').replace('out/"projection-build.stdout"','out/(d3_role+"-build.stdout")').replace('out/"projection-build.stderr"','out/(d3_role+"-build.stderr")')
 after=" # Both complete v8 leaves keep the unchanged strictD3 compiler and profile.\n build=a.native_build or out/\"d3\"\n for d3_role in [\"projection\",\"record\"]:\n"+"".join(" "+line if line.strip()else line for line in body.splitlines(keepends=True))
 change(before,after)
 change('if role=="projection":continue','if role in ("projection","record"):continue')
 inverse=text
 for before,after in reversed(changes):
  assert inverse.count(after)==1
  inverse=inverse.replace(after,before,1)
 assert inverse.encode()==raw
 compile(text,str(source),"exec")
 namespace={"__name__":"process_reference_complete_normal_build","__file__":str(Path(__file__).resolve())}
 exec(compile(text,str(source),"exec"),namespace);namespace["main"]()
if __name__=="__main__":main()
