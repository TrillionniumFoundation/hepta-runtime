#!/usr/bin/env python3
"""Derive the complete public249 builders from the exact public207 preimages."""
from pathlib import Path
import argparse,ast,hashlib,json
def pin(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--runtime',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 root=a.runtime.resolve(strict=True);here=Path(__file__).resolve().parent;prior=here/'public_base'
 binding_raw=(prior/'native/runtime_mcp_sources.json').read_bytes()
 assert pin(binding_raw)==dict(bytes=300122,sha256='4de38951a2a0f70766ac8c65f147b26415db2e59744329031ce33ece01e1010c')
 binding=json.loads(binding_raw);edits=json.loads((here/'BUILDER_EDITS.json').read_bytes())
 assert set(edits)=={'scripts/public_nine_build.py','scripts/hia_native_runtime_mcp_build.py'}
 out=a.output.absolute();assert not out.exists();out.mkdir(parents=True);proof={}
 for path,steps in edits.items():
  raw=(prior/path).read_bytes();assert pin(raw)==binding['sources'][path]
  old=raw.decode();current=old
  for before,after,count in steps:
   assert current.count(before)==count,(path,before);current=current.replace(before,after)
  inverse=current
  for before,after,count in reversed(steps):
   assert inverse.count(after)==count,(path,after);inverse=inverse.replace(after,before)
  assert inverse==old
  ast.parse(current)
  target=out/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_text(current)
  proof[path]=dict(original=pin(raw),current=pin(current.encode()),edits=steps,entire_source_inverse=True)
 report=dict(schema='hepta.runtime.public-inode.builder-author.v1',sources=proof,
             direct_hia=144,physical_images=148,runtime_hia_instances=249,private_slots=98,
             original_inner_timeouts_unchanged=True,original_workflow_15_minutes_unchanged=True,
             public_route_qualified=False,deep_json_resource_semantics_qualified=False)
 (out/'DERIVATION.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(json.dumps({k:v for k,v in report.items() if k!='sources'},sort_keys=True),flush=True)
if __name__=='__main__':main()
