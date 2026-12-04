#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add exact lstat/getuid observations while preserving the complete prior IO policy."""
from pathlib import Path
import argparse,importlib.util,json,sys
HERE=Path(__file__).resolve().parent
EDITS=[["kind>5","kind>7"],["if kind>=4 and n!=0:","if (kind==4 or kind==5 or kind==7) and n!=0:"],["        if kind==2:\n","        if kind==2 or kind==6:\n"],["return issue(w,3,512,n,base,0,0)","return issue(w,3,512,n,base,choose(kind==6,256,0),0)"],["        put(w,8,8)\n        return issue(w,23,base,390,0,0,0)","        if kind==7:\n            put(w,8,11)\n            return issue(w,36,0,0,0,0,0)\n        put(w,8,8)\n        return issue(w,23,base,390,0,0,0)"],["    elif phase!=3 and phase!=5 and phase!=10:\n","    elif phase==11:\n        if acknowledged(w,36)==False:\n            return INVALID\n        error=get(w,336)\n        if error==4:\n            return issue(w,36,0,0,0,0,0)\n        if error!=0:\n            fail(w,error)\n        else:\n            if get(w,328)>4294967295:\n                return INVALID\n            put(w,base,get(w,328))\n            put(w,48,8)\n            put(w,8,10)\n    elif phase!=3 and phase!=5 and phase!=10:\n"]]
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location("system_io_support",r/"authoring/public_publication_v1/source_support.py")
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 old=(r/"native/host_observation_io.hepta").read_bytes()
 assert support.SHA(old)=="6c42171d4624c9bceb53daac24a5e41a07d1abca4cbe54a38ac10916c293e219"
 before=(HERE/"io.pseudo").read_text();after=before
 for a,b in EDITS:
  assert a in after;after=after.replace(a,b)
 inverse=after
 for a,b in reversed(EDITS):inverse=inverse.replace(b,a)
 assert inverse==before
 entry=after[:after.index("\ndef fail(")]
 meta=json.loads((r/"native/host_observation_io_composition.json").read_bytes())
 raw,names,proof=support.compile_delta(support.tools(hepta),old,meta["aliases"],entry,
  {"REQUEST":support.WORD("HOBIRQ01"),"RESPONSE":support.WORD("HOBIRS01"),"WORK":support.WORD("HOBIWS01"),"ACTION":support.WORD("HJAUA001"),
   "INVALID":0xffffffff,"GROW_WORK":0xffffffef,"GROW_OUTPUT":0xffffffee,"EFFECT":0xfffffff0},"runtime_host_observation_system_io")
 proof.update(schema="hepta.runtime.host-observation-system-io.author.v1",aliases=names,predecessor=support.identity(old),
  whole_author_inverse=True,edits=EDITS,new_io_kinds={6:"lstat",7:"getuid"},old_five_io_kinds_retained=True,
  author=support.identity(Path(__file__).read_bytes()),actual_public_qualified=False)
 return {"host_observation_system_io.hepta":raw,"host_observation_system_io_composition.json":support.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for n,raw in files.items():(a.output/n).write_bytes(raw)
 print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")}))
if __name__=="__main__":main()
