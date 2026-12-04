#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author complete typed certificate and checkpoint projections in HIA."""
import argparse,ast,copy,importlib.util,json,sys
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();root=a.runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location("certificate_params_support",root/"authoring/public_publication_v1/source_support.py")
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support);api=support.tools(a.hepta)
 original=(root/"tests/hia_native/bellman_params_ci/source/native/bellman_params.hepta").read_bytes()
 assert support.SHA(original)=="e4f02f4bba338b1a77bb60319f39576471138bc5596280856c374fc3921d712e"
 names=json.loads((root/"tests/hia_native/bellman_params_ci/source/native/bellman_params.names.json").read_text())
 # The source tree retains each map member in input order. Typed projection
 # owns duplicate-known and deny-unknown rules for its own declared structures.
 prior_author=(root/"tests/hia_native/bellman_params_ci/source/native/bellman_params.author.txt").read_bytes()
 value=next(n for n in ast.parse(prior_author.decode()).body if isinstance(n,ast.FunctionDef) and n.name=="value")
 cut=next(i for i,n in enumerate(value.body) if isinstance(n,ast.Assign) and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="identifier")
 assert [ast.unparse(n) for n in value.body[:2]]==["p = space(s, get(w, P + 24))", "if p >= length(s):\n    return fail(w)"]
 branch=ast.parse("if ignored_member(s,w,parent)!=0:\n    kind=0\n    end=ignored_value(s,w,p)\n    if end==0:\n        return fail(w)\n").body[0]
 branch.orelse=value.body[2:cut]
 value.body=value.body[:2]+[branch]+value.body[cut:]
 adaptation="def key_order(s:readbuf,w:mutbuf,a:u64,ae:u64,b:u64,be:u64) -> u64:\n    return 1\n"
 adaptation+=ast.unparse(ast.fix_missing_locations(value))+"\n"+(HERE/"ignored.pseudo").read_text()
 parser_constants=dict(P=16384,META=8192,FIELDS=32768)
 relaxed,_,delta=support.compile_delta(api,original,names,adaptation,parser_constants,"certificate_preserved_member_parser")
 fields=json.loads((HERE/"fields.json").read_text());emit=["def init_fields(w:mutbuf) -> u64:"]
 at=33792
 for i,text in enumerate(fields):
  if not i:continue
  raw=text.encode();emit += ["    put(w,FIELDS+"+str(i*16)+","+str(at)+")","    put(w,FIELDS+"+str(i*16+8)+","+str(len(raw))+")"]
  for k in range(0,len(raw),8):emit.append("    put(w,"+str(at+k)+","+str(int.from_bytes(raw[k:k+8].ljust(8,b"\0"),"little"))+")")
  at+=(len(raw)+7)//8*8
 emit.append("    return 0")
 assert at<40000
 pseudo=(HERE/"params.pseudo").read_text()+"\n"+"\n".join(emit)+"\n"
 constants=dict(P=16384,META=8192,FIELDS=32768,ROOT_REF=40000,SOURCE_REF=40100,ROW_REF=40200,
  CHECKPOINT_REF=40300,NETWORK_REF=40400,REQUEST=support.WORD("HWCPRQ01"),RESULT=support.WORD("HWCPRS01"),
  INVALID=0xffffffff,CAPACITY=0xfffffffe,MAXIMUM=0xffffffffffffffff)
 roots={n:names[n] for n in ("scan","node","text_is","key_is","children","read64","get","put","decoded","parse","classify","unsigned_float")}
 raw,aliases,proof=support.compile_new(api,relaxed,roots,pseudo,constants,"runtime_continuation_certificate_params")
 proof.update(schema="hepta.runtime.continuation-certificate-params.author.v1",aliases=aliases,constants=constants,
  original_parser=support.identity(original),original_parser_author=support.identity(prior_author),preserved_member_parser=delta,
  exact_numeric_owner="native/serde_json.hepta/f3 complete closure",fields=fields,
  author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
 out=a.output.absolute();out.mkdir(parents=True,exist_ok=True)
 (out/"continuation_certificate_params.hepta").write_bytes(raw)
 (out/"continuation_certificate_params_composition.json").write_bytes(support.ENCODE(proof))
 print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")}))
if __name__=="__main__":main()
