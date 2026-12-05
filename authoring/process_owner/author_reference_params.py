#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain every Process parameter API and expose original pre-config job-id and wait rules."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","hepta","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute()
 spec=importlib.util.spec_from_file_location("reference_params_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(a.hepta);assemble,render=api[3:]
 raw=(r/"native/process_key_projection.hepta").read_bytes();assert (len(raw),s.SHA(raw))==(239787,"e05a7bab158b437e0879e38beba2ad4a871d7ffec33ddaffa4a886dc33ae2d8b")
 comp_raw=(r/"native/process_key_projection_composition.json").read_bytes();assert s.SHA(comp_raw)=="e8155eae00c13bc009ddb4b29b861671243e2581073815892b9bf7442973fd6e";prior=json.loads(comp_raw)
 jobs=(r/"src/mcp/runtime/jobs.rs").read_bytes();assert s.SHA(jobs)=="f3887a9d5cc8d997bff230be1296242c7bf0f110680a5e6479066b20f5ab8c0c"
 assert b"let wait = params.timeout_seconds.unwrap_or(10).min(30);"in jobs
 fields=json.loads((r/"native/process_public_params_composition.json").read_bytes())["field_ids"]
 before=assemble(raw).as_dict();old={f["name"]:f for f in before["functions"]};n=len(old);assert n==66
 seed=copy.deepcopy(before);retained=copy.deepcopy(old["f0"]);retained["name"]="f"+str(n);seed["functions"].append(retained)
 source_name=prior["aliases"]["key_projection"];typed_name="f64"
 assert source_name=="f63"
 projected=copy.deepcopy(old[source_name]);projected["name"]="f"+str(n+1)
 typed=copy.deepcopy(old[typed_name]);typed["name"]="f"+str(n+2)
 anchors=[]
 for f,original_name in [(projected,source_name),(typed,typed_name)]:
  changes=calls=0
  for b in f["blocks"]:
   for op in b["ops"]:
    if op["op"]=="const"and op["attrs"].get("value")==s.WORD("HPRPPQ02"):op["attrs"]["value"]=s.WORD("HPRPPQ03");changes+=1
    if f is projected and op["op"]=="call"and op["attrs"]["function"]==typed_name:op["attrs"]["function"]=typed["name"];calls+=1
  assert changes==1 and calls==(1 if f is projected else 0)
  restored=copy.deepcopy(f);restored["name"]=original_name
  for b in restored["blocks"]:
   for op in b["ops"]:
    if op["op"]=="const"and op["attrs"].get("value")==s.WORD("HPRPPQ03"):op["attrs"]["value"]=s.WORD("HPRPPQ02")
    if op["op"]=="call"and op["attrs"]["function"]==typed["name"]:op["attrs"]["function"]=typed_name
  assert restored==old[original_name]
  anchors.append(dict(function=f["name"],original_function=original_name,complete_inverse_exact=True))
 seed["functions"] += [projected,typed]
 aliases=dict(prior["aliases"],retained_reference=retained["name"],reference_projection=projected["name"])
 constants=dict(REFERENCE_REQUEST=s.WORD("HPRPPQ03"),REFERENCE_RESULT=s.WORD("HPRPXR03"),PROJECT_RESULT=s.WORD("HPRPXR01"),P=16384,JOB_FIELD=fields["job_id"],WAIT_FIELD=fields["timeout_seconds"],FIRST_ERROR=0xffff0000)
 pseudo=(HERE/"reference_params.pseudo").read_bytes()
 result,names,proof=s.compile_delta(api,render(seed).encode(),aliases,pseudo.decode(),constants,"runtime_process_reference_params")
 after=assemble(result).as_dict();now={f["name"]:f for f in after["functions"]}
 for name,f in old.items():
  if name!="f0":assert now[name]==f,name
 restored=copy.deepcopy(now[retained["name"]]);restored["name"]="f0";assert restored==old["f0"]
 assert now[projected["name"]]==projected and now[typed["name"]]==typed
 inverse=copy.deepcopy(after);inverse["module"]=before["module"];inverse["functions"]=[copy.deepcopy(old["f0"])if f["name"]=="f0"else f for f in after["functions"]if f["name"]in old]
 assert inverse==before and render(inverse).encode()==raw
 proof.update(schema="hepta.runtime.process-reference-params.author.v1",aliases=names,constants=constants,original=s.identity(raw),original_composition=s.identity(comp_raw),original_jobs=s.identity(jobs),whole_original_program_inverse_exact=True,complete_old_domains=["HPRPRQ01","HPRPPQ01","HPRPPQ02"],request="HPRPPQ03: same complete64-byte header and original canonical Value",success="HPRPXR03: same128-byte projection; pre-config valid_name at64, wait seconds at72",methods={"reference":[2,3,4,5],"wait":4},valid_name_rule="complete original valid_name: 1..128 UTF8 bytes, ASCII alphanumeric or ._-@",wait_rule="complete original wait_job: timeout_seconds.unwrap_or(10).min(30)",typed_error_precedence_unchanged=True,source_clones=anchors,author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(pseudo),public_slot=111,public_business_qualified=False)
 out.mkdir(parents=True,exist_ok=False)
 for name,b in [("process_reference_params.hepta",result),("process_reference_params_composition.json",s.ENCODE(proof))]:
  q=out/name;q.write_bytes(b);q.chmod(0o644)
 print(json.dumps({k:proof[k]for k in ["source","functions","blocks","operations","whole_original_program_inverse_exact"]}),flush=True)
if __name__=="__main__":main()
