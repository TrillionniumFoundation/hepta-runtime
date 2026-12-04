#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the complete validated generic-process launch values and binding."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def mod(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 support=mod("process_launch_projection_support",r/"authoring/public_publication_v1/source_support.py")
 api=support.tools(a.hepta);assemble,render=api[3:]
 original=(r/"native/process_start_policy.hepta").read_bytes()
 assert support.SHA(original)=="4e6eef83c75f1e58d0ee9d05bb6c478e7e4a25de1f938cb471d8247a336e59b8"
 prior=json.loads((r/"native/process_start_policy_composition.json").read_bytes())
 before=assemble(original).as_dict();seed=copy.deepcopy(before)
 retained=copy.deepcopy(seed["functions"][0]);retained["name"]="f"+str(len(seed["functions"]));seed["functions"].append(retained)
 aliases=dict(prior["aliases"]);aliases["retained_policy_entry"]=retained["name"]
 init=mod("process_launch_projection_init",HERE/"author_public_params.py")
 pseudo=(HERE/"launch_projection.pseudo").read_text()+"\n"+init.initialize("init_projection_keys",45500,32768,{120:"ssh_target",121:"remote_state_dir",122:"native_jobs",123:"allow_job_network",124:"allow_detached_fallback"})
 raw,names,proof=support.compile_delta(api,render(seed).encode(),aliases,pseudo,{"PROJECTION_RESULT":support.WORD("HPRLP001")},"runtime_process_launch_projection")
 after=assemble(raw).as_dict();now={f["name"]:f for f in after["functions"]}
 inverse=dict(schema=before["schema"],module=before["module"],functions=copy.deepcopy(after["functions"][:len(before["functions"])]))
 inverse["functions"][0]=copy.deepcopy(now[retained["name"]]);inverse["functions"][0]["name"]="f0"
 assert inverse==before and render(inverse).encode()==original
 spans=["request_binding","host","executable","cwd_decoded","stdin_decoded","args_json","env_json","env_keys_json","idempotency_key","ssh_target","remote_state_dir","allowed_cwd_prefixes_json","native_jobs_json","platform_json","execution_mode_json","timeout_json","memory_json","nice_defaulted_json","cpu_json","cwd_json"]
 proof.update(schema="hepta.runtime.process-launch-projection.author.v1",aliases=names,prior_source=support.identity(original),whole_prior_inverse_exact=True,relocated_entry=retained["name"],
 input="unchanged 64-byte HPRXQ001 mode 1, full admitted HostConfig and original ProcessStart Value",
 output="success/growth HPRLP001 fixed 512-byte header, raw512, payload length+16, required+24; original policy errors/growth remain complete HPRXR001 raw128",
 span_table={str(i):{"name":n,"offset_at":160+i*16,"bytes_at":168+i*16} for i,n in enumerate(spans)},
 fields={"new_identity_resource_error":32,"native_jobs_present":40,"platform_linux1_macos2":48,"execution_isolated1_operator2":56,"nice_default_zero":64,"cpu_present":72,"cpu":80,"memory_present":88,"memory":96,"timeout_present":104,"timeout":112,"cwd_present":120,"stdin_present":128,"allow_job_network":136,"allow_detached_fallback":144},
 mode_2_deferred_before_new_identity=True,public_route=False)
 (out/"process_launch_projection.hepta").write_bytes(raw);(out/"process_launch_projection_composition.json").write_bytes(support.ENCODE(proof))
 print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations","whole_prior_inverse_exact")}),flush=True)
if __name__=="__main__":main()
