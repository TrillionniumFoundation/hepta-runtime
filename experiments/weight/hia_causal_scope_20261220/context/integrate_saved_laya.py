# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read real Laya manifests; preserve rejection of incomplete loaded context."""
import argparse, hashlib, json, time
from pathlib import Path
from behavior_context import (BehaviorContext, CheckpointIdentity, DependencyBinding,
 NativeScope8, Rejected, canonical_bytes, parse_json)

def sha(raw):return hashlib.sha256(raw).hexdigest()
def run(root,kernel_path,kernel_sha,output):
 root=Path(root);files={};cpu=time.process_time()
 def read(name):
  raw=(root/name).read_bytes();files[name]={"bytes":len(raw),"sha256":sha(raw)}
  return parse_json(raw)
 binding=DependencyBinding.from_dict(read("dependency_binding.json"))
 assert binding.sha256=="e9344f8e367da3c4adf66369bb897e364d26ecc0a1b9b6d2adad663feb275a6b"
 assert binding.graph==36028797287412742==0x80000010003406
 checkpoint=CheckpointIdentity.from_dict(read("checkpoint_identity.json"))
 assert checkpoint.kind=="component_manifest"
 assert checkpoint.sha256=="e819df2caf6577a04e97ab630f13fe30f2000527b0c00d0cb1672fe0ae32885f"
 assert checkpoint.edited_component=="adapter.safetensors"
 assert checkpoint.artifact_sha256=="94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
 partial=read("behavior_context_partial.json")
 try:BehaviorContext.from_dict(partial)
 except Rejected as error:rejection={"code":error.code,"detail":str(error)}
 else:raise AssertionError("incomplete actual context must never be admitted")
 assert set(partial["missing_fields"])=={"data_manifest_sha256","numeric_profile_sha256",
  "observation_law_sha256","representation_sha256","reset_law_sha256"}
 assert partial["available_fields"]["dependency_binding_sha256"]==binding.sha256
 assert "ndu" not in binding.claim_nodes and "P&L" not in binding.claim_nodes
 kernel=NativeScope8(kernel_path,kernel_sha)
 cases=[("act_to_raw_brier",4,32,4,32),("act_to_act",4,4,4,0),
        ("price_to_act_and_utility",2,36,54,0),
        ("price_to_external_neuron_and_bootstrap",2,192,54,192)]
 observed=[]
 for name,changed,claimed,want_closure,want_missing in cases:
  value=kernel(binding.graph,changed,claimed);closure,missing=value&255,(value>>8)&255
  assert value>>16==0 and (closure,missing)==(want_closure,want_missing)
  observed.append({"case":name,"changed_mask":changed,"claimed_mask":claimed,
   "closure_mask":closure,"missing_mask":missing,"necessary_scope_admitted":missing==0,
   "quality_proven":False})
 result={"schema":"hepta.weight.real-laya-binding-integration.v1","success":True,
  "source_files":files,"binding_sha256":binding.sha256,
  "graph_u64_decimal":binding.graph_u64_decimal,
  "complete_checkpoint_composite_sha256":checkpoint.sha256,
  "edited_artifact_sha256":checkpoint.artifact_sha256,
  "registered_exact_tensor_count":len(binding.parameter_nodes),
  "missing_context_fields":partial["missing_fields"],"real_complete_context_admitted":False,
  "rejection":rejection,"missing_identities_fabricated":False,"scope_cases":observed,
  "native_integer_scope_calls":len(observed),"native_kernel_sha256":kernel_sha,
  "model_or_training_or_solver_calls":0,"full_loader_or_production_integration_claimed":False,
  "CPU_seconds":time.process_time()-cpu,"source_sha256":sha(Path(__file__).read_bytes()),
  "adapter_sha256":sha((Path(__file__).parent/"behavior_context.py").read_bytes())}
 with Path(output).open("xb") as stream:stream.write(canonical_bytes(result))
 print(json.dumps({k:v for k,v in result.items() if k not in
  {"source_files","scope_cases","missing_context_fields"}},sort_keys=True))
if __name__=="__main__":
 p=argparse.ArgumentParser()
 p.add_argument("--binding-dir",required=True);p.add_argument("--native-library",required=True)
 p.add_argument("--native-sha256",required=True);p.add_argument("--result",required=True)
 a=p.parse_args();run(a.binding_dir,a.native_library,a.native_sha256,a.result)
