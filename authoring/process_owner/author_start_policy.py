#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author complete original process validation with separate new-host resource policy."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,re,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path)
 value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 support=module("process_start_policy_support",r/"authoring/public_publication_v1/source_support.py")
 api=support.tools(a.hepta);assemble,render=api[3:]
 original=(r/"native/process_request_binding.hepta").read_bytes()
 assert support.SHA(original)=="dc9a2ced2a1c25a772ba4f19592f9ebd687ee920abce8385ec060c25c9499770"
 prior=json.loads((r/"native/process_request_binding_composition.json").read_bytes())
 base=assemble(original).as_dict()
 config=(r/"src/mcp/runtime/config.rs").read_bytes();jobs=(r/"src/mcp/runtime/jobs.rs").read_bytes()
 assert support.SHA(config)=="229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc"
 assert support.SHA(jobs)=="f3887a9d5cc8d997bff230be1296242c7bf0f110680a5e6479066b20f5ab8c0c"
 source=config.decode()
 lists={}
 for name in ("DEFAULT_DANGEROUS","DANGEROUS_ENV"):
  m=re.search(r"const "+name+r": &\[&str\] = &(\[.*?\]);",source,re.S);assert m
  lists[name]=json.loads(m.group(1).rstrip().removesuffix("] ").replace(",\n]", "\n]"))
 texts={150:"isolated",151:"macos"}
 texts.update({200+i:v for i,v in enumerate(lists["DEFAULT_DANGEROUS"])})
 texts.update({300+i:v for i,v in enumerate(lists["DANGEROUS_ENV"])})
 texts.update({
 401:"idempotency_key is mandatory and must contain 1..256 nonblank bytes",
 402:"unknown host `",452:"`; call host_list for configured names",
 403:"process execution is disabled for host `",453:"`",
 404:"executable must be a non-empty absolute path",
 405:"executable `",455:"` must be an absolute path without parent traversal",
 406:"executable intersects protected value `",
 407:"executable `",457:"` is denied on host `",467:"`; use a named privileged_action when configured",
 408:"cwd is required when execution roots are configured for host `",458:"`",
 409:"cwd must be an absolute path",
 410:"cwd `",460:"` is outside configured execution roots on host `",470:"`",
 411:"cwd intersects protected value `",412:"arguments may not contain NUL bytes",
 413:"argument intersects protected value `",414:"environment values may not contain NUL bytes",
 415:"environment variable `",465:"` is denied on host `",475:"`",
 416:"environment value intersects protected value `",
 417:"at most 256 arguments are allowed",418:"at most 128 environment variables are allowed",
 419:"invalid environment variable name `",469:"`",420:"stdin exceeds the 1 MiB limit",
 421:"timeout_seconds must be between 1 and 604800",422:"nice must be between 0 and 19",
 423:"cpu_quota_percent must be between 1 and 1000",424:"memory_max_bytes must be at least 16 MiB",
 425:"idempotency_key must contain 1..256 bytes",
 426:"macOS detached job backend cannot enforce requested CPU/memory limits;              no new job identity allocated or remote launch submitted",
 480:"` on host `",481:"`"})
 key_texts={110:"params",111:"host",112:"allow_execute",113:"execution_mode",114:"platform",115:"allowed_cwd_prefixes",
 116:"denied_executables",117:"allowed_dangerous_executables",118:"protected_path_prefixes",119:"protected_argument_substrings"}
 common=module("process_start_policy_original_author",HERE/"author_public_params.py")
 pseudo=(HERE/"start_policy.pseudo").read_text()+"\n"+common.initialize("init_policy_keys",47000,32768,key_texts)
 pseudo+="\n"+common.initialize("init_policy_literals",48000,32768,texts)
 constants=dict(POLICY_REQUEST=support.WORD("HPRXQ001"),POLICY_RESULT=support.WORD("HPRXR001"),
 DANGEROUS_END=200+len(lists["DEFAULT_DANGEROUS"]),DANGEROUS_ENV_END=300+len(lists["DANGEROUS_ENV"]))
 raw,names,proof=support.compile_delta(api,original,prior["aliases"],pseudo,constants,"runtime_process_start_policy")
 after=assemble(raw).as_dict()
 changed={f["name"]:f for f in base["functions"] if f["name"] not in proof["retained_exact_functions"]}
 inverse=dict(schema=base["schema"],module=base["module"],functions=[copy.deepcopy(changed.get(f["name"],f)) for f in after["functions"][:len(base["functions"])]])
 assert inverse==base and render(inverse).encode()==original
 proof.update(schema="hepta.runtime.process-start-policy.author.v1",aliases=names,prior_source=support.identity(original),
 whole_prior_inverse_exact=True,changed_original_functions=changed,
 original_config=support.identity(config),original_jobs=support.identity(jobs),
 original_literal_lists=lists,mode_1="whole validate_start including check_execution and check_environment in original order",
 mode_2="whole validate_new_host_resource_limits only, invoked after existing identity lookup and before new durable identity",
 input="64-byte HPRXQ001 v1, JSON length +16 and mode 1/2 +24; canonical Value object {host: admitted complete HostConfig or null, params: original ProcessStart Value}",
 output="128-byte HPRXR001; status 0 accepted; 1 exact error text payload; 2 workspace growth; 3 output growth; 4 original typed descriptor; size +16, required +24, business code +32",
 host_configuration_admission_required=True,remote_effect=False,public_route=False)
 (out/"process_start_policy.hepta").write_bytes(raw)
 (out/"process_start_policy_composition.json").write_bytes(support.ENCODE(proof))
 print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations","whole_prior_inverse_exact")}),flush=True)
if __name__=="__main__":main()
