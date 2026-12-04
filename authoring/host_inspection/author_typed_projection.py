#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Project all five original typed Host records without replacing their parser."""
from pathlib import Path
import argparse,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['runtime','hepta','output']:p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('host_record_projection_support',r/'authoring/public_publication_v1/source_support.py');s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(a.hepta);assemble,render=api[3:]
 raw=(r/'native/host_public_params.hepta').read_bytes();assert s.SHA(raw)=='c451a597e5027c3a1dbb78e8457bbf94b5d3fc19705c0c078cef1c521f5a15c7'
 comp_raw=(r/'native/host_public_params_composition.json').read_bytes();assert s.SHA(comp_raw)=='e6f376b89333e0f1efce0629bae3fca5aadfe93ace191a1fc78010a5229a7585';prior=json.loads(comp_raw)
 parser_names_raw=(r/'tests/hia_native/bellman_params_ci/source/native/bellman_params.names.json').read_bytes();assert s.SHA(parser_names_raw)=='3de9b7c447dc66af58162000679031776f96039cf5188358f80335bd7e118de6';parser_names=json.loads(parser_names_raw)
 before=assemble(raw).as_dict();old={f['name']:f for f in before['functions']};assert len(old)==50
 seed=copy.deepcopy(before);retained=copy.deepcopy(old['f0']);retained['name']='f50';seed['functions'].append(retained)
 aliases=dict(prior['aliases'],retained_typed='f50',decoded=prior['imports_inverse_ast_exact'][parser_names['decoded']]['destination'])
 constants=dict(P=16384,INVALID=0xffffffff,PROJECTION=s.WORD('HHPXR001'))
 result,names,proof=s.compile_delta(api,render(seed).encode(),aliases,(HERE/'typed_projection.pseudo').read_text(),constants,'runtime_host_typed_projection')
 after=assemble(result).as_dict();now={f['name']:f for f in after['functions']}
 for name,f in old.items():
  if name!='f0':assert now[name]==f,name
 restored=copy.deepcopy(now['f50']);restored['name']='f0';assert restored==old['f0']
 inverse=copy.deepcopy(after);inverse['module']=before['module'];inverse['functions']=[copy.deepcopy(old['f0']) if f['name']=='f0' else f for f in after['functions'] if f['name'] in old];assert inverse==before and render(inverse).encode()==raw
 proof.update(schema='hepta.runtime.host-typed-projection.author.v1',aliases=names,original=s.identity(raw),original_composition=s.identity(comp_raw),whole_original_program_inverse_exact=True,canonical_Value_input_required=True,original_typed_errors_unchanged=True,input_magic='HPTPRQ01',success_magic='HHPXR001',success_header_bytes=192,growth_magic='HPTPRS01',growth_status={'2':'workspace','3':'output'},header_offsets={'method':24,'host_bytes':32,'services_count':40,'action_bytes':48,'idempotency_key_bytes':56,'args_count':64,'after_pid_present':72,'after_pid':80,'limit_present':88,'limit':96,'pid':104,'signal_present':112,'signal_twos_complement_u64':120,'expected_identity_present':128,'expected_identity_bytes':136,'sudo':144,'payload_bytes':152},payload_order=['host','services_length_prefixed_strings','action','idempotency_key','args_length_prefixed_strings','expected_identity'],business_policy_qualified=False,public_handler_qualified=False)
 (out/'host_typed_projection.hepta').write_bytes(result);(out/'host_typed_projection_composition.json').write_bytes(s.ENCODE(proof));print(json.dumps({k:proof[k]for k in ['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
