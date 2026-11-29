#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Native REA profiles with original typed serialization and original SHA-256."""
from pathlib import Path
import argparse,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','schema','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();spec=importlib.util.spec_from_file_location('rea_value_support',a.runtime/'authoring/public_publication_v1/source_support.py');support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support);api=support.tools(a.hepta);assemble,render=api[3:]
 original=(HERE/'original/rea_provider.rs').read_bytes();start=original.index(b'pub fn profiles() -> Result<String> {');end=original.index(b'\npub async fn start(',start);function=original[start:end]
 assert b'sha256(&serde_json::to_vec(p)?)' in function and b'"rea_full_parity":false' in function
 raw=(a.schema/'config_identity_rea.hepta').read_bytes();composition=json.loads((a.schema/'config_identity_rea_composition.json').read_bytes());assert composition['source']==support.identity(raw) and composition['whole_original_program_inverse_exact']
 before=assemble(raw).as_dict();old={f['name']:f for f in before['functions']};seed=copy.deepcopy(before)
 appended=copy.deepcopy(old['f26']);appended['name']='f'+str(len(old));block=appended['blocks'][0]
 reset=dict(args=['v0','v3','v4'],attrs=dict(function='f39'),op='call',out=[dict(name='v5',type='u64')]);assert block['ops'][2]==reset
 del block['ops'][2];restored=copy.deepcopy(appended);restored['name']='f26';restored['blocks'][0]['ops'].insert(2,reset);assert restored==old['f26'];seed['functions'].append(appended)
 literals=[b'{"profiles":[',b',',b'],"rea_full_parity":false}',b'{',b'}',b'null']
 def literal(text):
  data=text.encode()
  if data not in literals:literals.append(data)
  return '    literal(w,o,'+str(literals.index(data))+')\n'
 pseudo=(HERE/'profiles_value.pseudo').read_text()
 pseudo+='\ndef render_profile(w:mutbuf,o:mutbuf,entry:u64,index:u64) -> u64:\n    fields=arena_get(w,entry+16)\n'
 profile=[('backend_sha256',5),('backend_version',6),('ghidra_engine','ghidra'),('host',0),('java_engine','java'),('max_artifact_bytes',10),('max_output_bytes_per_stream',11),('memory_max_bytes',13),('operations',9),('profile','name'),('profile_sha256','digest'),('provider',3),('runtime_sha256',2),('timeout_seconds',12)]
 for i,(key,value) in enumerate(profile):
  pseudo+=literal(('{' if i==0 else ',')+json.dumps(key)+':')
  if type(value)==int:pseudo+=f'    if append_value(w,o,fields+{64*value})>=MAX_OUTPUT:\n        return INVALID\n'
  elif value=='name':pseudo+='    quoted(w,o,32768+arena_get(w,entry+48),arena_get(w,entry+56))\n'
  elif value=='digest':pseudo+='    digest(w,o,index)\n'
  else:pseudo+=f'    if render_{value}(w,o,fields+{64*(14 if value=="java" else 15)})!=0:\n        return INVALID\n'
 pseudo+=literal('}')+'    return 0\n'
 engines={'java':[('engine_version',3),('jar_path',1),('jar_sha256',2),('java_home',0),('release_archive_sha256',4),('runtime_files',5)],'ghidra':[('engine_version',5),('installation_root',2),('java_home',1),('manifest_path',3),('manifest_sha256',4),('release_archive_sha256',6),('runtime_files',7)]}
 for kind,fields in engines.items():
  pseudo+=f'\ndef render_{kind}(w:mutbuf,o:mutbuf,node:u64) -> u64:\n    if arena_get(w,node)==0:\n        literal(w,o,5)\n        return 0\n    fields=arena_get(w,node+16)\n    literal(w,o,3)\n'
  if kind=='ghidra':
   pseudo+='    if arena_get(w,fields)!=0:\n'+''.join('    '+line+'\n' for line in literal('"bridge_revision":').splitlines())+'        if append_value(w,o,fields)>=MAX_OUTPUT:\n            return INVALID\n        literal(w,o,1)\n'
  for i,(key,index) in enumerate(fields):
   pseudo+=literal(('' if i==0 else ',')+json.dumps(key)+':')+f'    if append_value(w,o,fields+{index*64})>=MAX_OUTPUT:\n        return INVALID\n'
  pseudo+=literal('}')+'    return 0\n'
 pseudo+='\ndef literal(w:mutbuf,o:mutbuf,which:u64) -> u64:\n'
 for index,data in enumerate(literals):
  pseudo+='    if which=='+str(index)+':\n'
  for offset in range(0,len(data),8):
   chunk=data[offset:offset+8];pseudo+='        packed(w,o,'+str(int.from_bytes(chunk,'little'))+','+str(len(chunk))+')\n'
  pseudo+='        return 0\n'
 pseudo+='    return INVALID\n'
 roots=dict(admit_arena='f6',schema_init='f32',serialize='f26',append_value=appended['name'],sha_init='f5',sha_finish='f4',read64='f40',get='f38',put='f39',arena_get='f24',quoted='f29',packed='f28',emit='f1')
 generated,names,proof=support.compile_new(api,render(seed).encode(),roots,pseudo,dict(IDENTITY=support.WORD('HRCFGI01'),RESPONSE=support.WORD('HRCFGM01'),GROW=support.WORD('HGRWS002'),INVALID=0xffffffff,CAPACITY=0xfffffffe,NEED_GROW=0xffffffd0,MAX_OUTPUT=4294901760),'runtime_rea_profiles_value')
 proof.update(schema='hepta.runtime.rea-profiles-value.author.v1',names=names,original_function=support.identity(function),original_source=support.identity(original),baseline_identity=support.identity((HERE/'baseline/config_identity.hepta').read_bytes()),schema_identity=support.identity(raw),schema_composition=support.identity((a.schema/'config_identity_rea_composition.json').read_bytes()),append_serializer_single_reset_removal=dict(function='f26',block='b0',index=2,before=reset,whole_function_inverse_exact=True),digest_function_unchanged=True,sha256_original_native_core=True,profile_struct_order_retained=True,public_value_keys_sorted=True,hash_workspace=[22000,22512],literal_bytes=[v.hex() for v in literals],author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()),public_route_qualified=False)
 out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);(out/'rea_profiles_value.hepta').write_bytes(generated);(out/'rea_profiles_value_composition.json').write_bytes(support.ENCODE(proof));(out/'generated_value.pseudo').write_text(pseudo);print(json.dumps(dict(source=proof['source'],functions=proof['functions'],blocks=proof['blocks'],operations=proof['operations'])),flush=True)
if __name__=='__main__':main()
