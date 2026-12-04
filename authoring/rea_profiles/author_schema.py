#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Admit the original target's thirteenth StaticOperation and its exact policy."""
from pathlib import Path
import argparse, copy, importlib.util, json, struct, sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent

def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['runtime','hepta','output']:p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();support=module('rea_schema_support',a.runtime/'authoring/public_publication_v1/source_support.py');api=support.tools(a.hepta);assemble,render=api[3:]
 inputs=json.loads((HERE/'INPUTS.json').read_bytes())
 for name,want in inputs['baseline'].items():assert support.identity((HERE/'baseline'/name).read_bytes())==want,name
 original=(HERE/'original/rea_provider.rs').read_bytes();engine=(HERE/'original/rea_engine_profile.rs').read_bytes()
 assert b'\tInstructions,' in original and b'\t\t\t\t\t| StaticOperation::Instructions' in original
 assert b'matches!(engine.bridge_revision, Some(3 | 4))' in engine and b'.contains(&super::StaticOperation::Instructions)' in engine
 out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 for kind,filename,init,put in [('json','config_json_span','f19','f38'),('validation','config_validation_span','f71','f77'),('identity','config_identity','f32','f39')]:
  raw=(HERE/'baseline'/f'{filename}.hepta').read_bytes();before=assemble(raw).as_dict();old={f['name']:f for f in before['functions']};seed=copy.deepcopy(before);changes=[];aliases=dict(schema_init=init,put=put)
  # This schema is a fixed native constant table. Prove its original words before
  # adding one descriptor in the unused gap after the last enum descriptor.
  memory=bytearray(32768)
  for function in old.values():
   if len(function['blocks'])!=1:continue
   block=function['blocks'][0]
   if not any(op['op']=='call' and op['attrs'].get('function')==put for op in block['ops']):continue
   values={item['name']:None for item in block['params']};writes=[];valid=True
   for op in block['ops']:
    value=None
    if op['op']=='const':value=op['attrs']['value']
    elif op['op']=='int.cast':value=values.get(op['args'][0])
    elif op['op']=='call' and op['attrs'].get('function')==put:
     at,value=values.get(op['args'][1]),values.get(op['args'][2])
     if type(at)!=int or type(value)!=int:valid=False;break
     writes.append((at,struct.pack('<Q',value)));value=0
    elif op['op']=='buffer.fill_range':
     at,size,byte=(values.get(v) for v in op['args'][1:]);assert all(type(v)==int for v in (at,size,byte));writes.append((at,bytes([byte])*size))
    elif op['op']=='buffer.store':
     at,value=values.get(op['args'][1]),values.get(op['args'][2])
     if type(at)!=int or type(value)!=int:valid=False;break
     writes.append((at,bytes([value])));value=None
    else:valid=False;break
    if op['out']:values[op['out'][0]['name']]=value
   if valid and all(8192<=at and at+len(value)<=17880 for at,value in writes):
    for at,value in writes:memory[at:at+len(value)]=value
  assert struct.unpack_from('<2Q',memory,8960)==(13096,12),(kind,'enum header')
  assert memory[13576:13616]==bytes(40) and memory[17880:17892]==bytes(12)
  old_enum=module('rea_old_schema',HERE/'baseline/config_schema.py').ENUMS[13]
  if kind!='validation':
   actual=[]
   for index in range(12):
    pointer,size,*reserved=struct.unpack_from('<5Q',memory,13096+40*index);assert reserved==[0,0,0];actual.append(bytes(memory[pointer:pointer+size]).decode())
   assert actual==old_enum
  assert old_enum==['headers','sections','symbols','notes','relocations','classes','sources','inventory','functions','function','decompile','xrefs']
  def retain(function,alias):
   copy_function=copy.deepcopy(old[function]);copy_function['name']='f'+str(len(seed['functions']));seed['functions'].append(copy_function);aliases[alias]=copy_function['name'];return copy_function['name']
  retained_init=retain(init,'retained_schema_init');pseudo=(HERE/'schema_delta.pseudo').read_text();changed={init}
  if kind=='validation':pseudo='def schema_init(w:mutbuf) -> u64:\n    retained_schema_init(w)\n    put(w,8968,13)\n    return 0\n'
  if kind=='validation':
   aliases.update(json.loads((HERE/'baseline/config_validation_composition.json').read_bytes())['function_names']);aliases['schema_init']=init;aliases['retained_schema_init']=retained_init
   retain('f44','retained_validate_ghidra');pseudo+='\n'+(HERE/'ghidra_delta.pseudo').read_text();changed.update(['f43','f44'])
   function=next(f for f in seed['functions'] if f['name']=='f43')
   for block in function['blocks']:
    for index,op in enumerate(block['ops']):
     if op==dict(args=[],attrs=dict(value=3968),op='const',out=[dict(name='v717',type='u64')]):
      assert block['id']=='b67';changes.append(dict(function='f43',block=block['id'],index=index,before=copy.deepcopy(op)));op['attrs']['value']=8064
   assert len(changes)==1
  generated,names,proof=support.compile_delta(api,render(seed).encode(),aliases,pseudo,dict(INSTRUCTIONS_FIRST=int.from_bytes(b'instruct','little'),GHIDRA_PROFILE=52),before['module'])
  after=assemble(generated).as_dict();now={f['name']:f for f in after['functions']}
  for name,function in old.items():
   if name not in changed:assert now[name]==function,name
  for alias,name in aliases.items():
   if alias.startswith('retained_'):
    source=init if alias=='retained_schema_init' else 'f44';restored=copy.deepcopy(now[name]);restored['name']=source;assert restored==old[source]
  if changes:
   restored=copy.deepcopy(now['f43'])
   for change in changes:
    block=next(b for b in restored['blocks'] if b['id']==change['block']);assert block['ops'][change['index']]['attrs']==dict(value=8064);block['ops'][change['index']]=change['before']
   assert restored==old['f43']
  inverse=copy.deepcopy(after);inverse['functions']=[old[f['name']] if f['name'] in changed else f for f in after['functions'] if f['name'] in old];assert render(inverse).encode()==raw
  proof.update(schema='hepta.runtime.rea-current-config-schema.author.v1',kind=kind,aliases=names,baseline=support.identity(raw),target_commit=inputs['original_target_commit'],changed_functions=sorted(changed),constant_changes=changes,whole_original_program_inverse_exact=True,original_enum=old_enum,new_enum=old_enum+['instructions'],schema_write_ranges=([[8968,8976]] if kind=='validation' else [[8968,8976],[13576,13616],[17880,17892]]),original_target_sources=[r for r in inputs['original'] if r['path'].endswith(('rea_provider.rs','rea_engine_profile.rs'))],author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()),public_route_qualified=False)
  (out/(filename+'_rea.hepta')).write_bytes(generated);(out/(filename+'_rea_composition.json')).write_bytes(support.ENCODE(proof));print(json.dumps(dict(kind=kind,source=proof['source'],functions=proof['functions'],blocks=proof['blocks'],operations=proof['operations'])),flush=True)

if __name__=='__main__':main()
