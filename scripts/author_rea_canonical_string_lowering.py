# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Emit a separately bound HIA lowering stage for exact private Value finish calls."""
from pathlib import Path
import argparse,ast,hashlib,importlib.util,json,re,stat,sys
sys.dont_write_bytecode=True
SHA=lambda b:hashlib.sha256(b).hexdigest()
CANON=lambda x:json.dumps(x,sort_keys=True,separators=(',',':')).encode()
ap=argparse.ArgumentParser()
for name in ('runtime','hepta','reference','output'):ap.add_argument('--'+name,type=Path,required=True)
a=ap.parse_args()
own=Path(__file__).resolve().parent
paths={'author':Path(__file__),'body':own/'rea_canonical_string_lowering_source.py.txt','mechanical':own/'rea_canonical_string_fast.S','binding':a.reference/'binding-reference.json','flat':a.reference/'reference/fast.bin','base':a.reference/'base/module.image.bin','workspace':a.reference/'base/compiler-workspace.full.bin','receipt':a.reference/'base/compiler-observation.json','source':a.runtime/'native/rea_canonical_stream.hepta','composition':a.runtime/'native/rea_canonical_stream_composition.json','codec':a.runtime/'native/binary_codec.hepta','support':a.runtime/'authoring/public_publication_v1/source_support.py'}
def read(p):
 s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and p.resolve()==p
 return p.read_bytes()
captured={k:read(p) for k,p in paths.items()}
binding=json.loads(captured['binding']);image=captured['base'];flat=captured['flat']
assert SHA(captured['source'])==binding['source_sha256']=='795abbdd9736b8a18a7df67918ec6ed094b45ade9d434cebb89f1cd982ef7b6c'
assert len(image)==binding['image_bytes']==154679 and SHA(image)==binding['image_sha256']=='6ef87c7f04adb3034e5f8f9fe7e7d8fe64d5054eda1f9272aed570569d2fd569'
assert len(flat)==binding['code_bytes']==971 and SHA(flat)==binding['code_sha256']=='2e02f2172ed0f06fbbe1b74add518314307c4fc3ef0ec71aa1fc9e27cd0476b2'
assert SHA(captured['mechanical'])==binding['code_source']['sha256']=='89e524a7e43e3dab1ba7b7fbebde277a2e08af4934b0edc010d66fbd606e790a'
assert SHA(captured['codec'])=='f58ab824ecb47545f19cd1d0daded9e41fca5457110693677d84e393e3098f23'
assert SHA(captured['support'])=='2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'
assert binding['compiler_commit']=='d3e2c90173cf733e42b299d0c4274df4b593a12f' and binding['compiler_sha256']=='bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
sys.path.insert(0,str(a.hepta))
from hepta.hia_agent_assembly import assemble_program
functions={x['name']:x for x in assemble_program(captured['source']).as_dict()['functions']}
expected=[('f18', 'string_step', 77147, 86570, 0, 667, ['mutbuf', 'mutbuf', 'u64', 'u64']), ('f22', 'load', 115144, 116067, 683, 808, ['readbuf', 'u64']), ('f23', 'put', 116067, 116990, 824, 955, ['mutbuf', 'u64', 'u64'])]
import struct
ws=captured['workspace'];assert SHA(ws)==binding['compiler_workspace_sha256'];assert struct.unpack_from('<Q',ws,1024)[0]==35
assert len(binding['targets'])==len(expected)
for target,(name,alias,offset,end,entry,fallback,params) in zip(binding['targets'],expected):
 assert target['function']==name and target['alias']==alias
 assert (target['function_offset'],target['function_end'],target['code_entry'],target['fallback'])==(offset,end,entry,fallback)
 j=int(name[1:]);assert struct.unpack_from('<Q',ws,4096+j*320)[0]==offset
 assert SHA(image[offset:end])==target['function_image_sha256']
 prologue=image[offset:offset+11]
 assert prologue.hex()==target['original_prologue_hex'] and prologue[:7]==bytes.fromhex('554889e54881ec') and 0<int.from_bytes(prologue[7:11],'little')<=4096
 assert flat[fallback:fallback+16]==b'\x90'*11+b'\xe9'+bytes(4)
 fn=functions[name];assert SHA(CANON(fn))==target['function_ir_sha256'];assert [p['type'] for p in fn['params']]==params,(name,[p['type'] for p in fn['params']],params)
 assert fn['returns']==['u64']
 target['function_ir_sha256']=SHA(CANON(fn));target['params']=params
body=captured['body'].decode()
constants={'IMAGE_BYTES':len(image),'CODE_BYTES':len(flat),'FRAME_MAGIC':int.from_bytes(b'HRCSTG01','little')}
body=re.sub(r'\b('+'|'.join(constants)+r')\b',lambda m:str(constants[m[0]]),body)
body+='\ndef image_digest_matches(w:mutbuf) -> u64:\n'
digest=bytes.fromhex(SHA(image))
for j in range(8):body+='    if get(w, '+str(1024+j*8)+') != '+str(int.from_bytes(digest[j*4:j*4+4],'big'))+':\n        return 0\n'
body+='    return 1\n\ndef original_prologue_matches(i:readbuf) -> u64:\n'
for target in binding['targets']:
 for j,ch in enumerate(bytes.fromhex(target['original_prologue_hex'])):
  body+='    if byte(i, '+str(16+target['function_offset']+j)+') != '+str(ch)+':\n        return 0\n'
body+='    return 1\n\ndef emit_code(w:mutbuf) -> u64:\n'
for j in range(0,len(flat),8):
 part=flat[j:j+8]
 if len(part)==8:body+='    put(w, '+str(8192+j)+', '+str(int.from_bytes(part,'little'))+')\n'
 else:
  for k,ch in enumerate(part):body+='    store(w, '+str(8192+j+k)+', '+str(ch)+')\n'
body+='    return 0\n\ndef install_trampolines(i:readbuf, w:mutbuf) -> u64:\n'
for target in binding['targets']:
 off,fb=target['function_offset'],target['fallback'];back=(off+11-(len(image)+fb+16))&((1<<64)-1)
 body+='    copy_range(w, i, '+str(8192+fb)+', '+str(16+off)+', 11)\n'
 body+='    write32(w, '+str(8192+fb+12)+', '+str(back)+')\n'
body+='    return 0\n\ndef patch_entries(o:mutbuf) -> u64:\n'
for target in binding['targets']:body+='    patch_entry(o, '+str(target['function_offset'])+', '+str(len(image)+target['code_entry'])+')\n'
body+='    return 0\n'
ast.parse(body)
spec=importlib.util.spec_from_file_location('_finish_lowering_source_support',paths['support'])
support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support);api=support.tools(a.hepta)
raw,aliases,proof=support.compile_new(api,captured['codec'],{'sha_init':'f17','sha_compress':'f19','sha_final':'f10','get':'f21','put':'f22'},body,{},'runtime_rea_canonical_string_lowering')
assert proof['operations']<=8192
proof.update(schema='hepta.runtime.rea-canonical-string-lowering.v1',input_binding=binding,aliases=aliases,input_files={k:{'path':str(paths[k]),'bytes':len(v),'sha256':SHA(v)} for k,v in captured.items()},product_is_direct_b3_output=False,compiler_changed=False,reference_executed=False,qualified=False,public_qualified=False,whole_runtime_qualified=False,fast_path='exact one original string_step: eight ordinary UTF-8 bytes or eight NUL bytes to 48 escaped bytes; unchanged render budget and boundary',fallback='original complete prologue and unchanged continuation for every non-fast path, short view, overflow, and aliased views/argument/result cells')
assert all(read(paths[k])==v for k,v in captured.items())
a.output.mkdir(mode=0o700,exist_ok=False)
for name,v in [('lowering.hepta',raw),('lowering-composed.pseudo',body.encode()),('input-binding.json',(json.dumps(binding,sort_keys=True,indent=2)+'\n').encode()),('composition.json',(json.dumps(proof,sort_keys=True,indent=2)+'\n').encode())]:(a.output/name).write_bytes(v)
assert all(read(paths[k])==v for k,v in captured.items())
print(json.dumps({'source_bytes':len(raw),'source_sha256':SHA(raw),'operations':proof['operations'],'functions':proof['functions'],'blocks':proof['blocks'],'qualified':False}),flush=True)
