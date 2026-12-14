#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author private retirement record predicates and canonical-byte comparison.

Inputs contain supplied filesystem identity observations, never file descriptors
or proof that those observations were obtained. This component cannot publish a
fence, acquire a lock, retire a job or confer execution/durability authority.
"""
if not __debug__:
    raise SystemExit('optimized Python disables development checks; run without -O/-OO')
import argparse, ast, hashlib, json, sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
REFERENCE_SHA='eaabdc3065ec4650625ff375bbcf9683d16357a42a40f257109d60f3bfe031ef'
QUERY_PSEUDO_SHA='7cf413fd251e34b757c5ecd12d300c9d387b37fc48022931da52ba61d04ccc56'
HELPER_SHA='b4a01e3fb1f7f24b174948d804dab7857e339900d36f29436e1023750166c2ec'
HEPTA_BLOBS={
 'tools/generate_hia_worker_compiler_selection.py':'707a6560728cdf1bf91786f1e31d2f678a8d6770',
 'tools/generate_hia_json_decode.py':'44e29e44dfb674548edb4d62ac41293b9b7f71f3',
 'tools/generate_hia_json_preflight.py':'047b4a146e3fdd136b3dbedaa4b5d2bbe108169f',
 'tools/generate_hia_worker_config_json.py':'5dc20f3138956d55a85ef03beb56b4a216af589d',
 'tools/generate_hia_mcp_request.py':'e41e29ca0833ded1c42fffdcff074e6351f9af98'}
KEYS=('job_id','request_digest','job_dir','unit','host_alias','original_launch_state',
 'old_start_helper_sha256','acknowledge_historical_unknown','schema','backend',
 'historical_execution_outcome','original_request_must_not_be_replayed',
 'current_process_quiescence_verified','business_effects_reverted','created_unix_ms',
 'directory_identity','launch_lock_identity','device','inode','uid')
VALUES=('launch_unknown',HELPER_SHA,'hepta.remote-launch-retirement.v1','retired_unobserved','unknown')
PIN=lambda b:{'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def require(ok,message):
 if not ok:raise ValueError(message)
def literal_lines(raw,indent='    '):
 rows=[]
 for at in range(0,len(raw),8):
  chunk=raw[at:at+8]
  rows.extend((indent+f'if expect_word(s, w, {int.from_bytes(chunk,"little")}, {len(chunk)}) == False:',indent+'    return False'))
 return rows
def prefix(name,raw):
 rows=[f'def {name}(o:mutbuf, at:u64) -> bool:']
 for index,byte in enumerate(raw):rows.extend((f'    if byte(o, at + {index}) != {byte}:','        return False'))
 return '\n'.join(rows+['    return True',''])
def canonical_source():
 identity=['def canonical_identity(s:readbuf, o:mutbuf, w:mutbuf, node:u64) -> bool:']
 for index,key in enumerate(('device','inode','uid')):
  identity+=literal_lines((('{' if index==0 else ',')+json.dumps(key)+':').encode())
  identity += [f'    if canonical_integer(s, o, w, lookup(o, node, {KEYS.index(key)+1})) == False:','        return False']
 identity+=literal_lines(b'}');identity+=['    return True','']
 keys=sorted(k for k in KEYS[:17] if k!='acknowledge_historical_unknown')
 constant={'schema':VALUES[2],'backend':VALUES[3],'original_launch_state':VALUES[0],
  'old_start_helper_sha256':HELPER_SHA,'historical_execution_outcome':'unknown',
  'original_request_must_not_be_replayed':True,'current_process_quiescence_verified':False,'business_effects_reverted':False}
 record=['def canonical_record(s:readbuf, o:mutbuf, w:mutbuf, node:u64) -> bool:']
 for index,key in enumerate(keys):
  fragment=(('{' if index==0 else ',')+json.dumps(key)+':').encode()
  if key in constant:
   fragment+=json.dumps(constant[key],ensure_ascii=True,separators=(',',':')).encode()
   record+=literal_lines(fragment)
  else:
   record+=literal_lines(fragment)
   method='canonical_identity' if key in ('directory_identity','launch_lock_identity') else ('canonical_integer' if key=='created_unix_ms' else 'canonical_string')
   record += [f'    if {method}(s, o, w, lookup(o, node, {KEYS.index(key)+1})) == False:','        return False']
 record+=literal_lines(b'}\n');record+=['    return True','']
 return '\n'.join(identity+record)
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 for name in ('hepta','reference','query-pseudo','output'):parser.add_argument('--'+name,type=Path,required=True)
 args=parser.parse_args();hepta=args.hepta.resolve(strict=True)
 reference=args.reference.read_bytes();prior=args.query_pseudo.read_bytes()
 require(PIN(reference)['sha256']==REFERENCE_SHA and PIN(prior)['sha256']==QUERY_PSEUDO_SHA,'original inputs differ')
 inputs={}
 for name,sha in HEPTA_BLOBS.items():
  raw=(hepta/name).read_bytes();require(hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==sha,'direct author differs: '+name);inputs[name]=PIN(raw)
 sys.path.insert(0,str(hepta))
 from tools.generate_hia_worker_compiler_selection import _decoder
 from tools.generate_hia_mcp_request import comparison_table
 from tools.generate_hia_worker_config_json import document
 from hepta.hia_agent_assembly import assemble_program,render_assembly
 tree=ast.parse(prior)
 names={'ascii_id','digest_valid','directory_valid','unit_valid','fixed_literal','same','match_word'}
 retained=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
 require(len(retained)==len(names),'retained pure helper set changed')
 source=(HERE/'record.pseudo').read_text()+'\n'+ast.unparse(ast.Module(body=retained,type_ignores=[]))+'\n'+_decoder()
 source+='\n'+comparison_table('key_id',KEYS)+'\n'+comparison_table('value_id',VALUES)
 source+='\n'+prefix('unit_prefix',b'hepta-runtime-job-')+'\n'+prefix('jobs_prefix',b'/jobs/')+'\n'+canonical_source()
 constants=dict(ARENA=131072,WORKSPACE=131072,JSON_MAXIMUM=65536,FENCE_MAXIMUM=8192,NONE=2**64-1,
  REQUEST=int.from_bytes(b'HRLFC001','little'),E_QUERY=16,E_BINDING=17,E_SCHEMA=19,E_IDENTITY=20,E_SCOPE=21,
  E_FILESYSTEM=22,E_CANONICAL=23,E_FRAME=0xffffffe0,E_CAPACITY=0xffffffe1,E_JSON=0xffffffe2,E_LIMIT=0xffffffe3,E_DUPLICATE=0xffffffe4)
 class Constants(ast.NodeTransformer):
  def visit_Name(self,node):
   return ast.copy_location(ast.Constant(constants[node.id]),node) if isinstance(node.ctx,ast.Load) and node.id in constants else node
 authored=ast.unparse(ast.fix_missing_locations(Constants().visit(ast.parse(source))))+'\n'
 program=document(authored,'runtime_process_retirement_fence_record_v1');raw=render_assembly(program).encode()
 require(assemble_program(raw).as_dict()==program,'HIA roundtrip differs')
 fs=program['functions'];counts={'functions':len(fs),'blocks':sum(len(f['blocks']) for f in fs),'operations':sum(len(b['ops']) for f in fs for b in f['blocks'])}
 require(counts['functions']<=128 and counts['blocks']<=1536 and counts['operations']<=8192,'original module budget exceeded')
 require(all(len(f['blocks'])<=256 and all(len(b['params'])<=16 for b in f['blocks']) for f in fs),'original function/block budget exceeded')
 proof={'schema':'hepta.runtime.retirement-fence-record.author.v1','source':PIN(raw),'author':PIN(Path(__file__).read_bytes()),
  'pseudo':PIN((HERE/'record.pseudo').read_bytes()),'reference':PIN(reference),'retained_query_helpers':PIN(prior),
  'hepta_inputs':inputs,'constants':constants,**counts,'filesystem_observations_are_supplied_data':True,
  'os_identity_or_durability_proven':False,'fence_owner_implemented':False,'public_route_registered':False,
  'native_executed':False,'production_qualified':False,'old_stack_removal_qualified':False}
 args.output.mkdir(parents=True,exist_ok=False)
 (args.output/'retirement_fence_record_v1.hepta').write_bytes(raw)
 (args.output/'composition.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'source':PIN(raw),**counts},sort_keys=True),flush=True)
if __name__=='__main__':
 sys.dont_write_bytecode=True
 main()
