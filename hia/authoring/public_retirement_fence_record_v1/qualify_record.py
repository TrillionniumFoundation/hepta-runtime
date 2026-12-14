#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare HIA retirement record data with original functions under OS fixtures."""
if not __debug__:
    raise SystemExit('optimized Python disables development checks; run without -O/-OO')
import argparse,ast,copy,hashlib,json,re,stat,struct,subprocess,sys
from pathlib import Path
from types import SimpleNamespace
PIN=lambda b:{'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
Q=lambda *v:struct.pack('<'+'Q'*len(v),*v)
REFERENCE_SHA='eaabdc3065ec4650625ff375bbcf9683d16357a42a40f257109d60f3bfe031ef'
PROBE_SHA='e73687ae27043645847082b2141e77c9b314f5de4be98c7cf0dc80be7d125c78'
FRAME,CAPACITY,JSON_ERROR,LIMIT,DUPLICATE=range(0xffffffe0,0xffffffe5)
ERRORS={'RETIREMENT_QUERY_NOT_OBJECT':16,'RETIREMENT_ORIGINAL_BINDING_INVALID':17,
 'RETIREMENT_FENCE_SCHEMA':19,'RETIREMENT_FENCE_IDENTITY':20,'RETIREMENT_FENCE_CLAIM_OR_SCOPE':21,
 'RETIREMENT_FENCE_FILESYSTEM_IDENTITY':22,'RETIREMENT_FENCE_NONCANONICAL':23,
 'RETIREMENT_DUPLICATE_JSON_KEY':DUPLICATE}
SIZE=131072
IDENTITIES=(22,101,1000,22,202,1000)
def require(ok,message):
 if not ok:raise AssertionError(message)
def encoded(value):
 return json.dumps(value,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode('ascii')
def request(query_raw,fence_raw,identities=IDENTITIES):
 return b'HRLFC001'+Q(1,len(query_raw),len(fence_raw),*identities)+b'['+query_raw+b','+fence_raw+b']'
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ('hepta','build','probe','output'):p.add_argument('--'+n,type=Path,required=True)
 args=p.parse_args()
 require(sys.flags.isolated and sys.dont_write_bytecode,'isolated -I -B required')
 args.hepta=args.hepta.resolve(strict=True);args.build=args.build.resolve(strict=True);args.probe=args.probe.resolve(strict=True)
 args.output.mkdir(parents=True,exist_ok=False);args.output=args.output.resolve(strict=True)
 captured={}
 def read(path):
  path=path.resolve(strict=True);raw=path.read_bytes()
  require(path not in captured or captured[path]==raw,'input changed')
  captured[path]=raw;return raw
 read(Path(__file__));require(PIN(read(args.probe))['sha256']==PROBE_SHA,'observer differs')
 build=json.loads(read(args.build));base=args.build.parent
 require(build['status']=='PASS' and not build['production_qualified'],'build domain differs')
 for n,identity in build['inputs'].items():require(PIN(read(base/'authoring'/n))==identity,'author input changed')
 original=read(base/'authoring/original-reference.py');require(PIN(original)['sha256']==REFERENCE_SHA,'original source differs')
 source=read(base/'generated/retirement_fence_record_v1.hepta');image=Path(build['image_path']).resolve(strict=True)
 require(PIN(source)==build['source'] and PIN(read(image))==build['image'],'source/image differs')
 require(build['receipt']['status']=='returned' and build['receipt']['abi_status']==0
  and build['receipt']['source_unchanged'] and build['receipt']['forbidden_compiler_modules_loaded']==[],'build receipt refused')
 original_tree=ast.parse(original)
 selected={'_retirement_fail','_retirement_json','_retirement_encode','_retirement_identity','_retirement_stamp',
  '_retirement_validate_query','_retirement_read_fence'}
 constant_names={'RETIREMENT_SCHEMA','RETIREMENT_RESULT_SCHEMA','RETIREMENT_HELPER_SHA256','RETIREMENT_MAX_BYTES',
  '_RETIREMENT_BINDING_KEYS','_RETIREMENT_RECORD_KEYS'}
 functions=[n for n in original_tree.body if isinstance(n,ast.FunctionDef) and n.name in selected]
 constants=[n for n in original_tree.body if isinstance(n,ast.Assign) and len(n.targets)==1
  and isinstance(n.targets[0],ast.Name) and n.targets[0].id in constant_names]
 require(len(functions)==7 and len(constants)==6,'original AST selection differs')
 namespace={'re':re,'json':json,'stat':stat,'_hepta_directory_pins':[201,202]}
 exec(compile(ast.Module(body=constants+functions,type_ignores=[]),'<pinned-original-record>','exec'),namespace)
 require(namespace['RETIREMENT_MAX_BYTES']==8192,'original record extent changed')
 def expected(query,raw,identities):
  calls=[]
  def info(device,inode,uid,mode=stat.S_IFREG|0o600):
   return SimpleNamespace(st_dev=device,st_ino=inode,st_uid=uid,st_mode=mode,st_nlink=1,
    st_size=len(raw),st_mtime_ns=123,st_ctime_ns=456)
  file_info=info(22,999,1000)
  infos={101:file_info,202:info(*identities[:3],mode=stat.S_IFDIR|0o700),303:info(*identities[3:])}
  def fstat(fd):
   calls.append(['fstat',fd]);return infos[fd]
  def open_file(name):
   require(name=='launch.json','unexpected original file');calls.append(['open',name]);return 101
  def read_file(fd,size):
   require(fd==101 and size==8193,'unexpected original read');calls.append(['read',fd,size]);return raw
  def stat_file(name,*,dir_fd,follow_symlinks):
   require(name=='launch.json' and dir_fd==202 and follow_symlinks is False,'unexpected original stat')
   calls.append(['stat',name,dir_fd,follow_symlinks]);return file_info
  def close_file(fd):
   require(fd==101,'unexpected original close');calls.append(['close',fd])
  namespace['private_open_job_file']=open_file
  namespace['os']=SimpleNamespace(fstat=fstat,read=read_file,stat=stat_file,close=close_file)
  try:
   namespace['_retirement_validate_query'](query)
   value=namespace['_retirement_read_fence'](query,303)
   require(value[1]==raw and value[2]==101,'original result changed')
  except RuntimeError as error:
   require(str(error) in ERRORS,('uncovered original failure',str(error)))
   return ERRORS[str(error)],calls
  return 0,calls
 sys.path.insert(0,str(args.hepta))
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_runtime import _Owner,_View
 from tests.hia_independent_vm import IndependentMachine
 program=assemble_program(source);read(args.hepta/'tests/hia_independent_vm.py');rows=[]
 def execute(label,wire,wanted,mode=None,output=None,workspace=None,reference_case=False):
     output=bytes([0xa5])*SIZE if output is None else output
     workspace=bytes([0x5a])*SIZE if workspace is None else workspace
     owners=[_Owner(1,bytearray(wire)),_Owner(2,bytearray(output)),_Owner(3,bytearray(workspace))]
     machine=IndependentMachine(program,8_000_000,8<<20,None,128)
     code=machine.invoke(machine.functions['f0'],[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])[0]
     require(code==wanted,('reference/VM mismatch',label,code,wanted))
     require(bytes(owners[0].data)==wire,'VM changed readonly input')
     directory=args.output/f'{len(rows):04d}';directory.mkdir()
     for n,b in (('input.bin',wire),('output-initial.bin',output),('workspace-initial.bin',workspace)):(directory/n).write_bytes(b)
     call={'format':'flat-x86-64-continuation-v1','source':str(directory/'input.bin'),'source_sha256':PIN(wire)['sha256'],
         'image':str(image),'image_sha256':build['image']['sha256'],'capacity':len(output),'workspace_size':len(workspace),
         'output_initial':str(directory/'output-initial.bin'),'output_initial_sha256':PIN(output)['sha256'],
         'workspace_initial':str(directory/'workspace-initial.bin'),'workspace_initial_sha256':PIN(workspace)['sha256'],
         'output':str(directory/'output.bin'),'workspace':str(directory/'workspace.bin')}
     (directory/'request.json').write_text(json.dumps(call,sort_keys=True,indent=2)+'\n')
     child=subprocess.run([sys.executable,'-I','-B',str(args.probe),str(directory/'request.json')],capture_output=True,timeout=20)
     (directory/'stdout.log').write_bytes(child.stdout);(directory/'stderr.log').write_bytes(child.stderr)
     require(child.returncode==0,(label,child.stderr.decode(errors='replace')))
     receipt=json.loads(child.stdout);actual=(directory/'output.bin').read_bytes();work=(directory/'workspace.bin').read_bytes()
     require(receipt['core_u32']==wanted and receipt['abi_status']==0,('native result',label))
     require(actual==bytes(owners[1].data) and work==bytes(owners[2].data),('complete native/VM buffers differ',label))
     require(receipt['source_unchanged'] and receipt['readonly_source'] and receipt['sealed_read_execute_image']
         and receipt['inaccessible_buffer_boundary_pages'] and receipt['explicit_initial_buffers_verified'],'guarded observation incomplete')
     require(receipt['runner_sha256']==PROBE_SHA and receipt['artifact_sha256']==build['image']['sha256'],'observer/image drift')
     rows.append({'label':label,'mode':mode,'code':wanted,'input':PIN(wire),'output':PIN(actual),'workspace':PIN(work),
         'receipt':PIN(child.stdout),'original_record_predicates_compared':reference_case,'full_native_vm_buffers_exact':True})
     if len(rows)%25==0:print(json.dumps({'completed_calls':len(rows)}),flush=True)
     return actual,work


 helper=namespace['RETIREMENT_HELPER_SHA256']
 q=dict(job_id='Ab_9-z',request_digest='ab'*32,job_dir='/owned/jobs/Ab_9-z',unit='hepta-runtime-job-Ab_9-z',host_alias='ai395')
 fence=dict(schema=namespace['RETIREMENT_SCHEMA'],backend='retired_unobserved',
  **{k:q[k] for k in namespace['_RETIREMENT_BINDING_KEYS']},host_alias='ai395',created_unix_ms=1797236000000,
  original_launch_state='launch_unknown',old_start_helper_sha256=helper,
  directory_identity=dict(zip(('device','inode','uid'),IDENTITIES[:3])),
  launch_lock_identity=dict(zip(('device','inode','uid'),IDENTITIES[3:])),
  historical_execution_outcome='unknown',original_request_must_not_be_replayed=True,
  current_process_quiescence_verified=False,business_effects_reverted=False)
 require(set(fence)==namespace['_RETIREMENT_RECORD_KEYS'],'reference fixture schema differs')
 def compare(label,query,record=fence,*,raw=None,identities=IDENTITIES,query_raw=None,output=None,workspace=None):
  raw=namespace['_retirement_encode'](record) if raw is None else raw
  query_raw=encoded(query) if query_raw is None else query_raw
  decoded_query=json.loads(query_raw)
  code,trace=expected(decoded_query,raw,identities)
  buffers=execute(label,request(query_raw,raw,identities),code,output=output,workspace=workspace,reference_case=True)
  rows[-1].update(original_os_fixture_trace=PIN(encoded(trace)),original_fence_bytes=PIN(raw),
   supplied_directory_identity=list(identities[:3]),supplied_lock_identity=list(identities[3:]))
  return buffers
 compare('valid-record',q)
 for index,value in enumerate((None,False,0,'text',[])):
  compare('query-non-object-'+str(index),value)
 compare('query-invalid-before-record-schema',{},None)
 for field in fence:
  altered=copy.deepcopy(fence);altered.pop(field)
  compare('record-missing-'+field,q,altered)
 compare('record-extra-key',q,dict(fence,extra=None))
 for index,value in enumerate((None,False,1,1.5,'text',[])):
  compare('record-non-object-'+str(index),q,value)
 for field in namespace['_RETIREMENT_BINDING_KEYS']:
  for index,value in enumerate((None,False,1,[],{},'different')):
   compare('binding-'+field+'-'+str(index),q,dict(fence,**{field:value}))
 for field in ('schema','backend','original_launch_state','old_start_helper_sha256','historical_execution_outcome'):
  for index,value in enumerate((None,False,1,[],'different')):
   compare('claim-'+field+'-'+str(index),q,dict(fence,**{field:value}))
 for field in ('original_request_must_not_be_replayed','current_process_quiescence_verified','business_effects_reverted'):
  for index,value in enumerate((None,0,1,1.0,'true',[],{},not fence[field])):
   compare('literal-boolean-'+field+'-'+str(index),q,dict(fence,**{field:value}))
 for index,value in enumerate((0,1,2**63-1,2**63,-1,True,False,1.0,None,'1')):
  compare('timestamp-'+str(index),q,dict(fence,created_unix_ms=value))
 for index,value in enumerate(('a','a'*64,'a'*65,'','中文','x/y',None,False,1)):
  compare('host-scope-'+str(index),dict(q,host_alias=value),dict(fence,host_alias=value))
 compare('host-mismatch',dict(q,host_alias='different'),fence)
 compare('host-query-not-a-string',dict(q,host_alias=None),fence)
 no_host=dict(q);no_host.pop('host_alias');compare('host-not-in-query',no_host,fence)
 compare('query-extra-fields',dict(q,extra={'x':[1,2]},acknowledge_historical_unknown=None),fence)
 for name,offset in (('directory_identity',0),('launch_lock_identity',3)):
  for value in (None,False,1,[],{},dict(device=22,inode=1,unknown=1000),dict(fence[name],extra=1)):
   altered=copy.deepcopy(fence);altered[name]=value
   compare('identity-object-'+name+'-'+str(len(rows)),q,altered)
  for key in ('device','inode','uid'):
   altered=copy.deepcopy(fence);altered[name].pop(key)
   compare('identity-missing-'+name+'-'+key,q,altered)
   for index,value in enumerate((None,True,False,0.0,1.0,-1,2**64,'1',[],{},IDENTITIES[offset+('device','inode','uid').index(key)]+1)):
    altered=copy.deepcopy(fence);altered[name][key]=value
    compare('identity-field-'+name+'-'+key+'-'+str(index),q,altered)
  for value in (0,2**63,2**64-1):
   ids=list(IDENTITIES);ids[offset:offset+3]=[value]*3
   altered=copy.deepcopy(fence);altered[name]=dict.fromkeys(('device','inode','uid'),value)
   compare('identity-u64-boundary-'+name+'-'+str(value),q,altered,identities=tuple(ids))

 raw=namespace['_retirement_encode'](fence)
 noncanonical=[
  ('missing-newline',raw[:-1]),('extra-newline',raw+b'\n'),('leading-space',b' '+raw),
  ('trailing-space',raw+b' '),('crlf',raw[:-1]+b'\r\n'),
  ('spaced',json.dumps(fence,sort_keys=True,ensure_ascii=True).encode()+b'\n'),
  ('indented',json.dumps(fence,sort_keys=True,ensure_ascii=True,indent=2).encode()+b'\n'),
  ('reordered',json.dumps(dict(reversed(list(fence.items()))),ensure_ascii=True,separators=(',',':')).encode()+b'\n'),
  ('escaped-ascii-key',raw.replace(b'"schema":',b'"sche\\u006da":')),
  ('escaped-slash',raw.replace(b'/jobs/',b'\\/jobs\\/')),
 ]
 for label,value in noncanonical:compare('canonical-'+label,q,raw=value)
 compare('numeric-exponent-created',q,raw=raw.replace(str(fence['created_unix_ms']).encode(),b'1e0'))
 compare('numeric-exponent-identity',q,raw=raw.replace(b'"device":22',b'"device":22e0'))
 altered=copy.deepcopy(fence);altered['directory_identity']['device']=0;ids=(0,*IDENTITIES[1:])
 minus_zero=namespace['_retirement_encode'](altered).replace(b'"device":0',b'"device":-0')
 compare('canonical-negative-zero-identity',q,raw=minus_zero,identities=ids)
 prefixes=[''.join(chr(i) for i in range(32)),chr(127),chr(128),chr(2047),chr(2048),
  chr(0xffff),chr(0x10000),chr(0x10ffff),'quote"slash\\','路径']
 for index,prefix in enumerate(prefixes):
  directory='/'+prefix+'/jobs/'+q['job_id'];query=dict(q,job_dir=directory);record=dict(fence,job_dir=directory)
  compare('canonical-unicode-'+str(index),query,record)
  compare('native-utf8-spelling-'+str(index),query,record,raw=json.dumps(record,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()+b'\n')
 altered=copy.deepcopy(fence);altered['job_dir']='/'+chr(0x1f600)+'/jobs/'+q['job_id'];query=dict(q,job_dir=altered['job_dir'])
 upper=namespace['_retirement_encode'](altered).replace(b'\\ud83d\\ude00',b'\\uD83D\\uDE00')
 compare('canonical-upper-hex-pair',query,raw=upper)
 padding=8192-len(raw)
 large_directory='/'+'a'*padding+q['job_dir']
 large_record=dict(fence,job_dir=large_directory)
 difference=len(namespace['_retirement_encode'](large_record))-8192
 large_directory=large_directory[:1]+large_directory[1+difference:]
 large_record=dict(fence,job_dir=large_directory);large_query=dict(q,job_dir=large_directory)
 require(len(namespace['_retirement_encode'](large_record))==8192,'size-boundary fixture differs')
 compare('fence-8192-exact',large_query,large_record)
 good=request(encoded(q),raw)
 malformed=[
  ('empty',b''),('short',good[:79]),('magic',b'INVALID!'+good[8:]),('version',good[:8]+Q(2)+good[16:]),
  ('query-zero',good[:16]+Q(0)+good[24:]),('fence-zero',good[:24]+Q(0)+good[32:]),
  ('fence-size-over',request(encoded(q),b' '*8193)),
  ('root-delimiter',good[:80]+b'{'+good[81:]),('missing-last-bracket',good[:-1]),
  ('query-multiple-values',request(b'0,0',raw)),
 ]
 split=encoded(q).index(b',')
 malformed.append(('wrong-slice-boundary',good[:16]+Q(split,len(raw)+len(encoded(q))-split)+good[32:]))
 for label,wire in malformed:execute('frame-'+label,wire,FRAME)
 for size in (0,31,SIZE-1,SIZE+1):
  execute('output-capacity-'+str(size),good,CAPACITY,output=bytes([0xa5])*size)
  execute('workspace-capacity-'+str(size),good,CAPACITY,workspace=bytes([0x5a])*size)
 parser_cases=[
  ('syntax',b'{',JSON_ERROR),('invalid-utf8',b'"\xff"',JSON_ERROR),
  ('duplicate',b'{"schema":1,"schema":2}',DUPLICATE),
  ('escaped-duplicate',b'{"schema":1,"sche\\u006da":2}',DUPLICATE),
  ('nested-duplicate',b'{"directory_identity":{"device":1,"devi\\u0063e":2}}',DUPLICATE),
  ('lone-high-surrogate',b'"\\ud800"',JSON_ERROR),('utf8-surrogate',b'"\xed\xa0\x80"',JSON_ERROR),
  ('nonstandard-number',b'NaN',JSON_ERROR),
 ]
 for label,bad,code in parser_cases:execute('parser-'+label,request(encoded(q),bad),code)
 huge_query=dict(q,extra=[0]*512)
 execute('parser-node-limit',request(encoded(huge_query),raw),LIMIT)
 previous_o=previous_w=None
 for index,record in enumerate((fence,dict(fence,current_process_quiescence_verified=True),{},dict(fence,created_unix_ms=1),fence)):
  previous_o,previous_w=compare('reused-buffers-'+str(index),q,record,output=previous_o,workspace=previous_w)
 for path,initial in captured.items():require(path.read_bytes()==initial,'terminal input changed')
 report={'schema':'hepta.runtime.retirement-fence-record.native-equivalence.v1','status':'PASS',
  'native_calls':len(rows),'original_record_comparisons':sum(r['original_record_predicates_compared'] for r in rows),
  'independent_vm_full_buffers':len(rows),'source':build['source'],'image':build['image'],
  'original_reference':PIN(original),'original_functions':sorted(selected),
  'original_os_calls_are_fixtures':True,'supplied_identity_u64_domain':True,'filesystem_owner_executed':False,
  'actual_directory_lock_or_fence_proven':False,'durability_proven':False,'public_route_registered':False,
  'production_qualified':False,'old_stack_removal_qualified':False,'same_physical_buffers_claimed':False,
  'prior_buffer_bytes_restored':True,'unicode_scalar_json_domain':True,'arbitrary_python_object_domain_claimed':False,
  'fence_maximum_bytes':8192,'json_maximum_bytes':65536,'json_maximum_nodes':512,'retained_preflight_depth_setting':64,
  'terminal_inputs_rechecked':True,'observations':rows,'inputs':{str(path):PIN(b) for path,b in captured.items()}}
 (args.output/'RESULT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(json.dumps({k:report[k] for k in ('status','native_calls','original_record_comparisons')},sort_keys=True),flush=True)

if __name__=='__main__':
 sys.dont_write_bytecode=True
 main()
