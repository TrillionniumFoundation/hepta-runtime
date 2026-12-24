#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original native record pump actual raw bytes and retained same-owner stat64."""
import argparse,ctypes,hashlib,json,os,struct,subprocess,sys,types
from pathlib import Path
INVALID=0xffffffff;SMALL=0xfffffffe;WORK_SMALL=0xfffffffc;INODE=0xfffffffb;CHANGED=0xfffffffa;NAMED_CHANGED=0xfffffff9
CAP=64+(4<<20);MAX=4<<20
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def mod(p,n):
 m=types.ModuleType(n);m.__file__=str(p);exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True),m.__dict__);return m
def main():
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','compiler-evidence','projection-sources','statx-evidence','reference','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();r=x.runtime.resolve();h=x.hepta.resolve();prior=x.compiler_evidence.resolve();statx=x.statx_evidence.resolve();ref=x.reference.resolve();out=x.output.resolve();out.mkdir(mode=0o700)
 here=Path(__file__).resolve().parent;auth=mod(here/'author.py','record_author');a,ap,b,bp=auth.derive(r,h,(here/'stat64.pseudo').read_bytes(),(here/'digest.pseudo').read_bytes());assert a==(here/'stat64.hepta').read_bytes() and b==(here/'digest.hepta').read_bytes()
 native=mod(x.projection_sources.resolve()/'qualify.py','native');old=mod(r/(auth.BASE+'qualify.py'),'descriptor');compiler=prior/'B2.image.bin';assert (prior/'B1.image.bin').read_bytes()==compiler.read_bytes() and pin(compiler.read_bytes())==json.loads((prior/'REPORT.json').read_text())['compilers']['fresh_B1_B2']
 assert not auth.git(h,'diff','--name-only','804e19ddb20f96d9b4bcc5eac35ea0e561ba8701','HEAD','--','examples/hia_bootstrap/selfhost.hepta','tools/qualify_hia_selfhost.py')
 sys.path.insert(0,str(h));from tools.qualify_hia_selfhost import compile_stage
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 sources={'record':auth.capture(r,auth.RECORD),'stat64':a,'digest':b,'descriptor':auth.capture(r,auth.BASE+'descriptor.hepta')};selfhost={};direct={};images={}
 for role,src in sources.items():
  image,_=compile_stage(out,role,compiler,src);selfhost[role]=native.Native.flat(image.read_bytes());images[role]={'source':pin(src),'selfhost':pin(image.read_bytes())}
  checked=assemble_program(src)
  if role=='record':
   try:emit_program_machine(checked,foreign_buffer_exports=(('f0',8<<20),));raise AssertionError('oversize Direct profile admitted')
   except Exception as e:
    assert 'borrowed' in str(e).lower() or 'byte_abi' in str(e).lower(),str(e)
    direct_refusal=str(e)
   continue
  machine=emit_program_machine(checked,foreign_buffer_exports=(('f0',1<<20),));q=out/(role+'-direct.so');rc=compile_program_machine(machine,program=checked,output=q,linker='ld');assert rc['foreign_buffer_exports']==[['f0',1<<20]]
  direct[role]=native.Native.direct(q);images[role]['direct']=pin(q.read_bytes())
 meta_report=json.loads((statx/'RAW_PRIVATE_REPORT.json').read_text());assert meta_report['runtime']==auth.RUNTIME and meta_report['core']==auth.CORE
 mf=statx/'metadata.image.bin';md=statx/'metadata-direct.so';assert pin(mf.read_bytes())==meta_report['images']['metadata']['selfhost'] and pin(md.read_bytes())==meta_report['images']['metadata']['direct']
 metadata={'selfhost':native.Native.flat(mf.read_bytes()),'direct':native.Native.direct(md)}
 P=r/auth.P;bridge=out/'bridge.so';bridge_inputs=[P/'record_io_native_bridge.S',P/'statx_metadata_native_bridge.S',P/'statx_availability_native_bridge.S'];assert all(q.read_bytes()==auth.capture(r,str(q.relative_to(r))) for q in bridge_inputs)
 subprocess.run(['cc','-shared','-fPIC','-Wl,-z,noexecstack','-I'+str(P),str(here/'bridge_fixture.c'),*map(str,bridge_inputs),'-o',str(bridge)],check=True)
 lib=ctypes.CDLL(str(bridge));lib.fixture_init.argtypes=[ctypes.c_void_p];lib.fixture_init.restype=ctypes.c_int
 lib.fixture_record.argtypes=[ctypes.c_void_p]*4+[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];lib.fixture_record.restype=ctypes.c_uint64
 CALLBACK=ctypes.CFUNCTYPE(None,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64);lib.fixture_set_observer.argtypes=[ctypes.c_void_p,CALLBACK]
 anchors={n:(ctypes.c_uint64*4)() for n in metadata}
 for anchor in anchors.values():assert lib.fixture_init(ctypes.byref(anchor))==0
 oracle=ref/'reference-rust';rr=json.loads((ref/'RECEIPT.json').read_text());assert rr['runtime']==auth.RUNTIME and rr['original_lock_identities'] and pin(oracle.read_bytes())==rr['binary']
 def rust_read(path):
  fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
  try:q=subprocess.check_output([str(oracle),'read',str(fd)],pass_fds=(fd,),timeout=30)
  finally:os.close(fd)
  assert len(q)>=224;status=struct.unpack_from('<Q',q,0)[0];n=struct.unpack_from('<Q',q,216)[0];assert len(q)==224+n
  return {'status':status,'before':q[8:80],'after':q[80:152],'sha':q[152:184],'stamp_sha':q[184:216],'raw':q[224:]}
 def pointer(n):return ctypes.cast(n.fn,ctypes.c_void_p)
 def record(path,key,mutate=None):
  name=os.fsencode(path);raw=b'PJIOQ001'+struct.pack('<7Q',1,len(name),0,0,0,0,0)+name
  wc=(8<<20)+len(raw)
  src=ctypes.create_string_buffer(b'X'*16+raw+b'Y'*16);src0=src.raw
  dst=ctypes.create_string_buffer(b'A'*16+b'\xa5'*CAP+b'B'*16);work=ctypes.create_string_buffer(b'C'*16+bytes(wc)+b'D'*16)
  observed=[];failure=[];entry=pointer(selfhost['record'])
  if mutate is not None:
   @CALLBACK
   def callback(seq,kind,dest):
    observed.append((seq,kind,dest))
    try:mutate(kind,dest)
    except BaseException as e:failure.append(str(e))
   lib.fixture_set_observer(entry,callback);entry=ctypes.cast(lib.fixture_observed_record,ctypes.c_void_p)
  ret=lib.fixture_record(entry,pointer(metadata[key]),ctypes.byref(anchors[key]),ctypes.addressof(src)+16,len(raw),ctypes.addressof(dst)+16,CAP,ctypes.addressof(work)+16,wc)
  assert not failure and src.raw==src0 and dst.raw[:16]==b'A'*16 and dst.raw[16+CAP:]==b'B'*16+b'\0' and work.raw[:16]==b'C'*16 and work.raw[16+wc:]==b'D'*16+b'\0'
  assert ret==64;header=dst.raw[16:80];assert header[:8]==b'PJIOR001';words=struct.unpack('<8Q',header);n=words[4]
  assert n<=MAX and (words[1]==0 or n==0);payload=dst.raw[80:80+n];assert dst.raw[80+n:16+CAP]==b'\xa5'*(CAP-64-n)
  actual_words=work.raw[16:16+1152]
  blocks={i:actual_words[i:i+160] for i in (512,672,832,992)}
  return {'header':header,'words':words,'raw':payload,'blocks':blocks,'progress_read_bytes':struct.unpack_from('<Q',actual_words,32)[0],'effects':observed}
 raw_rows=[];cases=[];digest_direct=0;digest_direct_refused=0;stamp_join_count=0;descriptor_count=0;success_record_count=0;good_stat=None;good_digest=None
 def project_block(raw,out_key):
  nonlocal stamp_join_count
  vals=[]
  for role,machine in [('selfhost',selfhost['stat64']),('direct',direct['stat64'])]:
   c,b=native_call(machine,raw,87,0,0);assert c==80;vals.append(b)
  assert vals[0]==vals[1] and struct.unpack('<Q',vals[0][72:])[0]==os.geteuid()
  stamp_join_count+=1;return vals[0][:72]
 def native_call(*args):return args[0].call(*args[1:])
 def check_digest(frame,want):
  nonlocal digest_direct,digest_direct_refused
  c,b=selfhost['digest'].call(frame,45,1195,1184 if want is not None else 0)
  assert (c,b)==((32,want) if want is not None else (INVALID,b''))
  if len(frame)<=1<<20:
   q=direct['digest'].call(frame,45,1195,1184 if want is not None else 0);assert q==(c,b);digest_direct+=1
  else:
   q=direct['digest'].call(frame,45,1195,0);assert q==(1<<32,b'');digest_direct_refused+=1
 def consume(label,key,result,orig):
  nonlocal descriptor_count,success_record_count,good_stat,good_digest
  header=result['header'];frame=header+result['raw'];old_status=result['words'][1]
  if old_status==0 and result['raw'] and orig['status']==0:
   assert result['raw']==orig['raw']
   stamps={i:project_block(v,key) for i,v in result['blocks'].items()}
   assert stamps[512]==stamps[672]==orig['before'] and stamps[832]==stamps[992]==orig['after']
   assert result['progress_read_bytes']==len(orig['raw'])
   if good_stat is None:good_stat=result['blocks'][672];good_digest=frame
   dframe=b'PJSDQ001'+struct.pack('<2Q',os.geteuid(),len(result['raw']))+stamps[672]+stamps[832]+stamps[992]
   for m in (selfhost['descriptor'],direct['descriptor']):assert old.call(m,dframe,45,1195)==(32,orig['stamp_sha'])
   descriptor_count+=1;success_record_count+=1;check_digest(frame,orig['sha']);classification='compatible_exact_raw_stamp_digest'
  elif old_status==0 and orig['status']==INODE:
   stamps={i:project_block(v,key) for i,v in result['blocks'].items()}
   assert stamps[512]==stamps[672]==stamps[832]==stamps[992]==orig['before']
   dframe=b'PJSDQ001'+struct.pack('<2Q',os.geteuid(),len(result['raw']))+stamps[672]+stamps[832]+stamps[992]
   for m in (selfhost['descriptor'],direct['descriptor']):assert old.call(m,dframe,45,1195)==(INODE,b'')
   descriptor_count+=1;classification='retained_reader_admitted_current_inode_refused_before_digest'
   if not result['raw']:check_digest(frame,None)
  else:
   check_digest(frame,None);classification='retained_reader_refusal'
  raw_rows.append({'label':label,'metadata_backend':key,'old_header':header.hex(),'old_raw':pin(result['raw']),'current_status':orig['status'],'current_raw':pin(orig['raw']),'actual_blocks':{str(k):v.hex() for k,v in result['blocks'].items()},'progress_read_bytes':result['progress_read_bytes'],'classification':classification})
  cases.append({'label':label,'backend':key,'old_status':old_status,'old_detail16':result['words'][2],'old_detail24':result['words'][3],'old_detail40':result['words'][5],'old_detail48':result['words'][6],'raw_bytes':len(result['raw']),'current_status':orig['status'],'current_bytes':len(orig['raw']),'classification':classification})
 fixtures=out/'fixtures';fixtures.mkdir(mode=0o700)
 content=b'{"id":"job-fixture","host":"main","args":["PRIVATE_FIXTURE"]}\n\x00\xff'
 widths=[('one',1),('sha55',55),('sha56',56),('sha63',63),('sha64',64),('sha65',65),('page4097',4097),('direct_edge', (1<<20)-64),('direct_over_edge',(1<<20)-63),('retained_max',MAX),('retained_plus_one',MAX+1),('current_max',4259840),('current_plus_one',4259841)]
 for label,n in [('json_binary',len(content)),*widths,('empty',0),('mode',17),('hardlink',17),('fifo',0),('directory',0)]:
  d=fixtures/label;d.mkdir(mode=0o700);path=d/'record'
  if label=='fifo':os.mkfifo(path,0o600)
  elif label=='directory':path.mkdir(mode=0o700)
  else:
   data=content if label=='json_binary' else (bytes(range(256))*((n+255)//256))[:n];path.write_bytes(data);path.chmod(0o644 if label=='mode' else 0o600)
   if label=='hardlink':os.link(path,d/'extra')
  orig=rust_read(path)
  for key in metadata:consume(label,key,record(path,key),orig)
 # Deterministic test-only observer forwards actual native CALL unchanged.
 mutation_rows=[]
 for key in metadata:
  for label in ('write','truncate','replace','symlink','fifo','hardlink'):
   d=fixtures/(key+'-'+label);d.mkdir(mode=0o700);path=d/'record';extra=d/'extra';path.write_bytes(b'private-content-A');path.chmod(0o600)
   before=rust_read(path);fired=[]
   def mutate(kind,dest):
    if fired:return
    if label in ('write','truncate') and kind==3 and dest==832:
     if label=='write':
      with path.open('r+b') as f:f.write(b'private-content-B');f.flush();os.fsync(f.fileno())
     else:os.truncate(path,3)
     fired.append(True)
    elif label not in ('write','truncate') and kind==1 and dest==992:
     if label=='hardlink':os.link(path,extra)
     else:
      path.rename(extra)
      if label=='replace':path.write_bytes(b'private-content-A');path.chmod(0o600)
      elif label=='symlink':path.symlink_to('extra')
      elif label=='fifo':os.mkfifo(path,0o600)
     fired.append(True)
   value=record(path,key,mutate);assert fired and value['words'][1]!=0 and not value['raw'],label
   check_digest(value['header'],None)
   mutation_rows.append({'backend':key,'label':label,'old_status':value['words'][1],'detail16':value['words'][2],'detail24':value['words'][3],'detail40':value['words'][5],'detail48':value['words'][6],'effects':[list(v) for v in value['effects']]})
   if label not in ('write','truncate'):
    stamps={i:project_block(value['blocks'][i],key) for i in (672,832,992)}
    assert stamps[672]==stamps[832]==before['before'] and stamps[992]!=stamps[672]
    frame=b'PJSDQ001'+struct.pack('<2Q',os.geteuid(),value['progress_read_bytes'])+stamps[672]+stamps[832]+stamps[992]
    for m in (selfhost['descriptor'],direct['descriptor']):assert old.call(m,frame,45,1195)==(NAMED_CHANGED,b'')
    descriptor_count+=1
   raw_rows.append({'label':'mutation-'+label,'backend':key,'old_header':value['header'].hex(),'blocks':{str(i):v.hex() for i,v in value['blocks'].items()},'progress_read_bytes':value['progress_read_bytes'],'effect_sequence':value['effects']})
 # Known distinct original path gates: ancestor symlink, final symlink.
 d=fixtures/'path';d.mkdir(mode=0o700);real=d/'real';real.mkdir(mode=0o700);(real/'record').write_bytes(b'private-component');(real/'record').chmod(0o600);(d/'alias').symlink_to('real');(real/'finalalias').symlink_to('record')
 root_result=subprocess.check_output([str(oracle),'root',str(d/'alias')],text=True,timeout=10).strip();assert root_result.startswith('ERR\t')
 paths=[]
 for key in metadata:
  ancestor=record(d/'alias'/'record',key);final=record(real/'finalalias',key)
  assert final['words'][1]!=0 and not final['raw'];check_digest(final['header'],None)
  assert ancestor['words'][1]==0 and ancestor['raw']==b'private-component'
  paths.append({'backend':key,'original_ancestor_root_refusal':root_result,'retained_absolute_path_reader_ancestor_symlink_admitted':True,'retained_final_symlink_refused':True})
 assert all(v['classification']=='compatible_exact_raw_stamp_digest' for v in cases if v['label'] in ('direct_edge','direct_over_edge','retained_max'))
 assert all(v['current_status']==0 and v['old_status']!=0 for v in cases if v['label'] in ('retained_plus_one','current_max'))
 assert all(v['current_status']==INODE and v['old_status']!=0 for v in cases if v['label']=='current_plus_one')
 assert good_stat is not None and good_digest is not None
 stat_controls=[];digest_controls=[]
 for n in range(80):stat_controls.append((good_stat,n,7,SMALL))
 for n in range(160):stat_controls.append((good_stat[:n],80,7,INVALID))
 stat_controls.append((good_stat+b'\0',80,7,INVALID))
 for off,val in ((48,1<<63),(144,1<<32),(152,1)):
  v=bytearray(good_stat);struct.pack_into('<Q',v,off,val);stat_controls.append((bytes(v),80,7,INVALID))
 for n in range(32):digest_controls.append((good_digest,n,1184,SMALL))
 for n in range(64):digest_controls.append((good_digest[:n],32,1184,INVALID))
 for off,val in ((0,0),(8,1),(16,1),(24,1),(32,0),(32,1<<40),(40,1),(48,1),(56,1)):
  v=bytearray(good_digest);struct.pack_into('<Q',v,off,val);digest_controls.append((bytes(v),32,1184,INVALID))
 digest_controls.append((good_digest+b'\0',32,1184,INVALID))
 for n in (0,1,1024,1183):digest_controls.append((good_digest,32,n,WORK_SMALL))
 for f,o,w,expect in stat_controls:
  for machine in (selfhost['stat64'],direct['stat64']):assert machine.call(f,o,w,0)==(expect,b'')
 for f,o,w,expect in digest_controls:
  for machine in (selfhost['digest'],direct['digest']):assert machine.call(f,o,w,0)==(expect,b'')
 assert auth.derive(r,h,(here/'stat64.pseudo').read_bytes(),(here/'digest.pseudo').read_bytes())==(a,ap,b,bp)
 report={'schema':'hepta.runtime.private-native-record-content-join.v1','runtime':auth.RUNTIME,'core':auth.CORE,'compiler':pin(compiler.read_bytes()),'images':images,'bridge':pin(bridge.read_bytes()),'original_reference':pin((ref/'RECEIPT.json').read_bytes()),'direct_record_profile_refusal':direct_refusal,'cases':cases,'mutation_cases':mutation_rows,'path_cases':paths,'counts':{'actual_record_reads':len(cases),'actual_mutations':len(mutation_rows),'actual_path_reads':len(paths)*2,'compatible_complete_raw_reads':success_record_count,'actual_stat64_joins':stamp_join_count,'actual_descriptor_joins':descriptor_count,'direct_digest_calls':digest_direct,'direct_large_abi_refusals':digest_direct_refused,'stat64_abi_controls_each':len(stat_controls),'digest_abi_controls_each':len(digest_controls)},'raw_private_observations':raw_rows,'production_activated':False,'public_registration':False}
 (out/'RAW_PRIVATE_REPORT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(json.dumps(report['counts'],sort_keys=True))
if __name__=='__main__':main()
