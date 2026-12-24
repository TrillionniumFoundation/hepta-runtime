#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real statx/fstat native owner -> typed native Stamp -> native metadata guard."""
import argparse,ctypes,hashlib,json,os,stat,struct,subprocess,sys,types
from pathlib import Path
SMALL=0xfffffffe;INVALID=0xffffffff;INODE=0xfffffffb;CHANGED=0xfffffffa;NAMED_CHANGED=0xfffffff9
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def mod(path,name):
 m=types.ModuleType(name);m.__file__=str(path);exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),m.__dict__);return m
def main():
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for k in ('runtime','hepta','compiler-evidence','projection-sources','reference','output'):p.add_argument('--'+k,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();h=a.hepta.resolve();prior=a.compiler_evidence.resolve();ref=a.reference.resolve();out=a.output.resolve();out.mkdir(mode=0o700)
 here=Path(__file__).resolve().parent;auth=mod(here/'author.py','native_statx_author');project,proof=auth.derive(r,h,(here/'stamp_projection.pseudo').read_bytes());assert project==(here/'stamp_projection.hepta').read_bytes()
 old=mod(r/(auth.BASE+'qualify.py'),'descriptor_fixture');m=mod(a.projection_sources.resolve()/'qualify.py','native_call')
 compiler=prior/'B2.image.bin';assert (prior/'B1.image.bin').read_bytes()==compiler.read_bytes() and pin(compiler.read_bytes())==json.loads((prior/'REPORT.json').read_text())['compilers']['fresh_B1_B2']
 assert not auth.git(h,'diff','--name-only','804e19ddb20f96d9b4bcc5eac35ea0e561ba8701','HEAD','--','examples/hia_bootstrap/selfhost.hepta','tools/qualify_hia_selfhost.py')
 sys.path.insert(0,str(h));from tools.qualify_hia_selfhost import compile_stage
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 sources={'metadata':auth.capture(r,auth.META),'projection':project,'descriptor':auth.capture(r,auth.BASE+'descriptor.hepta')};machines={};images={}
 for role,source in sources.items():
  image,_=compile_stage(out,role,compiler,source);flat=m.Native.flat(image.read_bytes())
  checked=assemble_program(source);machine=emit_program_machine(checked,foreign_buffer_exports=(('f0',1<<20),));path=out/(role+'-direct.so');rc=compile_program_machine(machine,program=checked,output=path,linker='ld');assert rc['foreign_buffer_exports']==[['f0',1<<20]]
  machines[role]={'selfhost':flat,'direct':m.Native.direct(path)}
  images[role]={'source':pin(source),'selfhost':pin(image.read_bytes()),'direct':pin(path.read_bytes()),'selfhost_receipt':pin((out/(role+'.receipt.json')).read_bytes()),'direct_abi':rc['foreign_buffer_exports']}
 bridge_dir=r/auth.P;bridge=out/'bridge.so';bridge_src=[bridge_dir/'statx_metadata_native_bridge.S',bridge_dir/'statx_availability_native_bridge.S']
 for q in [*bridge_src,bridge_dir/'statx_metadata_native_bridge.h',bridge_dir/'borrowed_bytes_carrier.h']:assert q.read_bytes()==auth.capture(r,str(q.relative_to(r)))
 cmd=['cc','-shared','-fPIC','-Wl,-z,noexecstack','-I'+str(bridge_dir),str(here/'bridge_fixture.c'),*map(str,bridge_src),'-o',str(bridge)]
 subprocess.run(cmd,check=True);assert b'hia_statx_native_test_syscall' not in subprocess.check_output(['nm','-u',str(bridge)]) and b'hia_statx_metadata_observed' not in subprocess.check_output(['nm','-u',str(bridge)])
 lib=ctypes.CDLL(str(bridge));lib.fixture_init.argtypes=[ctypes.c_void_p];lib.fixture_init.restype=ctypes.c_int
 lib.fixture_stat.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_int,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];lib.fixture_stat.restype=ctypes.c_uint32
 anchors={key:(ctypes.c_uint64*4)() for key in ('selfhost','direct')}
 for x in anchors.values():assert lib.fixture_init(ctypes.byref(x))==0
 oracle=ref/'reference-rust';receipt=json.loads((ref/'RECEIPT.json').read_text());assert receipt['runtime']==auth.RUNTIME and receipt['original_lock_identities'] and pin(oracle.read_bytes())==receipt['binary']
 raw_observations=[];cases=[];controls=[];bridge_controls=[];actual_modes={}
 def observe_rust(mode,fd,name=''):
  args=[str(oracle),mode,str(fd),name];q=subprocess.run(args,pass_fds=(fd,),capture_output=True,text=True,check=True,timeout=15)
  parts=q.stdout.strip().split('\t')
  if parts[0]=='ERR':return {'errno':int(parts[1])}
  assert parts[0]=='OK' and len(parts)==5
  st,digest=bytes.fromhex(parts[1]),bytes.fromhex(parts[2]);assert len(st)==72 and len(digest)==32
  return {'stamp':st,'digest':digest,'admitted':parts[3]=='1','size':int(parts[4])}
 def bridge_call(backend,mode,fd,name,capacity=224,anchor=None):
  selected=anchors[backend] if anchor is None else anchor
  before_anchor=bytes(selected)
  source=ctypes.create_string_buffer(b'P'*16+name+b'\0'+b'Q'*16);source_before=source.raw
  dest=ctypes.create_string_buffer(b'R'*16+b'\xa5'*capacity+b'S'*16);dest_before=dest.raw
  ret=lib.fixture_stat(ctypes.cast(machines['metadata'][backend].fn,ctypes.c_void_p),ctypes.byref(selected),mode,fd,ctypes.addressof(source)+16,len(name),ctypes.addressof(dest)+16,capacity)
  assert source.raw==source_before and dest.raw[:16]==dest_before[:16] and dest.raw[16+capacity:]==dest_before[16+capacity:]
  after_anchor=bytes(selected);assert after_anchor[:16]==before_anchor[:16] and after_anchor[17:]==before_anchor[17:] and after_anchor[16]<=2
  if ret!=224:
   assert dest.raw==dest_before;return ret,b''
  assert dest.raw[240:]==dest_before[240:]
  return ret,dest.raw[16:240]
 def actual(label,mode,fd,name=b''):
  orig=observe_rust('fd' if mode==0 else 'named',fd,name.decode())
  backend_frames={};stamps={}
  for key in anchors:
   ret,frame=bridge_call(key,mode,fd,name);assert ret==224 and frame[:8]==b'PJRSMR01'
   status,err,variant=struct.unpack_from('<3Q',frame,8)
   if 'errno' in orig:
    assert status==1 and err==orig['errno'] and frame[24:]==bytes(200)
    assert machines['projection'][key].call(frame,79,7,0)==(INVALID,b'')
   else:
    assert status==0 and err==0 and variant in (0,1);actual_modes[str(variant)]=actual_modes.get(str(variant),0)+1
    rc,stamp=machines['projection'][key].call(frame,79,7,0);assert rc==72 and stamp==orig['stamp']
    stamps[key]=stamp
   backend_frames[key]=frame.hex()
  raw_observations.append({'label':label,'mode':mode,'rust':{k:v.hex() if isinstance(v,bytes) else v for k,v in orig.items()},'native_frames':backend_frames})
  return orig,stamps,{k:bytes.fromhex(v) for k,v in backend_frames.items()}
 # Physical custody fixture: actual disposable live descriptors and names.
 fixtures=out/'fixtures';fixtures.mkdir(mode=0o700);good=None
 for label in ('stable','mode','hardlink','empty','large','fifo','directory','write-during','truncate-during','replace-named','symlink-named','fifo-named','hardlink-named'):
  d=fixtures/label;d.mkdir(mode=0o700);p=d/'record';extra=d/'extra'
  if label=='fifo':os.mkfifo(p,0o600)
  elif label=='directory':p.mkdir(mode=0o700)
  else:
   p.write_bytes(b'' if label=='empty' else b'private-fixed-content-A');p.chmod(0o644 if label=='mode' else 0o600)
   if label=='large':os.truncate(p,4259841)
   if label=='hardlink':os.link(p,extra)
  dfd=os.open(d,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
  try:
   fd=os.open('record',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dfd)
   try:
    opened=observe_rust('open',dfd,'record');before,b_s,b_f=actual(label+'-before',0,fd);assert opened['stamp']==before['stamp'] and opened['admitted']==before['admitted']
    if good is None:good=b_f['selfhost']
    raw=b''
    if before['admitted']:
     if label=='write-during':
      with p.open('r+b') as f:f.write(b'private-fixed-content-B');f.flush();os.fsync(f.fileno())
     elif label=='truncate-during':os.truncate(p,3)
     while len(raw)<before['size']+1:
      chunk=os.read(fd,before['size']+1-len(raw))
      if not chunk:break
      raw+=chunk
    after,a_s,_=actual(label+'-after',0,fd)
    if before['admitted'] and len(raw)==before['size'] and before['stamp']==after['stamp']:
     if label in ('replace-named','symlink-named','fifo-named'):
      p.rename(extra)
      if label=='replace-named':p.write_bytes(b'private-fixed-content-A');p.chmod(0o600)
      elif label=='symlink-named':p.symlink_to('extra')
      else:os.mkfifo(p,0o600)
     elif label=='hardlink-named':os.link(p,extra)
    named,n_s,_=actual(label+'-named',2,dfd,b'record')
    status=INODE if not before['admitted'] else CHANGED if len(raw)!=before['size'] or before['stamp']!=after['stamp'] else NAMED_CHANGED if named['digest']!=before['digest'] else 32
    expected=(status,before['digest'] if status==32 else b'')
    for key in anchors:
     frame=b'PJSDQ001'+struct.pack('<2Q',os.geteuid(),len(raw))+b_s[key]+a_s[key]+n_s[key];assert len(frame)==240
     assert old.call(machines['descriptor'][key],frame,45,1195)==expected,label
    cases.append({'label':label,'status':status,'read_bytes':len(raw),'before_stamp':pin(before['stamp']),'after_stamp':pin(after['stamp']),'named_stamp':pin(named['stamp'])})
   finally:os.close(fd)
  finally:os.close(dfd)
 # Actual nofollow original owner: link metadata is of link, not target, and
 # neither original Rust open_at nor fixture physical open admits it.
 d=fixtures/'nofollow';d.mkdir(mode=0o700);(d/'target').write_bytes(b'fixture');(d/'target').chmod(0o600);(d/'alias').symlink_to('target')
 dfd=os.open(d,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  target,_,_=actual('nofollow-target',2,dfd,b'target');alias,_,_=actual('nofollow-alias',2,dfd,b'alias')
  assert target['stamp']!=alias['stamp'] and stat.S_ISLNK(struct.unpack_from('<I',alias['stamp'],20)[0])
  rust=observe_rust('open',dfd,'alias');assert rust=={'errno':40}
  try:
   fd=os.open('alias',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dfd);os.close(fd);raise AssertionError('nofollow open admitted')
  except OSError as e:assert e.errno==rust['errno']
  missing,_,_=actual('missing-name',2,dfd,b'absent');assert missing=={'errno':2}
  # Actual bridge ABI refusals, no scripted syscall or fake anchor state.
  for key in anchors:
   for label,mode,name,cap,anchor,want in [('short-output',2,b'target',223,None,SMALL),('invalid-mode',3,b'target',224,None,INVALID),('fd-nonempty-path',0,b'target',224,None,INVALID),('uninitialized-anchor',2,b'target',224,(ctypes.c_uint64*4)(),INVALID)]:
    assert bridge_call(key,mode,dfd,name,cap,anchor)==(want,b'');bridge_controls.append({'backend':key,'label':label,'status':want})
 finally:os.close(dfd)
 assert cases[0]['status']==32 and all(x['status']==INODE for x in cases[1:7]) and all(x['status']==CHANGED for x in cases[7:9]) and all(x['status']==NAMED_CHANGED for x in cases[9:])
 # Typed projection preflight atomic controls on an actual success frame.
 assert good is not None
 for n in range(72):controls.append((good,n,SMALL,'short-output'))
 for n in range(224):controls.append((good[:n],72,INVALID,'short-input'))
 controls.append((good+b'\0',72,INVALID,'extra-input'))
 for off,val in [(0,0),(8,1),(16,1),(24,2),(80,1<<63),(200,1),(208,1),(216,1)]:
  x=bytearray(good);struct.pack_into('<Q',x,off,val);controls.append((bytes(x),72,INVALID,'field-'+str(off)))
 x=bytearray(good);struct.pack_into('<Q',x,24,0);struct.pack_into('<Q',x,176,1);controls.append((bytes(x),72,INVALID,'fallback-reserved'))
 for f,cap,want,label in controls:
  for key in anchors:assert machines['projection'][key].call(f,cap,7,0)==(want,b''),label
 assert auth.derive(r,h,(here/'stamp_projection.pseudo').read_bytes())==(project,proof)
 raw={'schema':'hepta.runtime.private-native-statx-inventory-descriptor-join.v1','runtime':auth.RUNTIME,'core':auth.CORE,'compiler':{'exact_prior_core':'804e19ddb20f96d9b4bcc5eac35ea0e561ba8701','actual_fixedpoint':pin(compiler.read_bytes()),'current_compiler_input_and_tool_source_same':True},'bridge':pin(bridge.read_bytes()),'bridge_sources':{str(q.relative_to(r)):pin(q.read_bytes()) for q in bridge_src},'images':images,'original_reference':pin((ref/'RECEIPT.json').read_bytes()),'physical_observations':raw_observations,'physical_descriptor_cases':cases,'bridge_abi_controls':bridge_controls,'projection_abi_controls_each':len(controls),'legacy_nofollow_refusal_errno':40,'actual_variants':actual_modes,'scope':'actual non-scripted original native metadata carrier, same live private physical descriptor/named nofollow and original Rust stamp; bounded native projection and #592 fence joined; original directory/membership/lease/ordinary owner still unqualified','production_activated':False,'public_registration':False}
 (out/'RAW_PRIVATE_REPORT.json').write_text(json.dumps(raw,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'physical_metadata_observations_each':len(raw_observations),'physical_descriptor_cases_each':len(cases),'projection_controls_each':len(controls),'bridge_controls_total':len(bridge_controls),'actual_variants':actual_modes,'nofollows_original_errno':40}))
if __name__=='__main__':main()
