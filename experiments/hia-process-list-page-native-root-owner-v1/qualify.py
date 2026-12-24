#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual native HIA root owner with real disposable openat/fstat/close effects."""
import argparse,ctypes,hashlib,json,os,struct,subprocess,sys,types
from pathlib import Path
CALL=0xfffffff0;INVALID=0xffffffff;SMALL=0xfffffffe;WORK_SMALL=0xfffffffc;NONE=(1<<64)-1;AT_FDCWD=(1<<64)-100
FLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
assert FLAGS==722944
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def mod(p,n):
 m=types.ModuleType(n);m.__file__=str(p);exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True),m.__dict__);return m
def frame(path):return b'PJRPQ001'+struct.pack('<3Q',1,len(path),0)+path
class Session:
 def __init__(self,machine,path):
  self.m=machine;self.path=path;self.raw=frame(path)
  self.i=ctypes.create_string_buffer(b'I'*16+self.raw+b'J'*16);self.i0=self.i.raw
  self.o=ctypes.create_string_buffer(b'O'*16+b'\xa5'*64+b'P'*16)
  self.w=ctypes.create_string_buffer(b'W'*16+bytes(128)+b'Z'*16)
  self.effects=[];self.live=set();self.seq=0
 def step(self):
  ctypes.memset(ctypes.addressof(self.o)+16,0xa5,64);before_o=self.o.raw;before_w=self.w.raw
  ret=self.m.fn(ctypes.addressof(self.i)+16,len(self.raw),ctypes.addressof(self.o)+16,64,ctypes.addressof(self.w)+16,128)
  assert self.i.raw==self.i0 and self.o.raw[:16]==before_o[:16] and self.o.raw[80:]==before_o[80:]
  assert self.w.raw[:16]==before_w[:16] and self.w.raw[144:]==before_w[144:]
  if ret==INVALID:assert self.o.raw==before_o and self.w.raw==before_w;return ret,b''
  assert ret in (64,CALL)
  return ret,self.o.raw[16:80]
 def ack(self,seq,value=0,errno=0,uid=0,mode=0,euid=0):
  ctypes.memmove(ctypes.addressof(self.w)+16+64,struct.pack('<6Q',seq,value,errno,uid,mode,euid),48)
 def execute(self,hook=None):
  for _ in range(4098):
   ret,body=self.step()
   assert ret!=INVALID,'unexpected HIA owner ABI refusal'
   fields=struct.unpack('<8Q',body)
   if ret==64:
    assert body[:8]==b'PJRPR001' and fields[4]==self.seq and fields[7]==0
    status,errno,fd,uid,mode=fields[1],fields[2],fields[3],fields[5],fields[6]
    if status==0:
     assert self.live=={fd}
     actual=os.fstat(fd);assert (actual.st_uid,actual.st_mode)==(uid,mode) and errno==0
     result={'status':status,'errno':errno,'dev':actual.st_dev,'ino':actual.st_ino,'uid':uid,'mode':mode,'terminal_owned_fd_transferred':True}
     os.close(fd);self.live.remove(fd)
     try:os.fstat(fd);raise AssertionError('transferred fixture FD not retired')
     except OSError as z:assert z.errno==9
    else:
     assert not self.live and fd==NONE and uid==mode==0
     result={'status':status,'errno':errno,'terminal_owned_fd_transferred':False}
    return result
   assert body[:8]==b'PJRPE001'
   seq,kind,base,at,n,flags,reserved=fields[1:];assert seq==self.seq+1 and reserved==0
   self.seq=seq;value=errno=uid=mode=euid=0
   row={'seq':seq,'kind':kind,'base':base,'at':at,'length':n,'flags':flags}
   if kind==1:
    assert flags==FLAGS and n>0 and at>=32 and n<=len(self.raw)-at
    name=self.raw[at:at+n]
    if base==AT_FDCWD:assert seq==1 and name==b'/'
    else:assert base in self.live and name not in (b'.',b'..') and b'/' not in name and b'\0' not in name
    try:
     value=os.open(name,FLAGS) if base==AT_FDCWD else os.open(name,FLAGS,dir_fd=base)
     assert value not in self.live;self.live.add(value);st=os.fstat(value);row['opened_dev']=st.st_dev;row['opened_ino']=st.st_ino
     if hook is not None:hook(name,value)
    except OSError as err:errno=err.errno
   elif kind==2:
    assert flags==at==n==0 and base in self.live
    try:
     os.close(base);self.live.remove(base)
     try:os.fstat(base);raise AssertionError('owner close did not retire descriptor')
     except OSError as z:assert z.errno==9
    except OSError as err:errno=err.errno
   elif kind==3:
    assert flags==at==n==0 and base in self.live
    try:st=os.fstat(base);uid,mode,euid=st.st_uid,st.st_mode,os.geteuid()
    except OSError as err:errno=err.errno
   else:raise AssertionError('unexpected native effect')
   row.update(value=value,errno=errno,uid=uid,mode=mode,euid=euid);self.effects.append(row)
   self.ack(seq,value,errno,uid,mode,euid)
  raise AssertionError('bounded path effects exceeded')
 def cleanup(self):
  for fd in list(self.live):os.close(fd);self.live.remove(fd)
def main():
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for k in ('runtime','hepta','compiler-evidence','projection-sources','reference','output'):p.add_argument('--'+k,type=Path,required=True)
 x=p.parse_args();r=x.runtime.resolve();h=x.hepta.resolve();prior=x.compiler_evidence.resolve();ref=x.reference.resolve();out=x.output.resolve();out.mkdir(mode=0o700)
 here=Path(__file__).resolve().parent;auth=mod(here/'author.py','root_author');src,proof=auth.derive(r,h,(here/'root_owner.pseudo').read_bytes());assert src==(here/'root_owner.hepta').read_bytes()
 compiler=prior/'B2.image.bin';assert (prior/'B1.image.bin').read_bytes()==compiler.read_bytes() and pin(compiler.read_bytes())==json.loads((prior/'REPORT.json').read_text())['compilers']['fresh_B1_B2']
 assert not auth.git(h,'diff','--name-only','804e19ddb20f96d9b4bcc5eac35ea0e561ba8701','HEAD','--','examples/hia_bootstrap/selfhost.hepta','tools/qualify_hia_selfhost.py')
 m=mod(x.projection_sources.resolve()/'qualify.py','native');sys.path.insert(0,str(h));from tools.qualify_hia_selfhost import compile_stage
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 image,_=compile_stage(out,'root_owner',compiler,src);flat=m.Native.flat(image.read_bytes());checked=assemble_program(src);machine=emit_program_machine(checked,foreign_buffer_exports=(('f0',1<<20),));so=out/'root-owner-direct.so';rec=compile_program_machine(machine,program=checked,output=so,linker='ld');assert rec['foreign_buffer_exports']==[['f0',1<<20]]
 machines={'selfhost':flat,'direct':m.Native.direct(so)}
 oracle=ref/'reference-rust';receipt=json.loads((ref/'RECEIPT.json').read_text());assert receipt['runtime']==auth.RUNTIME and receipt['original_lock_identities'] and pin(oracle.read_bytes())==receipt['binary']
 def original(path):
  q=subprocess.check_output([str(oracle)],input=path,timeout=15).decode().strip().split('\t')
  if q[0]=='OK':d,i,u,m=map(int,q[1:]);return {'status':0,'errno':0,'dev':d,'ino':i,'uid':u,'mode':m,'terminal_owned_fd_transferred':True}
  assert q[0]=='ERR' and len(q)==3 and int(q[1])!=99;return {'status':int(q[1]),'errno':int(q[2]),'terminal_owned_fd_transferred':False}
 fixtures=out/'fixtures';fixtures.mkdir(mode=0o700)
 private=fixtures/'private';private.mkdir(mode=0o700);readonly=fixtures/'readonly';readonly.mkdir(mode=0o500)
 broad=fixtures/'broad';broad.mkdir(mode=0o755);group=fixtures/'group';group.mkdir(mode=0o750)
 parent=fixtures/'parent-public';parent.mkdir(mode=0o755);(parent/'leaf').mkdir(mode=0o700)
 unicode=fixtures/'中文😀';unicode.mkdir(mode=0o700);regular=fixtures/'regular';regular.write_bytes(b'fixture');regular.chmod(0o600)
 (fixtures/'alias').symlink_to('parent-public');(fixtures/'finalalias').symlink_to('private')
 absb=os.fsencode(fixtures);case_inputs=[('private',os.fsencode(private)),('readonly',os.fsencode(readonly)),('private-under-public-ancestor',os.fsencode(parent/'leaf')),('unicode',os.fsencode(unicode)),('repeat-leading-slash',b'//'+os.fsencode(private)[1:]),('repeat-internal-trailing',absb+b'///private///'),('public-mode',os.fsencode(broad)),('group-mode',os.fsencode(group)),('ancestor-symlink',absb+b'/alias/leaf'),('final-symlink',absb+b'/finalalias'),('regular-final',os.fsencode(regular)),('regular-ancestor',absb+b'/regular/leaf'),('missing',absb+b'/missing'),('long-component-errno',absb+b'/'+b'x'*256),('empty',b''),('relative',b'fixtures/private'),('dot',absb+b'/./private'),('dotdot',absb+b'/private/../private'),('missing-before-dot',absb+b'/missing/./leaf'),('invalid-continuation',absb+b'/\x80'),('invalid-overlong',absb+b'/\xc0\xaf'),('invalid-surrogate',absb+b'/\xed\xa0\x80'),('invalid-max',absb+b'/\xf4\x90\x80\x80'),('invalid-truncation',absb+b'/\xe2\x82'),('nul',absb+b'/private\0'),('nul-plus-dot-priority',absb+b'/\0/./private')]
 rows=[];counts={}
 for label,path in case_inputs:
  original_result=original(path)
  for backend,machine in machines.items():
   s=Session(machine,path)
   try:actual=s.execute()
   finally:s.cleanup()
   assert actual==original_result,(label,backend,actual,original_result)
   if actual['status'] in (1,2,3):assert not s.effects
   rows.append({'label':label,'backend':backend,'original':original_result,'native':actual,'effects':s.effects})
 # Actual ancestor rename after its descriptor is opened: subsequent openat must
 # resolve relative to held old inode. A fresh original path lookup sees the new
 # inode. This is not final current Directories::finish revalidation.
 rename_rows=[]
 for backend,machine in machines.items():
  d=fixtures/('rename-'+backend);d.mkdir(mode=0o700);old_parent=d/'pivot';old_parent.mkdir(mode=0o700);leaf=old_parent/'leaf';leaf.mkdir(mode=0o700)
  expected=original(os.fsencode(leaf));fired=[]
  def hook(name,fd):
   if name==b'pivot' and not fired:
    old_parent.rename(d/'previous');old_parent.mkdir(mode=0o700);(old_parent/'leaf').mkdir(mode=0o700);fired.append(True)
  s=Session(machine,os.fsencode(leaf))
  try:actual=s.execute(hook)
  finally:s.cleanup()
  fresh=original(os.fsencode(leaf));assert fired and actual==expected and fresh['ino']!=expected['ino']
  rename_rows.append({'backend':backend,'old_identity':expected,'actual_held_descriptor':actual,'fresh_path_new_identity':fresh,'effects':s.effects,'directory_finish_still_required':True})
 controls=[];good=frame(os.fsencode(private))
 for n in range(64):controls.append((good,n,128,SMALL))
 for n in range(32):controls.append((good[:n],64,128,INVALID))
 for n in (0,1,64,127):controls.append((good,64,n,WORK_SMALL))
 for off,val in ((0,0),(8,2),(16,1<<63),(24,1)):
  b=bytearray(good);struct.pack_into('<Q',b,off,val);controls.append((bytes(b),64,128,INVALID))
 controls.append((frame(absb+b'/'+b'x'*4096),64,128,INVALID))
 for raw,o,w,ret in controls:
  for machine in machines.values():assert machine.call(raw,o,w,0)==(ret,b'')
 # Real valid initial effect, deliberately malformed ack sequence; no fabricated
 # kernel result. The private carrier retires its actual opened FD on ABI refusal.
 ack_rows=[]
 for backend,machine in machines.items():
  q=Session(machine,os.fsencode(private));ret,body=q.step();assert ret==CALL and body[:8]==b'PJRPE001'
  fd=os.open(b'/',FLAGS);q.live.add(fd)
  try:q.ack(2,fd,0);assert q.step()==(INVALID,b'')
  finally:q.cleanup()
  ack_rows.append({'backend':backend,'actual_root_fd_opened_then_malformed_ack_refused':True,'private_carrier_cleanup':True})
 assert auth.derive(r,h,(here/'root_owner.pseudo').read_bytes())==(src,proof)
 counts={'actual_path_cases_each':len(case_inputs),'actual_held_ancestor_rename_each':1,'abi_controls_each':len(controls),'actual_malformed_ack_each':1}
 for backend in machines:
  selected=[v for v in [*rows,*rename_rows] if v['backend']==backend]
  counts[backend+'_real_effects']=sum(len(v['effects']) for v in selected);counts[backend+'_opens']=sum(sum(e['kind']==1 and e['errno']==0 for e in v['effects']) for v in selected);counts[backend+'_closes']=sum(sum(e['kind']==2 and e['errno']==0 for e in v['effects']) for v in selected);counts[backend+'_final_stats']=sum(sum(e['kind']==3 for e in v['effects']) for v in selected)
 report={'schema':'hepta.runtime.private-native-inventory-root-descriptor-owner.v1','runtime':auth.RUNTIME,'core':auth.CORE,'compiler':pin(compiler.read_bytes()),'source':proof['source'],'selfhost':pin(image.read_bytes()),'direct':pin(so.read_bytes()),'original_reference':pin((ref/'RECEIPT.json').read_bytes()),'counts':counts,'paths':rows,'held_rename':rename_rows,'malformed_ack':ack_rows,'scope':'actual native HIA state owner, real private mechanical kernel bridge; finite 4096 path bytes; caller owns transferred fd on successful private mode; final original directory revalidation and namespace/capture/lease authority remain open','production_activated':False,'public_registration':False}
 (out/'RAW_PRIVATE_REPORT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(counts,sort_keys=True))
if __name__=='__main__':main()
