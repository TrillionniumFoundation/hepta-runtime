#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual copy-only v2 native hub; no ordinary request or process launch."""
from __future__ import annotations
import argparse,ctypes,fcntl,hashlib,json,os,re,shutil,stat,struct,subprocess,sys,types
from pathlib import Path
def mod(p,n):
 m=types.ModuleType(n);m.__file__=str(p);exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True),m.__dict__);return m
def main():
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for n in ('runtime','core','wrong-core','package-copy','profile','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();r=x.runtime.resolve();h=x.core.resolve();wrong=x.wrong_core.resolve();folder=x.package_copy.absolute();profile=x.profile.resolve();out=x.output.absolute()
 here=Path(__file__).resolve().parent;e=mod(here/'extent.py','service_extent');e.require(not out.exists(),'private qualification output absent')
 # Original old owner admission remains unchanged. Invoke its real fixed extent
 # helper and exact predicate on the actual selected service artifact, before
 # any new link/copy fixture exists.
 sys.path.insert(0,str(r/'hia/scripts'));v1=mod(r/'hia/scripts/public_hia_service_build.py','original_v1_extent')
 source_profile,selected=e.selected_profile(profile);expected={**e.FILES,selected['readmission_file']:selected['readmission_pin']};raw=e.capture_package(folder,expected)
 service=raw['hia-mcp-service'];assert v1.embedded_service_copy_extent(r/'hia')==e.OLD_EXTENT
 try:
  v1.require(len(service)==v1.embedded_service_copy_extent(r/'hia'),'fresh embedded HIA service image length differs from original fixed-copy extent')
 except ValueError as z:old_refusal=str(z)
 else:raise AssertionError('v1 actual oversized artifact admitted')
 assert not out.exists()
 # Actual new explicit preparation (non-default path).
 derived,descriptor,artifact=e.prepare(r,h,folder,profile,out)
 assert descriptor['old_copy_bytes']==e.OLD_EXTENT and descriptor['copy_bytes']==len(service) and descriptor['copy_bytes']-descriptor['old_copy_bytes']==1580861
 # Negative input variants operate only on disposable *copies*, never original
 # admitted package or its copied positive fixture. Each must refuse before
 # output directory or assembly/link/launch.
 controls=[]
 temp=out/'negative_inputs';temp.mkdir(mode=0o700)
 def control(label,change=None,core=h):
  d=temp/label;d.mkdir(mode=0o700)
  for name,data in raw.items():
   q=d/name;q.write_bytes(data);q.chmod(0o600)
  extra=None
  if change is not None:extra=change(d)
  target=out/('REFUSED-'+label)
  try:
   e.prepare(r,core,d,profile,target)
  except (ValueError,OSError,KeyError) as err:
   assert not target.exists();controls.append({'label':label,'refused':True,'error':str(err).split(': /')[0]})
  else:raise AssertionError('negative unexpectedly admitted '+label)
  finally:
   shutil.rmtree(d)
   if isinstance(extra,Path):extra.unlink()
 def flip(d,name):
  q=d/name
  with q.open('r+b') as f:
   f.seek(-1,os.SEEK_END);v=f.read(1);f.seek(-1,os.SEEK_END);f.write(bytes([v[0]^1]))
 def symlink(d):
  q=d/'hia-mcp-service';q.unlink();q.symlink_to(folder/'hia-mcp-service')
 def hardlink(d):
  q=d/'hia-mcp-service';extra=temp/'test-extra-link';os.link(q,extra);return extra
 control('wrong-length',lambda d:os.truncate(d/'hia-mcp-service',e.FILES['hia-mcp-service']['bytes']-1))
 control('same-length-wrong-image',lambda d:flip(d,'hia-mcp-service'))
 control('wrong-mode',lambda d:(d/'hia-mcp-service').chmod(0o644))
 control('symlink',symlink);control('hardlink',hardlink)
 for name in ('package.json','inputs.json','lineage.json','package-source-map.json',selected['readmission_file']):
  control('wrong-'+name.replace('.','-'),lambda d,name=name:flip(d,name))
 control('extra-member',lambda d:(d/'extra').write_bytes(b'extra'))
 control('wrong-core',core=wrong)
 wrong_profile=temp/'wrong-profile.json';wrong_profile.write_bytes(source_profile+b' ')
 denied=out/'REFUSED-wrong-profile'
 try:e.prepare(r,h,folder,wrong_profile,denied)
 except ValueError as err:
  assert not denied.exists();controls.append({'label':'wrong-profile','refused':True,'error':str(err)})
 else:raise AssertionError('changed explicit selection admitted')
 wrong_profile.unlink()
 for label,variant in (('root-symlink',temp/'root-link'),('root-wrong-mode',temp/'root-mode')):
  if label=='root-symlink':variant.symlink_to(folder,target_is_directory=True)
  else:
   variant.mkdir(mode=0o700)
   for name,data in raw.items():
    q=variant/name;q.write_bytes(data);q.chmod(0o600)
   variant.chmod(0o755)
  denied=out/('REFUSED-'+label)
  try:e.prepare(r,h,variant,profile,denied)
  except (ValueError,OSError) as err:
   assert not denied.exists();controls.append({'label':label,'refused':True,'error':str(err)})
  else:raise AssertionError('wrong package root admitted')
  if variant.is_symlink():variant.unlink()
  else:shutil.rmtree(variant)
 temp.rmdir()
 # Bind actual admitted read-only image bytes through original rel32 marker in
 # an explicit *fixture link*. This is not the actual outer public packer.
 startup=e.source(r,'hia/authoring/public_hia_worker_v1/startup_snapshot.S');task=e.source(r,'hia/scripts/runtime_mcp_task_storage.S')
 constants=b'\n'.join(re.findall(rb'(?m)^\.equ '+k+rb',[0-9]+$',startup)[0] for k in (b'CG_HIA_LOCK_COUNT',b'CG_HIA_OWNER_FD',b'CG_HIA_LEGACY_FD'))+b'\n'+re.findall(rb'(?m)^\.equ PN_TOKEN_CANCELLED,[0-9]+$',task)[0]+b'\n'
 old=b'hia_service_image_call_displacement:\n    .long 0\n'
 new=b'hia_service_image_call_displacement:\n    .long fixture_blob_start - hia_service_image_call_displacement - 4\n'
 assert derived.count(old)==1;linked=derived.replace(old,new,1);assert linked.replace(new,old,1)==derived
 path=str(artifact.resolve());assert '"' not in path and '\n' not in path
 suffix=('\n.section .rodata\n.balign 16\n.hidden fixture_blob_start\nfixture_blob_start:\n.incbin "'+path+'"\n.hidden fixture_blob_end\nfixture_blob_end:\n.section .text\n.global fixture_blob_address\nfixture_blob_address:\n lea rax,[rip+fixture_blob_start]\n ret\n.global fixture_blob_limit\nfixture_blob_limit:\n lea rax,[rip+fixture_blob_end]\n ret\n.section .note.GNU-stack,"",@progbits\n').encode()
 source=constants+linked+suffix;assembly=out/'copy_only_fixture.S';assembly.write_bytes(source)
 image=out/'copy_only_fixture.so'
 subprocess.run(['cc','-shared','-nostdlib','-Wl,-Bsymbolic','-Wl,-z,noexecstack','-o',str(image),str(assembly)],check=True)
 assert e.pin(artifact.read_bytes())==e.FILES['hia-mcp-service'] and image.read_bytes().count(service)==1
 lib=ctypes.CDLL(str(image))
 def bind(name,args,ret):
  f=getattr(lib,name);f.argtypes=args;f.restype=ret;return f
 start=bind('fixture_blob_address',[],ctypes.c_void_p)();end=bind('fixture_blob_limit',[],ctypes.c_void_p)()
 disp=ctypes.c_int32.in_dll(lib,'hia_service_image_call_displacement');disp_addr=ctypes.addressof(disp)
 assert disp_addr+4+disp.value==start and end-start==len(service) and e.pin(ctypes.string_at(start,end-start))==e.FILES['hia-mcp-service']
 def read_only_mapping(address):
  for line in Path('/proc/self/maps').read_text().splitlines():
   lo,hi=(int(v,16) for v in line.split()[0].split('-'))
   if lo<=address<hi:
    mode=line.split()[1];assert 'r' in mode and 'w' not in mode and 'x' not in mode;return mode
  raise AssertionError('private blob mapping absent')
 assert read_only_mapping(start)==read_only_mapping(end-1)
 create=bind('runtime_hia_hub_create',[ctypes.c_void_p,ctypes.c_void_p],ctypes.c_void_p);shutdown=bind('runtime_hia_hub_shutdown',[ctypes.c_void_p],ctypes.c_int64)
 def state(hub):
  assert hub and hub<2**64-4095
  b=ctypes.string_at(hub,4096);q=lambda i:struct.unpack_from('<Q',b,i)[0]
  return {'active_ctx':q(8),'embedded_fd':q(96),'unconfigured':q(104),'owner_errno':q(112),'pid':q(216),'launched':q(248),'broken':q(256)}
 def children():
  try:result=os.waitid(os.P_ALL,0,os.WEXITED|os.WNOHANG|os.WNOWAIT)
  except ChildProcessError:return False
  return True
 assert not children()
 no_owner=create(None,None);v=state(no_owner);assert v['embedded_fd']==2**64-1 and v['unconfigured']==1 and v['pid']==v['launched']==0;assert shutdown(no_owner)==0
 d=out/'private_controller_copy_fixture';d.mkdir(mode=0o700)
 configuration=b'{"scope":"copy-only private fixture; never service startup"}\n';cfg=os.memfd_create('private-copy-fixture-config',os.MFD_ALLOW_SEALING|os.MFD_CLOEXEC)
 assert os.write(cfg,configuration)==len(configuration);fcntl.fcntl(cfg,getattr(fcntl,'F_ADD_SEALS',1033),15)
 cfgbuf=ctypes.create_string_buffer(configuration);manifest=d/'copy-fixture-manifest.json';manifest.write_bytes(b'{"scope":"copy-only"}\n');manifest.chmod(0o600)
 mp=ctypes.create_string_buffer(os.fsencode(manifest));mh=ctypes.create_string_buffer(hashlib.sha256(manifest.read_bytes()).hexdigest().encode()+b'\0')
 locks=[]
 try:
  for name in ('own.lock','legacy.lock'):
   fd=os.open(d/name,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC|os.O_NOFOLLOW,0o600);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);locks.append(fd)
  assert len(set([cfg,*locks]))==3 and min([cfg,*locks])>=3
  control=ctypes.create_string_buffer(4096);put=lambda off,v:struct.pack_into('<Q',control,off,v)
  for off,val in ((1160,cfg),(1168,ctypes.addressof(cfgbuf)),(1176,len(configuration)),(1256,ctypes.addressof(mp)),(1264,ctypes.addressof(mh)),(1272,1),(1296,1),(1312,locks[0]),(1328,locks[1])):put(off,val)
  ctypes.memmove(ctypes.addressof(control)+1184,hashlib.sha256(configuration).hexdigest().encode()+b'\0',65)
  wrong_locks=create(None,control);wrong_state=state(wrong_locks);assert wrong_state['unconfigured']==1 and wrong_state['embedded_fd']==2**64-1 and wrong_state['pid']==wrong_state['launched']==0;assert shutdown(wrong_locks)==0
  put(1296,2)
  hub=create(None,control);observed=state(hub);assert observed['unconfigured']==0 and observed['owner_errno']==0 and observed['pid']==observed['launched']==observed['active_ctx']==observed['broken']==0
  fd=observed['embedded_fd'];assert fd>=199
  info=os.fstat(fd);seals=fcntl.fcntl(fd,getattr(fcntl,'F_GET_SEALS',1034));actual=os.pread(fd,len(service)+1,0);assert stat.S_IMODE(info.st_mode)==0o500 and info.st_size==len(service) and seals==15 and actual==service and os.pread(fd,1,len(service))==b''
  for fun in (lambda:os.pwrite(fd,b'\0',0),lambda:os.ftruncate(fd,len(service)-1)):
   try:fun();raise AssertionError('sealed copy modified')
   except OSError as err:assert err.errno==1
  assert e.pin(os.pread(fd,len(service)+1,0))==e.FILES['hia-mcp-service'] and state(hub)['launched']==0 and not children()
  assert shutdown(hub)==0
  try:os.fstat(fd);raise AssertionError('original copy fd not retired')
  except OSError as err:assert err.errno==9
 finally:
  os.close(cfg)
  for q in locks:os.close(q)
 assert not children()
 report={'schema':'hepta.runtime.private-service-copy-extent-v2-actual-observation.v1','descriptor':e.pin((out/'EXTENT_DESCRIPTOR.json').read_bytes()),'derived_adapter':e.pin(derived),'fixture_assembly':e.pin(source),'fixture_image':e.pin(image.read_bytes()),'old_actual_extent_guard_refusal':old_refusal,'negative_prepack_controls':controls,'actual_mapped_blob':e.pin(service),'actual_memfd':{'bytes':len(actual),'sha256':e.pin(actual)['sha256'],'mode':0o500,'seals':seals,'fd_at_least_199':True,'closed':True},'unconfigured_and_incomplete_lock_gate_refused':True,'private_fixture_dummy_configuration_never_used_for_launch':True,'observed_pid':0,'observed_launched':0,'actual_service_child_executed':False,'runtime_outer_public_packer_executed':False,'ordinary_selection_changed':False,'production_activated':False}
 (out/'REPORT.json').write_bytes(e.canon(report));print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
