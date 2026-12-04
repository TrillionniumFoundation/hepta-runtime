#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise the native role-bank transfer, seals, capture identity, and original OWN03 reuse."""
from pathlib import Path
import argparse,array,fcntl,hashlib,json,os,shutil,socket,stat,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from tests.hia_native.process_controller_native import NAMES,Controller,canonical,observed_policy,host_config
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
def read_fd(fd):
 size=os.fstat(fd).st_size;parts=[];at=0
 while at<size:
  raw=os.pread(fd,min(65536,size-at),at);assert raw;parts.append(raw);at+=len(raw)
 return b"".join(parts)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ["image","controller","controller-build","prior","parameters","policy-oracle","output"]:p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False,mode=0o700);started=time.monotonic();rows=[];held=[]
 manifest_raw=(a.controller/"hia-controller.json").read_bytes();manifest=json.loads(manifest_raw)
 private=a.output/"controller";private.mkdir(mode=0o700)
 for name in ["hia-controller.json",*manifest["files"]]:
  source=a.controller/name;assert source.is_file();destination=private/name;destination.parent.mkdir(parents=True,exist_ok=True)
  destination.write_bytes(source.read_bytes());destination.chmod(0o500 if name!="hia-controller.json" else 0o400)
 original={name:(private/name).read_bytes()for name in manifest["files"]}
 actor_receipt=json.loads((a.controller_build/"build.receipt.json").read_bytes());actor=Path(actor_receipt["executable"]);actor_raw=actor.read_bytes();assert SHA(actor_raw)==actor_receipt["executable_pin"]["sha256"]
 expected=[actor_raw]+[Path(name).read_bytes()if name.startswith("/")else original[name]for name in NAMES];assert len(expected)==13
 report=dict(schema="hepta.runtime.process-role-bank.actual.v1",status="RUNNING",runtime_python_required=False,runtime_rust_required=False,public_process_business=False,new_remote_launches=0)
 def capture(label,path=None,pin=None,refuse=False):
  before=set(os.listdir("/proc/self/fd"));left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET);left.settimeout(90);fds=[];start=time.monotonic()
  child=subprocess.Popen([str(a.image),str(path or private/"hia-controller.json"),pin or SHA(manifest_raw)],stdin=subprocess.DEVNULL,stdout=right,stderr=subprocess.PIPE,env={**os.environ,"PATH":""},cwd=a.output,close_fds=True)
  right.close()
  try:
   data,ancillary,flags,address=left.recvmsg(897,socket.CMSG_SPACE(13*4),socket.MSG_CMSG_CLOEXEC)
   for level,kind,raw in ancillary:
    assert level==socket.SOL_SOCKET and kind==socket.SCM_RIGHTS
    values=array.array("i");values.frombytes(raw[:len(raw)//4*4]);fds.extend(values)
   _,err=child.communicate(timeout=90)
  except BaseException:
   if child.poll()is None:child.kill()
   child.communicate();raise
  finally:left.close()
  row=dict(name=label,pid=child.pid,returncode=child.returncode,seconds=time.monotonic()-start,reply_bytes=len(data),reply_sha256=SHA(data),ancillary_flags=flags,descriptors=len(fds),stderr_sha256=SHA(err),child_reaped=child.poll()is not None)
  (a.output/(str(len(rows))+"-"+label+".wire")).write_bytes(data)
  if refuse:
   for fd in fds:os.close(fd)
   assert child.returncode==65 and not data and not fds and not err,(row,err)
   assert set(os.listdir("/proc/self/fd"))==before,("fd leak",label)
  else:
   try:
    assert child.returncode==0 and not err and flags&~socket.MSG_CMSG_CLOEXEC==0 and len(data)==896 and len(fds)==13,(row,err)
    assert data[:32]==b"HPRBANK1"+struct.pack("<QQQ",1,13,64)
    assert data[32:64].hex()==manifest["files"]["HIA_AGENT_NATIVE_TOOL_CATALOG.json"]
    descriptors=[]
    for index,(fd,wanted)in enumerate(zip(fds,expected,strict=True)):
     at=64+index*64;ordinal,placeholder,size=struct.unpack_from("<QQQ",data,at)
     assert ordinal==index and placeholder==0 and size==len(wanted)and data[at+24:at+56]==hashlib.sha256(wanted).digest()and data[at+56:at+64]==bytes(8)
     st=os.fstat(fd);seals=fcntl.fcntl(fd,fcntl.F_GET_SEALS);fdflags=fcntl.fcntl(fd,fcntl.F_GETFD);offset=os.lseek(fd,0,os.SEEK_CUR)
     # The unchanged original capture uses memfd_create(..., 3), writes,
     # rewinds, and sets all four immutable seals; it never calls chmod.
     # Linux therefore retains its original 0777 memfd mode.
     assert stat.S_ISREG(st.st_mode)and st.st_mode&0o777==0o777 and seals==15 and fdflags&fcntl.FD_CLOEXEC and st.st_size==len(wanted),(index,oct(st.st_mode),seals,fdflags,st.st_size,len(wanted))
     assert read_fd(fd)==wanted and os.lseek(fd,0,os.SEEK_CUR)==offset
     descriptors.append(dict(ordinal=index,bytes=st.st_size,sha256=SHA(wanted),device=st.st_dev,inode=st.st_ino,seals=seals,fd_flags=fdflags,physical_mode=oct(st.st_mode&0o777)))
    row["roles"]=descriptors
   except BaseException:
    for fd in fds:os.close(fd)
    raise
  rows.append(row);print(json.dumps({k:v for k,v in row.items()if k!="roles"}),flush=True);return data,fds
 try:
  data,held=capture("complete-original-role-capture")
  # Change every private path after admission. The only execution inputs below
  # are the already captured descriptors; no source path is reopened.
  for name in manifest["files"]:
   path=private/name;path.chmod(0o600);path.write_bytes(b"post-capture replacement");path.chmod(0o500)
  for fd,raw in zip(held,expected,strict=True):assert read_fd(fd)==raw
  params=json.loads(a.parameters.read_bytes());prior=json.loads((a.prior/"report.json").read_bytes());prior_cfg=json.loads((a.prior/"runtime-config.json").read_bytes())
  # Retain the complete already-qualified OWN03 observer fixture. Its f398
  # configuration oracle has its own fixed full catalog, independently of the
  # captured F3 controller's catalog. Preserve the actual original host exactly.
  cfg=host_config(a.controller,Path(prior_cfg["hosts"]["configured"]["remote_state_dir"]),prior_cfg["hosts"]["configured"]["ssh_target"])
  cfg["hosts"]["configured"]=prior_cfg["hosts"]["configured"]
  observed,host=observed_policy(a.policy_oracle,params,cfg);assert observed["result"]=={"Ok":None}
  (a.output/"complete-original-policy.json").write_bytes(canonical({"config":cfg,"params":params,"observed":observed}))
  report["full_original_policy_fixture_sha256"]=SHA((a.output/"complete-original-policy.json").read_bytes())
  client=Controller(actor,a.controller,a.output/"client")
  try:
   for fd in client.fds[4:]:os.close(fd)
   client.fds=client.fds[:4]+held
   client.roles=[struct.pack("<QQQ32sQ",i,held[i],len(expected[i]),hashlib.sha256(expected[i]).digest(),0)for i in range(1,13)]
   job=prior["native"]["response"]["job"];jobs=client.state/"jobs";jobs.mkdir(mode=0o700)
   old_record=a.prior/"native/controller-state/jobs"/(job["id"]+".json");record=old_record.read_bytes();assert json.loads(record)==job
   dest=jobs/old_record.name;dest.write_bytes(record);dest.chmod(0o600)
   parts=[canonical(params),canonical(host),b"{}",b"{}",canonical("process_start"),str(client.state).encode(),client.catalog.encode()]
   business=struct.pack("<8s8Q",b"HPRJB001",*map(len,parts),1)+b"".join(parts)
   wire=struct.pack("<8s7Q",b"HIAMBI01",len(business),os.getpid(),(1<<64)-1,12,0,0,14)+b"".join(client.roles)+struct.pack("<8s3Q",b"HIAOWN03",*client.locks,client.cache)+business
   (a.output/"retained-OWN03-reuse.input").write_bytes(wire)
   inherited=[fd for fd in client.fds if fd!=client.directory]
   result=subprocess.run(["/proc/self/fd/"+str(held[0])],input=wire,pass_fds=inherited,env={**os.environ,"PATH":""},cwd=client.area,capture_output=True,timeout=90)
   (a.output/"retained-OWN03-reuse.stdout").write_bytes(result.stdout);(a.output/"retained-OWN03-reuse.stderr").write_bytes(result.stderr)
   assert result.returncode==0 and not result.stderr and result.stdout[:8]==b"HPRBR001",(result.returncode,result.stdout[:200],result.stderr)
   kind,size,reserved=struct.unpack_from("<QQQ",result.stdout,8);assert kind==reserved==0 and size==len(result.stdout)-32
   value=json.loads(result.stdout[32:]);assert value["job"]==job and value["reused"]is True and value["retried_launch"]is False and value["launch"]is None
   assert value["status"]["state"]=="succeeded"and value["status"]["terminal_publication_confirmed"]is True and value["status"]["exit_code"]==0,value
   assert dest.read_bytes()==record and len(list(jobs.glob("*.json")))==1
   for name in ("controller.owner.lock","controller.lock"):
    fd=os.open(client.state/name,os.O_RDWR|os.O_CLOEXEC)
    try:
     try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
     except BlockingIOError:pass
     else:raise AssertionError("parent lock released")
    finally:os.close(fd)
   rows.append(dict(name="all-private-paths-replaced-captured-native-OWN03-reuse",status="PASS",same_original_job_id=job["id"],response=value,stdout_sha256=SHA(result.stdout),actual_directory_not_inherited=True,new_remote_launches=0,parent_locks_retained=True))
  finally:client.close();held=[]
  for name,raw in original.items():
   path=private/name;path.chmod(0o600);path.write_bytes(raw);path.chmod(0o500)
  capture("wrong-manifest-pin",pin="0"*64,refuse=True)
  wrong=private/"wrong-name.json";wrong.write_bytes(manifest_raw);wrong.chmod(0o400);capture("wrong-manifest-basename",path=wrong,refuse=True)
  for index,name in enumerate(manifest["files"]):
   path=private/name;raw=original[name];bad=bytearray(raw);bad[len(bad)//2]^=1
   path.chmod(0o600);path.write_bytes(bad);path.chmod(0o500)
   try:capture("role-"+str(index)+"-digest-refusal",refuse=True)
   finally:path.chmod(0o600);path.write_bytes(raw);path.chmod(0o500)
  path=private/"hia-controller.json";path.chmod(0o420)
  try:capture("group-writable-manifest",refuse=True)
  finally:path.chmod(0o400)
  again,descriptors=capture("complete-capture-after-all-refusals")
  for fd in descriptors:os.close(fd)
  assert data==again
  report.update(status="PASS",cases=rows,case_count=len(rows),complete_original_role_count=19,captured_descriptors=13,all_original_role_hash_refusals=len(manifest["files"]),post_capture_path_replacement_custody=True,original_same_job_reuse=True,elapsed_seconds=time.monotonic()-started,source_loader_sha256=SHA(a.image.read_bytes()),controller_manifest_sha256=SHA(manifest_raw),controller_source_receipt_sha256=SHA((a.controller_build/"build.receipt.json").read_bytes()))
 except BaseException as exc:
  report.update(status="FAILED",cases=rows,error=repr(exc),traceback=traceback.format_exc(),elapsed_seconds=time.monotonic()-started);raise
 finally:
  for fd in held:os.close(fd)
  (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
 print(json.dumps({k:v for k,v in report.items()if k!="cases"}),flush=True)
if __name__=="__main__":main()
