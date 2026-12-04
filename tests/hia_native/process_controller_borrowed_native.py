#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify HIAOWN03 against actual complete predecessor and same-ID remote observation."""
from pathlib import Path
import argparse,fcntl,hashlib,json,os,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from tests.hia_native.process_controller_native import Controller,canonical,observed_policy,host_config
SHA=lambda b:hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["image","previous-image","controller","prior","parameters","policy-oracle","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(mode=0o700,parents=True,exist_ok=False);start=time.monotonic();rows=[]
 prior=json.loads((a.prior/"report.json").read_bytes());params=json.loads(a.parameters.read_bytes())
 prior_cfg=json.loads((a.prior/"runtime-config.json").read_bytes())
 cfg=host_config(a.controller,Path(prior_cfg["hosts"]["configured"]["remote_state_dir"]),prior_cfg["hosts"]["configured"]["ssh_target"])
 cfg["hosts"]["configured"]=prior_cfg["hosts"]["configured"]
 want,host=observed_policy(a.policy_oracle,params,cfg);assert want["result"]=={"Ok":None}
 job=prior["native"]["response"]["job"];client=Controller(a.image,a.controller,a.output/"client")
 jobs=client.state/"jobs";jobs.mkdir(mode=0o700);source=a.prior/"native/controller-state/jobs"/(job["id"]+".json")
 raw_record=source.read_bytes();assert json.loads(raw_record)==job
 target=jobs/source.name;target.write_bytes(raw_record);target.chmod(0o600)
 def snapshot():
  return {q.relative_to(client.state).as_posix():(q.stat().st_mode&0o777,SHA(q.read_bytes()))for q in client.state.rglob("*")if q.is_file()}
 def lock_held():
  for name in ("controller.owner.lock","controller.lock"):
   fd=os.open(client.state/name,os.O_RDWR|os.O_CLOEXEC)
   try:
    try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:pass
    else:raise AssertionError("original parent lock was released")
   finally:os.close(fd)
 def invoke(label,*,borrow=True,image=None,mutate=None,refuse=False):
  parts=[canonical(params),canonical(host),b"{}",b"{}",canonical("process_start"),str(client.state).encode(),client.catalog.encode()]
  business=struct.pack("<8s8Q",b"HPRJB001",*map(len,parts),1)+b"".join(parts)
  wire=struct.pack("<8s7Q",b"HIAMBI01",len(business),os.getpid(),(1<<64)-1,12,0,0,14 if borrow else 6)+b"".join(client.roles)
  wire+=(struct.pack("<8s3Q",b"HIAOWN03",*client.locks,client.cache)if borrow else struct.pack("<8s4Q",b"HIAOWN02",client.directory,*client.locks,client.cache))+business
  if mutate:wire=mutate(bytearray(wire))
  wire=bytes(wire);before=snapshot();flags={fd:fcntl.fcntl(fd,fcntl.F_GETFD)for fd in client.fds};stamps={fd:(os.fstat(fd).st_dev,os.fstat(fd).st_ino)for fd in client.locks}
  request=a.output/(str(len(rows))+"-"+label);request.with_suffix(".input").write_bytes(wire);t=time.monotonic()
  inherited=[fd for fd in client.fds if not borrow or fd!=client.directory]
  run=subprocess.run([str(image or a.image)],input=wire,pass_fds=inherited,env={**os.environ,"PATH":""},cwd=client.area,capture_output=True,timeout=90)
  request.with_suffix(".stdout").write_bytes(run.stdout);request.with_suffix(".stderr").write_bytes(run.stderr)
  assert flags=={fd:fcntl.fcntl(fd,fcntl.F_GETFD)for fd in client.fds},"parent descriptor flags changed"
  assert stamps=={fd:(os.fstat(fd).st_dev,os.fstat(fd).st_ino)for fd in client.locks}
  row=dict(name=label,returncode=run.returncode,seconds=time.monotonic()-t,stdout_sha256=SHA(run.stdout),stderr_sha256=SHA(run.stderr),borrowed_directory=borrow,directory_not_inherited=borrow,request_sha256=SHA(wire))
  if refuse:
   assert run.returncode==65 and not run.stdout and not run.stderr,(label,row,run.stdout,run.stderr)
   assert before==snapshot(),(label,"filesystem changed on refused custody")
  else:
   assert run.returncode==0 and not run.stderr and run.stdout[:8]==b"HPRBR001",(label,row,run.stdout[:200],run.stderr)
   kind,size,reserved=struct.unpack_from("<3Q",run.stdout,8);assert kind==reserved==0 and len(run.stdout)==32+size
   value=json.loads(run.stdout[32:]);assert value["job"]==job and value["reused"] is True and value["retried_launch"] is False and value["launch"] is None
   assert value["status"]["state"]=="succeeded" and value["status"]["terminal_publication_confirmed"] is True and value["status"]["exit_code"]==0,value
   row["response"]=value
  assert target.read_bytes()==raw_record and len(list(jobs.glob("*.json")))==1
  rows.append(row);print(json.dumps({k:v for k,v in row.items()if k!="response"}),flush=True)
  return row
 report=dict(schema="hepta.runtime.process-controller.borrowed-initialization.v1",status="RUNNING",effects_replayed=False,same_original_job_id=job["id"])
 try:
  old=invoke("whole-predecessor-OWN02",borrow=False,image=a.previous_image);lock_held()
  retained=invoke("current-retained-OWN02",borrow=False);lock_held()
  current=invoke("new-OWN03-no-directory");lock_held()
  assert old["response"]==retained["response"]==current["response"],"complete retained/current response differs"
  def word(at,value):
   def change(b):struct.pack_into("<Q",b,at,value);return b
   return change
  def bytes_at(at,value):
   def change(b):b[at:at+len(value)]=value;return b
   return change
  for label,mutation in [
   ("wrong-magic",bytes_at(832,b"HIAOWN02")),
   ("old-flags-new-frame",word(56,6)),
   ("borrow-without-cache-flag",word(56,10)),
   ("unknown-high-flag",word(56,30)),
   ("duplicate-lock",word(848,client.locks[0])),
   ("cache-alias-lock",word(856,client.locks[0])),
   ("invalid-owner-fd",word(840,2147483647)),
   ("swapped-locks",bytes_at(840,struct.pack("<2Q",client.locks[1],client.locks[0])))]:
   invoke(label,mutate=mutation,refuse=True);lock_held()
  unsealed=client.keep(os.memfd_create("process-borrow-unsealed",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING));os.ftruncate(unsealed,8388608);os.fchmod(unsealed,0o600)
  invoke("unsealed-replay",mutate=word(856,unsealed),refuse=True);lock_held()
  for name in ("controller.owner.lock","controller.lock"):
   path=client.state/name;held=client.state/(name+".held");path.rename(held);replacement=os.open(path,os.O_CREAT|os.O_EXCL|os.O_RDWR|os.O_CLOEXEC,0o600);os.close(replacement)
   try:invoke("replacement-"+name,refuse=True)
   finally:path.unlink();held.rename(path)
   lock_held()
  original_state=client.state;renamed=client.area/"held-state";original_state.rename(renamed);original_state.mkdir(mode=0o700)
  for name in ("controller.owner.lock","controller.lock"):
   fd=os.open(original_state/name,os.O_CREAT|os.O_EXCL|os.O_RDWR|os.O_CLOEXEC,0o600);os.close(fd)
  # The held real record remains at renamed; this domain only inspects refusal.
  before=snapshot();parts=[canonical(params),canonical(host),b"{}",b"{}",canonical("process_start"),str(original_state).encode(),client.catalog.encode()]
  business=struct.pack("<8s8Q",b"HPRJB001",*map(len,parts),1)+b"".join(parts)
  wire=struct.pack("<8s7Q",b"HIAMBI01",len(business),os.getpid(),(1<<64)-1,12,0,0,14)+b"".join(client.roles)+struct.pack("<8s3Q",b"HIAOWN03",*client.locks,client.cache)+business
  try:
   run=subprocess.run([str(a.image)],input=wire,pass_fds=[f for f in client.fds if f!=client.directory],env={**os.environ,"PATH":""},capture_output=True,timeout=30)
   assert run.returncode==65 and not run.stdout and not run.stderr and before==snapshot()
   assert sorted(q.name for q in original_state.iterdir())==["controller.lock","controller.owner.lock"]
   rows.append(dict(name="replaced-state-directory",status="PASS",returncode=run.returncode,replacement_untouched=True))
  finally:
   for q in original_state.iterdir():q.unlink()
   original_state.rmdir();renamed.rename(original_state)
  lock_held();again=invoke("after-all-refusals");assert again["response"]==old["response"];lock_held()
  report.update(status="PASS",cases=len(rows),controls=rows,whole_old_and_new_responses_equal=True,original_pair_held_across_every_child=True,
   replaced_path_refused_before_registry_effect=True,original_OWN02_complete_branch_retained=True,normal_role_images=client.images,
   current_image=dict(bytes=a.image.stat().st_size,sha256=SHA(a.image.read_bytes())),previous_image=dict(bytes=a.previous_image.stat().st_size,sha256=SHA(a.previous_image.read_bytes())),
   actual_new_directory_custody=True,public_process_gateway=False,elapsed_seconds=time.monotonic()-start)
 except BaseException as error:
  report.update(status="FAIL",exception=repr(error),traceback=traceback.format_exc(),controls=rows);raise
 finally:
  client.close()
  (a.output/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
 print(json.dumps({k:v for k,v in report.items()if k not in ["controls","normal_role_images"]}),flush=True)
if __name__=="__main__":main()
