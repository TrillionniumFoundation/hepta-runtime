#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read real owned receipts through the normally built complete21-member HIA graph."""
from pathlib import Path
import argparse,ctypes,fcntl,hashlib,json,mmap,os,stat,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from tests.hia_native.process_controller_native import Controller,canonical
from tests.hia_native.process_record_cases import cases,base,compact
SHA=lambda b:hashlib.sha256(b).hexdigest()
PACK=lambda *x:struct.pack("<"+"Q"*len(x),*x)
WORD=lambda b,n:struct.unpack_from("<Q",b,n)[0]
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ["build","controller","oracle","oracle-proof","output"]:p.add_argument("--"+name,type=Path,required=True)
 p.add_argument("--probe-only",action="store_true")
 a=p.parse_args();a.output.mkdir(mode=0o700,parents=True,exist_ok=False);start=time.monotonic()
 build=json.loads((a.build/"build.receipt.json").read_bytes());image=Path(build["executable"]);assert SHA(image.read_bytes())==build["executable_pin"]["sha256"]
 assert build["all_members_freshly_compiled"] and len(build["members"])==22
 proof=json.loads(a.oracle_proof.read_bytes());assert proof["status"]=="PASS" and proof["whole_original_reader"] and proof["whole_public_load_record"] and SHA(a.oracle.read_bytes())==proof["executable"]["sha256"]
 client=Controller(image,a.controller,a.output/"client")
 jobs=client.state/"jobs";jobs.mkdir(mode=0o700);path=jobs/"original-job.json"
 counts={};rows=[];report=dict(status="RUNNING",schema="hepta.runtime.process-reference-physical.v1")
 bound=[Path(__file__),ROOT/"tests/hia_native/process_controller_native.py",ROOT/"tests/hia_native/process_record_cases.py",
  ROOT/"native/process_reference.hepta",ROOT/"native/process_record.hepta",ROOT/"native/process_reference_controller_composition.json",image,a.oracle,a.oracle_proof,a.build/"build.receipt.json"]
 source_pins={str(p):dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes()))for p in bound}
 def count(k):counts[k]=counts.get(k,0)+1
 def held():
  for n in ["controller.owner.lock","controller.lock"]:
   fd=os.open(client.state/n,os.O_RDWR|os.O_CLOEXEC)
   try:
    try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:pass
    else:raise AssertionError("parent lock released")
   finally:os.close(fd)
 def original(id):
  wire=canonical(dict(state_hex=os.fsencode(client.state).hex(),id=id))+b"\n"
  q=subprocess.run([str(a.oracle)],input=wire,capture_output=True,timeout=20);assert q.returncode==0 and not q.stderr,(q.returncode,q.stderr)
  return json.loads(q.stdout)
 def wire(id):
  raw=id.encode();profile=b"HPRLQ001"+PACK(len(raw))+raw
  parts=[profile,b"{}",b"{}",b"{}",canonical("process_status"),os.fsencode(client.state),client.catalog.encode()]
  business=struct.pack("<8s8Q",b"HPRJB001",*map(len,parts),3)+b"".join(parts)
  return struct.pack("<8s7Q",b"HIAMBI01",len(business),os.getpid(),(1<<64)-1,12,0,0,14)+b"".join(client.roles)+struct.pack("<8s3Q",b"HIAOWN03",*client.locks,client.cache)+business
 def native(label,id,*,refuse=False,transform=None):
  request=wire(id)
  if transform:request=transform(bytearray(request))
  index=len(rows);stem=a.output/("%04d"%index)
  stem.with_suffix(".input").write_bytes(request)
  flags={f:fcntl.fcntl(f,fcntl.F_GETFD)for f in client.fds};stamps={f:(os.fstat(f).st_dev,os.fstat(f).st_ino)for f in client.locks}
  q=subprocess.run([str(image)],input=request,pass_fds=[f for f in client.fds if f!=client.directory],env={**os.environ,"PATH":""},capture_output=True,timeout=30)
  stem.with_suffix(".stdout").write_bytes(q.stdout);stem.with_suffix(".stderr").write_bytes(q.stderr)
  assert flags=={f:fcntl.fcntl(f,fcntl.F_GETFD)for f in client.fds}
  assert stamps=={f:(os.fstat(f).st_dev,os.fstat(f).st_ino)for f in client.locks}
  row=dict(name=label,id=id,returncode=q.returncode,stdout_bytes=len(q.stdout),stdout_sha256=SHA(q.stdout),request_sha256=SHA(request));rows.append(row)
  assert not q.stderr,(label,q.stderr)
  if refuse:
   assert q.returncode==65 and not q.stdout,(label,row,q.stdout[:300]);count("custody_refusals");return row,None,None
  assert q.returncode==0 and len(q.stdout)>=32 and q.stdout[:8]==b"HPRBR001",(label,row,q.stdout[:300])
  kind,size,reserved=struct.unpack_from("<3Q",q.stdout,8);assert reserved==0 and len(q.stdout)==32+size and kind in [1,2],(label,kind,size)
  row["kind"]=kind;return row,kind,q.stdout[32:]
 def compare(label,id="original-job",raw=None,expected=None):
  if expected is None:expected=original(id)
  row,kind,payload=native(label,id)
  if expected["ok"]:
   assert kind==2 and payload[:8]==b"HPRRF001" and len(payload)>=64,(label,kind,payload[:100],expected)
   rn,hn=struct.unpack_from("<2Q",payload,8);assert len(payload)==64+rn+hn and payload[24:64]==bytes(40)
   captured=payload[64:64+rn];host=payload[64+rn:]
   assert raw is not None and captured==raw and host==expected["host"].encode(),(label,len(captured),len(raw or b""),host,expected["host"])
   row.update(captured_bytes=rn,host_bytes=hn,raw_exact=True);count("complete_captured_records")
  else:
   assert kind==1 and payload==expected["error"].encode(),(label,kind,payload[:300],expected)
   row["error"]=expected["error"];count("complete_original_errors")
  held();count("parent_pair_held_and_flags_unchanged");return row
 try:
  domain=cases()[:1]if a.probe_only else cases()
  for name,raw in domain:
   path.write_bytes(raw);path.chmod(0o644);compare("raw/"+name,raw=raw)
  if not a.probe_only:
   raw=compact(base())
   for mode in [0o600,0o640,0o644,0o660,0o666,0o700,0o755,0o777,0o000]:
    path.write_bytes(raw);path.chmod(mode)
    try:compare("mode/"+oct(mode),raw=raw)
    finally:path.chmod(0o600)
   for size in [(4<<20)-1,4<<20,(4<<20)+1]:
    body=raw+b" "*(size-len(raw));path.write_bytes(body);path.chmod(0o600);compare("physical-limit/"+str(size),raw=body)
   # A width-bearing string must also grow the typed arena; spaces alone do not.
   value=base();value["host"]="中"*400000;body=compact(value);path.write_bytes(body);compare("wide-decoded-host",raw=body)
   value=base();value["args"]=[""]*120000;body=compact(value);path.write_bytes(body);compare("wide-typed-arena",raw=body)
   path.unlink();compare("missing-record")
   path.mkdir();compare("directory-record");path.rmdir()
   os.mkfifo(path,0o600);compare("fifo-record");path.unlink()
   target=client.area/"symlink-target";target.write_bytes(raw);path.symlink_to(target);compare("symlink-record");path.unlink()
   target.unlink();path.write_bytes(raw);link=jobs/"hardlink";os.link(path,link);compare("hardlink-record",raw=raw);link.unlink()
   for id in ["","..","a/b","a\nb","\0","中","x"*128,"x"*129,"x"*8193]:
    compare("id/"+str(len(id.encode()))+"/"+SHA(id.encode())[:8],id=id)
   path.unlink();jobs.rmdir();expected=original("original-job");mode=jobs.stat().st_mode&0o777;jobs.rmdir()
   compare("create-missing-jobs",expected=expected);assert jobs.stat().st_mode&0o777==mode;count("original_mkdir_mode_equal")
   jobs.rmdir();jobs.write_bytes(b"occupied");compare("jobs-path-is-file");jobs.unlink()
   real=client.area/"actual-jobs";real.mkdir(mode=0o755);(real/path.name).write_bytes(raw);jobs.symlink_to(real,target_is_directory=True)
   compare("jobs-parent-symlink-follows-original",raw=raw);jobs.unlink();real.rename(jobs)
   # The original OWN03 authority remains obligatory even for local observation.
   def mutate(at,value):
    def apply(b):struct.pack_into("<Q",b,at,value);return bytes(b)
    return apply
   for label,change in [("duplicate-lock",mutate(848,client.locks[0])),("invalid-lock",mutate(840,2147483647)),("cache-is-lock",mutate(856,client.locks[0]))]:
    before={p.name:SHA(p.read_bytes())for p in jobs.iterdir()if p.is_file()}
    native(label,"original-job",refuse=True,transform=change);held()
    assert before=={p.name:SHA(p.read_bytes())for p in jobs.iterdir()if p.is_file()}
   unsealed=client.keep(os.memfd_create("reference-unsealed-cache",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING));os.ftruncate(unsealed,8388608);os.fchmod(unsealed,0o600)
   native("unsealed-replay-cache","original-job",refuse=True,transform=mutate(856,unsealed));held()
   for name in ["controller.owner.lock","controller.lock"]:
    old=client.state/name;keep=client.state/(name+".held");old.rename(keep);old.touch(mode=0o600)
    try:native("replacement/"+name,"original-job",refuse=True)
    finally:old.unlink();keep.rename(old)
    held()
   # Pure return actions compare the complete original Rust OS error display.
   from importlib import import_module
   bridge_root=next(Path(k).parents[1]for k in build["whole_source_inputs"]if k.endswith("/tools/hia_native_seed_test_support.py"))
   sys.path.insert(0,str(bridge_root))
   from hepta.hia_json_preflight_native import NativeHiaJsonImage
   member=build["members"]["reference"];code=Path(member["image"]).read_bytes();owner=NativeHiaJsonImage(code,SHA(code))
   memory=mmap.mmap(-1,1<<30);backing=(ctypes.c_char*(1<<30)).from_buffer(memory);address=ctypes.addressof(backing)
   source=ctypes.create_string_buffer(1);output=ctypes.create_string_buffer(128)
   constants=json.loads((ROOT/"native/process_reference_composition.json").read_bytes())["constants"]
   data=b"".join(canonical(dict(errno=i))+b"\n"for i in range(4096));original_rows=subprocess.run([str(a.oracle)],input=data,capture_output=True,check=True)
   expected=[json.loads(x)for x in original_rows.stdout.splitlines()]
   assert len(expected)==4096
   for row in expected:
    for at,v in [(0,98),(constants["REF_ERROR"],3),(constants["REF_ERRNO"],row["errno"])]:struct.pack_into("<Q",memory,at,v)
    returned=int(owner._entry(source,0,output,128,address,1<<30));assert returned==6
    start_at=struct.unpack_from("<Q",memory,704)[0];extent=struct.unpack_from("<Q",memory,712)[0];actual=memory[start_at:start_at+extent]
    assert actual[:8]==b"HPRBR001" and WORD(actual,8)==1 and WORD(actual,16)==len(actual)-32 and actual[32:]==row["display"].encode(),row
    count("complete_kernel_errno_displays")
   del backing;memory.close()
  assert source_pins=={str(p):dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes()))for p in bound}
  report.update(status="PASS",cases=len(rows),counts=counts,raw_corpus=len(domain),complete_original_load_record=True,normal_all21_members=True,real_filesystem_and_sealed_roles=True,
   mode0600_not_required=True,probe_only=a.probe_only,original_four_MiB_limit=not a.probe_only,no_remote_process_or_command=True,public_status_wait_qualified=False,role_images=client.images,source_inputs=source_pins,elapsed_seconds=time.monotonic()-start)
 except BaseException as ex:
  report.update(status="FAILED",error=repr(ex),traceback=traceback.format_exc(),cases=len(rows),counts=counts,source_inputs=source_pins,elapsed_seconds=time.monotonic()-start);raise
 finally:
  client.close();(a.output/"observations.json").write_text(json.dumps(rows,ensure_ascii=True,indent=2)+"\n");(a.output/"report.json").write_text(json.dumps(report,ensure_ascii=True,sort_keys=True,indent=2)+"\n")
  print(json.dumps({k:v for k,v in report.items()if k not in ["source_inputs","role_images","traceback"]}),flush=True)
if __name__=="__main__":main()
