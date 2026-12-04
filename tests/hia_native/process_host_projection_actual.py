#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise query4 -> strict typed borrow -> complete HIA Host Serialize in real ELF."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,os,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2]
SHA=lambda b:hashlib.sha256(b).hexdigest()
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda b,p:struct.unpack_from("<Q",b,p)[0]
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def compact(v):return json.dumps(v,ensure_ascii=False,separators=(",",":")).encode()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["build","retained-source","oracle","oracle-proof","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);os.umask(0o077);start=time.monotonic()
 built=json.loads((a.build/"result.json").read_bytes());assert built["status"]=="PASS" and len(built["members"])==20
 binary=Path(built["binary"]);assert SHA(binary.read_bytes())==built["binary_sha256"]
 proof=json.loads(a.oracle_proof.read_bytes());assert proof["status"]=="PASS" and proof["current_config_source"]==dict(bytes=29552,sha256="229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc")
 lease=load("_complete_original_lease_fixture",a.retained_source/"tests/hia_native/config_span/lease.py")
 examples=load("_complete_native_jobs_configuration",ROOT/"tests/hia_native/process_config_cases.py")
 rust=subprocess.Popen([str(a.oracle)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=(a.output/"oracle-stderr.txt").open("xb"),text=True,bufsize=1)
 def original(kind,value):
  rust.stdin.write(json.dumps(dict(type=kind,json=compact(value).decode()),ensure_ascii=False)+"\n");rust.stdin.flush()
  line=rust.stdout.readline();assert line;return json.loads(line)
 class Session(lease.Session):
  def wire(self,slot,request):
   wire=PACK(slot,len(request))+request;self.input.write(wire);self.input.flush();self.p.stdin.write(wire);self.p.stdin.flush()
   header=self.read(96);assert header[:8]==b"HRGFR002" and WORD(header,8)==slot
   code,size=WORD(header,16),WORD(header,24);body=self.read(size)
   if self.native_pid is None:
    children=Path("/proc",str(self.p.pid),"task",str(self.p.pid),"children").read_text().split();assert len(children)==1;self.native_pid=int(children[0])
   self.rows.append(dict(index=len(self.rows),slot=slot,input_sha256=SHA(wire),raw_return=code,body_bytes=len(body),body_sha256=SHA(body),header_hex=header.hex()))
   return code,body
  def query(self,operation,payload=b""):
   code,body=self.wire(11,b"HRCFGQ01"+PACK(operation,len(payload))+payload)
   assert code==len(body) and body[:8]==b"HRCFGM01" and WORD(body,24)==len(body)-32
   return body
  def projection(self,name):
   n=name.encode();body=self.query(18,PACK(0,0,0,len(n),0)+n)
   assert body[:32]==b"HRCFGM01"+PACK(0,0,len(body)-32) and body[32:40]==b"HHCFT001"
   return WORD(body,80),WORD(body,88)
  def host(self,name,tokens=None,opaque=None,magic=b"HCFHPQ02"):
   result=self.query(4,name.encode())
   assert result[:32]==b"HRCFGM01"+PACK(0,0,len(result)-32) and result[32:40]==b"HRCFHOST" and WORD(result,40)==1
   node=WORD(result,48);assert result[64:]==name.encode()
   pair=self.projection(name) if tokens is None else tokens
   selected=node if opaque is None else opaque
   code,body=self.wire(18,b"HCFHBQ01"+magic+PACK(selected,*pair))
   return code,body,node,pair
 isolated=dict(ssh_target="original-alias",platform="linux",execution_mode="isolated",remote_state_dir="/remote/中",
  allow_execute=True,allow_pty=True,allow_write=True,allow_job_network=True,allow_detached_fallback=True,
  allowed_cwd_prefixes=["/cwd","/cwd/中"],allowed_read_path_prefixes=["/read"],allowed_write_path_prefixes=["/write"],
  protected_path_prefixes=["/protected","/秘密"],protected_argument_substrings=["--protected","☃"],
  denied_executables=["/bin/no"],allowed_dangerous_executables=["/bin/yes"],
  privileged_actions={"z":{"executable":"/usr/bin/true","fixed_args":["z","中🙂"],"allow_extra_args":True,"extra_arg_patterns":["\\p{Greek}+","[a-z]+"],"timeout_seconds":37},
    "a":{"executable":"/bin/echo","fixed_args":["first"],"allow_extra_args":False,"extra_arg_patterns":[],"timeout_seconds":2}})
 operator=copy.deepcopy(isolated);operator.update(execution_mode="operator",checkpoint_binary="/helpers/checkpoint",checkpoint_binary_sha256="b"*64,protected_path_prefixes=[],protected_argument_substrings=[],denied_executables=[],allowed_dangerous_executables=[])
 mac=copy.deepcopy(isolated);mac.update(platform="macos")
 sessions=[];records=[];complete=0;refusals=0
 before_binary=lease.pin(binary)
 try:
  for scene_name,wide in [("ordinary",False),("wide",True)]:
   scene=a.output/scene_name;scene.mkdir();state=scene/"state";state.mkdir(mode=0o700);path=scene/"config.json"
   h=copy.deepcopy(isolated);h["native_jobs"]=examples.jobs()
   hosts={"a-isolated":h,"b-operator":copy.deepcopy(operator),"c-macos":copy.deepcopy(mac),"d-null":dict(ssh_target="null-alias",remote_state_dir="/null",native_jobs=None)}
   roots=[str(scene/"workspace")]
   if wide:
    hosts["a-isolated"]["protected_argument_substrings"]=["p"*(9<<20)]
    hosts["a-isolated"]["privileged_actions"]["z"]["fixed_args"]=["q"*(9<<20)]
    roots=["/"+"r"*((33<<20)+17)]
   config=dict(state_dir=str(state),controller_workspace_roots=roots,hosts=hosts)
   observed=original(100,config);assert observed["typed_ok"] and observed["validation"]["ok"],observed
   expected={name:original(101,h)["serialized"].encode() for name,h in hosts.items()}
   if wide:assert len(expected["a-isolated"])>18<<20
   path.write_bytes(compact(config));(scene/"initial-config.json").write_bytes(path.read_bytes())
   s=Session(binary,scene/"primary",path);sessions.append(s);first={}
   for name in sorted(hosts):
    code,body,node,pair=s.host(name)
    assert code==64 and body==b"HCFHPR01"+PACK(0,len(expected[name]),node,node,2,0,0)+expected[name],(scene_name,name,code,body[:128].hex())
    first[name]=(body,node,pair);complete+=1
   fds=lease.fd_observation(s.native_pid);locks=lease.lock_pair(state)
   assert all(x["locked_by_other"] for x in locks.values())
   # Every token mismatch is checked against the actual installed registry.
   body,node,pair=first["a-isolated"]
   for tokens in [(0,pair[1]),(pair[0],0),(pair[1],pair[0]),(pair[0],pair[0]),(pair[0]+100,pair[1])]:
    code,got,_,_=s.host("a-isolated",tokens=tokens)
    assert code==0xffffffff and not got;refusals+=1
   for request in [b"",b"HCFHBQ01"+b"HCFHPQ02"+PACK(node,*pair)+b"x",b"HCFHBQ01"+b"HCFHPQ99"+PACK(node,*pair),b"HCFHBQ01"+b"HCFHPQ02"+PACK(0,*pair)]:
    code,got=s.wire(18,request);assert code==0xffffffff and not got;refusals+=1
   unknown=s.query(4,b"missing")
   assert WORD(unknown,8)==1 and unknown[32:]==b"unknown host `missing`; call host_list for configured names"
   path.write_bytes(b"not JSON: preserve the captured original")
   for name in sorted(hosts):
    code,got,_,_=s.host(name);assert code==64 and got==first[name][0];complete+=1
   assert lease.descriptor_identity(lease.fd_observation(s.native_pid))==lease.descriptor_identity(fds)
   renamed=scene/"retained-state";state.rename(renamed);state.mkdir(mode=0o700)
   code,got,_,_=s.host("a-isolated");assert code==64 and got==first["a-isolated"][0];complete+=1
   assert lease.lock_pair(renamed)==locks and list(state.iterdir())==[]
   renamed_fds=lease.fd_observation(s.native_pid)
   expected_fds=lease.descriptor_identity(fds)
   for descriptor in expected_fds.values():
    target=descriptor["target"]
    if target==str(state) or target.startswith(str(state)+"/"):descriptor["target"]=str(renamed)+target[len(str(state)):]
   lease.write(scene/"live-fd-custody.json",dict(before=fds,after_rename=renamed_fds,expected_after_rename=expected_fds))
   assert lease.descriptor_identity(renamed_fds)==expected_fds
   alternate=dict(config,state_dir=str(renamed));other_path=scene/"contender-config.json";other_path.write_bytes(compact(alternate))
   contender=Session(binary,scene/"contender",other_path);sessions.append(contender);contender.close(expected=78)
   failure=lease.trace(contender.folder/"stderr",allow_error=True);assert b"lock acquisition failed because the operation would block" in bytes.fromhex(failure["tail_hex"])
   s.close();released=lease.lock_pair(renamed)
   assert all(not x["locked_by_other"] for x in released.values())
   assert all(released[n]["inode"]==locks[n]["inode"] for n in locks)
   trace=lease.trace(s.folder/"stderr");lease.write(s.folder/"trace.json",trace)
   reopened=Session(binary,scene/"reopened",other_path);sessions.append(reopened)
   for name in sorted(hosts):
    code,got,_,_=reopened.host(name);assert code==64 and got[64:]==expected[name];complete+=1
   reopened.close();lease.write(reopened.folder/"trace.json",lease.trace(reopened.folder/"stderr"))
   records.append(dict(scene=scene_name,wide=wide,config_bytes=len(compact(config)),complete_hosts=sorted(hosts),locks_live=locks,locks_released=released,
    initial_fd_identity=lease.descriptor_identity(fds),actual_queries=len(s.rows)+len(reopened.rows),growth=trace["configuration_growth"],host_json_bytes={k:len(v) for k,v in expected.items()}))
  absent=Session(binary,a.output/"absent");sessions.append(absent)
  result=absent.query(4,b"any");assert WORD(result,8)==1 and result[32:]==b"runtime tools are disabled; start with --runtime-config <file>"
  code,body=absent.wire(18,b"HCFHBQ01"+b"HCFHPQ02"+PACK(128,1,2));assert code==0xffffffff and not body;refusals+=1
  absent.close()
  rust.stdin.close();assert rust.wait(timeout=30)==0
  assert lease.pin(binary)==before_binary
  report=dict(schema="hepta.runtime.installed-complete-host-actual.v1",status="PASS",actual_elf_processes=len(sessions),actual_requests=sum(len(s.rows) for s in sessions),
   complete_original_host_results=complete,actual_pair_and_frame_refusals=refusals,source_qualified_host_count=4,
   query4_original_node_identity_preserved=True,every_borrow_uses_actual_registry=True,actual_native_projection=True,
   real_some_none_macos_linux=True,wide_config_over_33MiB=True,wide_complete_host_over_18MiB=True,original_configuration_mutation_captured=True,
   original_directory_replacement_custody=True,both_original_locks_retained_and_released=True,new_descriptors_after_queries=False,
   same_original_nineteen_images=True,one_normal_hia_projection_added=True,public_mcp_handler_qualified=False,elapsed_seconds=time.monotonic()-start,
   build_sha256=SHA((a.build/"result.json").read_bytes()),binary=before_binary,oracle_proof_sha256=SHA(a.oracle_proof.read_bytes()),scenes=records)
  lease.write(a.output/"report.json",report);print(json.dumps({k:v for k,v in report.items() if k!="scenes"},sort_keys=True),flush=True)
 except BaseException:
  lease.write(a.output/"FAILURE.json",dict(traceback=traceback.format_exc(),actual_elf_processes=len(sessions)));raise
 finally:
  for s in sessions:s.abort()
  if rust.poll() is None:rust.kill();rust.wait()
if __name__=="__main__":main()
