#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual installed Host queries against complete original Rust declarations."""
from pathlib import Path
from hashlib import sha256
import argparse,importlib.util,json,os,struct,subprocess,time,traceback
PACK=lambda *v:struct.pack('<'+'Q'*len(v),*v)
WORD=lambda b,n:struct.unpack_from('<Q',b,n)[0]
def require(ok,message):
 if not ok:raise AssertionError(message)
def pin(path):
 with path.open('rb') as f:return {'bytes':path.stat().st_size,'sha256':__import__('hashlib').file_digest(f,'sha256').hexdigest()}
def write(path,value):path.write_text(json.dumps(value,ensure_ascii=True,sort_keys=True,indent=2)+'\n')
def load(path,name):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def query18(host):
 raw=host if isinstance(host,bytes) else host.encode()
 return b'HRCFGQ01'+PACK(18,40+len(raw),0,0,0,len(raw),0)+raw
def q(n):return b'HRCFGQ01'+PACK(n,0)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','build','oracle-result','output']:p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--native-jobs',action='store_true')
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);os.umask(0o077);start=time.monotonic()
 lease_path=a.runtime/'tests/hia_native/config_span/lease.py'
 require(pin(lease_path)['sha256']=='e33fb01ba9267bab01335871b231d5dfe2b820dfb1fb0da87c5d478cb4e0f25d','complete original lease observer')
 lease=load(lease_path,'original_host_config_lease')
 class Session(lease.Session):
  def request(self,frame,invalid=False):
   wire=PACK(11,len(frame))+frame;self.input.write(wire);self.input.flush();self.p.stdin.write(wire);self.p.stdin.flush()
   header=self.read(96);require(header[:8]==b'HRGFR002' and WORD(header,8)==11,'full actual owner query header')
   extent=WORD(header,24);require(extent<=0xfffeffff,'original native full extent')
   body=self.read(extent);code=WORD(header,16)
   if invalid:require(code==0xffffffff and not body,('complete native malformed query refusal',code,extent))
   else:require(code==extent and body[:8]==b'HRCFGM01' and WORD(body,24)==len(body)-32,('complete actual query',code,extent,body[:96].hex()))
   if self.native_pid is None:
    children=Path('/proc',str(self.p.pid),'task',str(self.p.pid),'children').read_text().split()
    require(len(children)==1,'one actual native child');self.native_pid=int(children[0])
   self.rows.append({'ordinal':len(self.rows),'input_bytes':len(wire),'input_sha256':sha256(wire).hexdigest(),'header_hex':header.hex(),'body_bytes':len(body),'body_sha256':sha256(body).hexdigest(),'native_pid':self.native_pid,'expected_refusal':invalid})
   return body
 built=json.loads((a.build/'result.json').read_bytes());binary=Path(built['binary']);before=pin(binary)
 require(before['sha256']==built['binary_sha256'],'exact normally linked fixture')
 oracle=json.loads(a.oracle_result.read_bytes());oracle_path=Path(oracle['binary']['path'])
 require(pin(oracle_path)=={k:oracle['binary'][k] for k in ['bytes','sha256']} and oracle['status']=='PASS','complete original Rust observer')
 hosts={'defaults':{'ssh_target':'configured-alias','remote_state_dir':'relative-is-valid-when-disabled'}}
 for platform in ['linux','macos']:
  for mode in ['isolated','operator']:
   for allow in [False,True]:
    name=platform+'-'+mode+'-'+str(int(allow))
    hosts[name]={'ssh_target':'alias_'+name,'platform':platform,'execution_mode':mode,'allow_execute':allow,'remote_state_dir':'/remote/'+name,'allow_job_network':True,'allow_detached_fallback':True}
 hosts['quoted']={'ssh_target':"alias_π'\"\\\t",'remote_state_dir':'/远端/目录 with spaces','execution_mode':'operator'}
 hosts['long-target']={'ssh_target':'alias-'+('t'*65537),'remote_state_dir':'/remote/'+('r'*65539)}
 hosts['h'*128]={'ssh_target':'boundary-alias','remote_state_dir':'/boundary'}
 if a.native_jobs:
  roles={'entry':'hia-job-entry','submit':'hia-job-submit','observation':'hia-job-observation','cancel':'hia-job-cancel','launcher':'hia-job-launch'}
  for value in hosts.values():
   value['native_jobs']={key:{'executable':'/installed/'+role,'sha256':'a'*64}for key,role in roles.items()} if value.get('platform','linux')=='linux' else None
 oracle_input=b''.join((json.dumps({'text':json.dumps(value,ensure_ascii=False)},ensure_ascii=False)+'\n').encode() for value in hosts.values())
 run=subprocess.run([str(oracle_path)],input=oracle_input,capture_output=True,timeout=60)
 (a.output/'original.stdin').write_bytes(oracle_input);(a.output/'original.stdout').write_bytes(run.stdout);(a.output/'original.stderr').write_bytes(run.stderr)
 require(run.returncode==0 and not run.stderr,'actual original full HostConfig observer exit')
 originals=dict(zip(hosts,[json.loads(x)for x in run.stdout.splitlines()],strict=True))
 require(all('complete_normalized_host' in x for x in originals.values()),'every whole original HostConfig deserialized')
 write(a.output/'SOURCE.json',{'producer':pin(Path(__file__)),'original_lease':pin(lease_path),'build':pin(a.build/'result.json'),'binary':before,'original_oracle':pin(a.oracle_result),'original_binary':pin(oracle_path),'complete_original_host_fields':True,'native_jobs_validation_claimed':a.native_jobs})
 sessions=[];observations=[];comparisons=0;refusals=0
 try:
  for scene_name,padding in [('ordinary',0),('wide-raw',(33<<20)+17)]:
   folder=a.output/scene_name;folder.mkdir();state=folder/'state';state.mkdir(mode=0o700);config=folder/'config.json'
   value={'state_dir':str(state),'hosts':hosts,'controller_workspace_roots':[str(folder/'root')],'unknown_admin_bytes':{'noncanonical':'raw spacing preserved','payload':'p'*padding}}
   raw=(json.dumps(value,ensure_ascii=False,indent=2)+'\n').encode();config.write_bytes(raw);(folder/'first-config.json').write_bytes(raw)
   s=Session(binary,folder/'primary',config);sessions.append(s)
   first=s.request(query18('defaults'));tokens=(WORD(first,80),WORD(first,88))
   require(first[32:40]==b'HHCFT001' and tokens[0]!=0 and tokens[1]!=0 and tokens[0]!=tokens[1],'original nonzero opaque resource token domain')
   snapshot=s.request(q(17));want=b'HRCFGM01'+PACK(0,0,48+len(raw))+b'HRCFLT01'+PACK(1,len(raw),tokens[0],tokens[1],0)+raw
   require(snapshot==want,'entire original noncanonical config captured before typed parsing');comparisons+=1
   values={}
   for name,expected in originals.items():
    target=expected['ssh_target'].encode();remote=expected['remote_state_dir'].encode()
    want=b'HRCFGM01'+PACK(0,0,64+len(target)+len(remote))+b'HHCFT001'+PACK(expected['platform'],expected['execution_mode'],expected['allow_execute'],len(target),len(remote),*tokens)+target+remote
    actual=s.request(query18(name));require(actual==want,('complete original typed Host projection',scene_name,name));values[name]=actual;comparisons+=1
   for unknown in ['', 'missing','未知主机','a\x00b','h'*129]:
    require(s.request(query18(unknown))==b'HRCFGM01'+PACK(2,0,0),'exact private unknown-host status');comparisons+=1
   state_reply=s.request(q(6));fds=lease.fd_observation(s.native_pid);locks=lease.lock_pair(state)
   require(all(x['locked_by_other']for x in locks.values()),'both actual original locks are held')
   kernel_fds={}
   for filename in ['controller.owner.lock','controller.lock']:
    found=[int(fd)for fd,row in fds.items()if row['target']==str(state/filename)]
    require(len(found)==1,'one actual kernel descriptor for each retained lock');kernel_fds[filename]=found[0]
   observations.append({'scene':scene_name,'tokens':tokens,'kernel_lock_fds':kernel_fds,'mapping_by_arithmetic_not_assumed':True,'fd':fds,'locks':locks})
   bad=[];good=query18('defaults')
   bad.extend(good[:n]for n in range(64))
   for at in [16,24,32,40,48,56]:
    item=bytearray(good);struct.pack_into('<Q',item,at,WORD(item,at)+1);bad.append(bytes(item))
   bad.extend([query18(b'\xff'),query18(b'\xc0\x80'),good+b'x'])
   for at in [16,48]:
    item=bytearray(good);struct.pack_into('<Q',item,at,(1<<64)-1);bad.append(bytes(item))
   bad.extend(q(17)[:n]for n in range(24));bad.append(q(17)+b'x');bad.append(b'HRCFGQ01'+PACK(17,1))
   for frame in bad:s.request(frame,invalid=True);refusals+=1
   require(s.request(query18('defaults'))==values['defaults'] and s.request(q(17))==snapshot,'refusals preserve complete installed query state')
   require(lease.descriptor_identity(lease.fd_observation(s.native_pid))==lease.descriptor_identity(fds),'queries never acquire or close parent descriptors')
   config.write_bytes(b'not json after installation')
   require(s.request(q(17))==snapshot and s.request(query18('long-target'))==values['long-target'],'first immutable raw and typed snapshots survive file mutation');comparisons+=2
   renamed=folder/'renamed-state';state.rename(renamed);state.mkdir(mode=0o700)
   require(s.request(q(6))==state_reply and s.request(q(17))==snapshot,'directory replacement cannot redirect installed config');comparisons+=2
   require(lease.lock_pair(renamed)==locks and not list(state.iterdir()),'original lock inode custody and no replacement state effects')
   contender_config=folder/'contender-config.json';value['state_dir']=str(renamed);contender_config.write_text(json.dumps(value))
   contender=Session(binary,folder/'contender',contender_config);sessions.append(contender);contender.close(expected=78)
   require(b'lock acquisition failed because the operation would block' in bytes.fromhex(lease.trace(contender.folder/'stderr',allow_error=True)['tail_hex']),'actual competing controller rejected')
   s.close();released=lease.lock_pair(renamed);require(all(not x['locked_by_other']for x in released.values()),'actual EOF releases both original locks')
   require(all(released[n]['inode']==locks[n]['inode']for n in locks),'same original lock objects after release')
   write(s.folder/'trace.json',lease.trace(s.folder/'stderr'))
   reopened=Session(binary,folder/'reopened',contender_config);sessions.append(reopened);require(reopened.request(query18('quoted'))[32:40]==b'HHCFT001','actual fresh install succeeds after original owner EOF');reopened.close()
  disabled=Session(binary,a.output/'disabled');sessions.append(disabled)
  old_disabled=disabled.request(q(6));require(WORD(old_disabled,8)==1 and WORD(old_disabled,16)==9,'original query6 disabled diagnostic')
  binary_disabled=disabled.request(q(7))
  require(binary_disabled==old_disabled,'both complete original disabled records match including diagnostic9')
  private_disabled=b'HRCFGM01'+PACK(1,0,len(old_disabled)-32)+old_disabled[32:]
  require(disabled.request(q(17))==private_disabled and disabled.request(query18('defaults'))==private_disabled,'new private diagnostic0 records contain the entire original disabled business error');comparisons+=3;disabled.close()
  require(pin(binary)==before and pin(oracle_path)=={k:oracle['binary'][k]for k in ['bytes','sha256']},'all executable bytes unchanged')
  write(a.output/'observations.json',observations)
  result={'schema':'hepta.runtime.host-config-projection.actual.v5','status':'PASS','whole_original_comparisons':comparisons,'actual_malformed_query_refusals':refusals,'actual_native_processes':len(sessions),'actual_native_queries':sum(len(x.rows)for x in sessions),'full_raw_capture_bytes':[(a.output/name/'first-config.json').stat().st_size for name in ['ordinary','wide-raw']],'immutable_first_raw_and_typed_snapshot':True,'retained_original_lock_custody':True,'tokens_are_not_kernel_fds':True,'real_fd_resolution_qualified':False,'native_jobs_extension_qualified':a.native_jobs,'public_handler_qualified':False,'elapsed_seconds':time.monotonic()-start,'artifacts':{str(x.relative_to(a.output)):pin(x)for x in a.output.rglob('*')if x.is_file()and x.name not in ['controller.owner.lock','controller.lock']}}
  write(a.output/'RESULT.json',result);print(json.dumps({k:v for k,v in result.items()if k!='artifacts'},sort_keys=True),flush=True)
 except BaseException:
  write(a.output/'FAILURE.json',{'traceback':traceback.format_exc(),'elapsed_seconds':time.monotonic()-start,'whole_original_comparisons':comparisons,'actual_malformed_refusals':refusals});raise
 finally:
  for s in sessions:s.abort()
if __name__=='__main__':main()
