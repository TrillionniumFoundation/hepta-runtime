#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual private OpenSSH + complete original direct-capture + native Host binding."""
from pathlib import Path
from hashlib import sha256
import argparse,ctypes,importlib.util,json,os,struct,subprocess,sys,time
def pin(b):return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
def load(path,name):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def word(b,i):return struct.unpack_from('<Q',b,i)[0]
def stats(ctx):
 b=ctypes.string_at(ctx,256)
 return {name:word(b,at)for name,at in [('owner_tid',48),('join_tid',120),('join_started',144),('join_done',152),('allocated',200),('freed',208),('spawned',216),('reaped',224),('journal_calls',232)]}
def native_worker(a):
 root=a.output;spec=json.loads((root/'cases.json').read_bytes())
 sys.path.insert(0,str(a.runtime/'scripts'));from hia_native_loader import NativeModule
 framing=load(a.runtime/'tests/hia_native/host_ssh_command_native.py','whole_command_frame')
 lib=ctypes.CDLL(str(a.owner),mode=ctypes.RTLD_LOCAL)
 lib.ssh_direct_start.argtypes=[ctypes.c_void_p,ctypes.c_void_p];lib.ssh_direct_start.restype=ctypes.c_long
 lib.ssh_direct_submit.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p];lib.ssh_direct_submit.restype=ctypes.c_long
 for name,count in [('capture_result',2),('result',2),('cancel',1),('request_release',1),('shutdown',1),('join_result',1)]:
  f=getattr(lib,'ssh_direct_'+name);f.argtypes=[ctypes.c_void_p]*count;f.restype=ctypes.c_long
 journal_fd=None;writer=None;state=None;observer=None;opaque=None
 if a.observe:
  journal_fd=os.open(root/'native-journal.bin',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600)
  writer=ctypes.CDLL(str(a.observer),mode=ctypes.RTLD_LOCAL)
  state=(ctypes.c_uint64*5)(journal_fd,0,0,0,0)
  observer=ctypes.cast(writer.host_ssh_test_observer,ctypes.c_void_p);opaque=ctypes.cast(state,ctypes.c_void_p)
 fd_before=len(os.listdir('/proc/self/fd'));ctx=lib.ssh_direct_start(observer,opaque);assert ctx>0,ctx
 results=[];meta_before=a.manifest.read_bytes();owner_before=a.owner.read_bytes()
 with NativeModule(a.manifest,manifest_sha256=sha256(meta_before).hexdigest())as native:
  for row in spec:
   dest=root/'native'/row['name'];dest.mkdir(parents=True,exist_ok=False)
   source=root/'original'/row['name'];q=json.loads((source/'request.json').read_bytes());data=(source/'input.bin').read_bytes()
   environment=dict(os.environb)
   for k,v in row.get('env',{}).items():environment[k.encode()]=v.encode()
   rawenv=[k+b'='+v for k,v in environment.items()]
   began=time.monotonic_ns();deadline=began+q['timeout_ns']
   wire=framing.request(q['target'].encode(),q['remote'].encode(),rawenv)
   code,output,work=native.invoke_raw(wire,output_capacity=len(wire)+1024,workspace_capacity=0,output_fill=0xc7)
   assert code==64 and output[:8]==b'HRWRR001'and word(output,8)==0,(row['name'],code,output[:64].hex())
   frame=output[64:64+word(output,16)]
   (dest/'command-input.bin').write_bytes(wire);(dest/'command-output.bin').write_bytes(output)
   command=ctypes.create_string_buffer(frame);stdin=ctypes.create_string_buffer(data,max(1,len(data)));options=(ctypes.c_uint64*8)(deadline,0,0,0,0,0,0,0)
   request=lib.ssh_direct_submit(ctx,command,len(frame),stdin,len(data),options);assert request>0,(row['name'],request)
   result=ctypes.create_string_buffer(96);native_return=1
   while native_return==1:
    native_return=lib.ssh_direct_capture_result(request,result)
    if native_return==1:
     assert time.monotonic_ns()<deadline+5000000000,('native caller pending past original deadline',row['name'])
     time.sleep(.001)
   assert native_return==0,(row['name'],native_return)
   raw=result.raw;assert raw[:8]==b'HSSRES01'and word(raw,8)==96 and word(raw,88)==0
   kind=word(raw,16);stdout=ctypes.string_at(word(raw,48),word(raw,56))if word(raw,56)else b''
   stderr=ctypes.string_at(word(raw,64),word(raw,72))if word(raw,72)else b''
   assert len(stdout)<=8388608 and len(stderr)<=8388608
   if kind:assert not stdout and not stderr,('partial error bytes exposed',row['name'])
   pid=word(ctypes.string_at(request,88),80);elapsed=time.monotonic_ns()-began
   (dest/'result.bin').write_bytes(raw);(dest/'stdout.bin').write_bytes(stdout);(dest/'stderr.bin').write_bytes(stderr)
   native_result={'kind':kind,'reason':word(raw,24),'errno':word(raw,32),'raw_status':word(raw,40),'generation':word(raw,80),'original_pid':pid,'elapsed_ns':elapsed,'stdout':pin(stdout),'stderr':pin(stderr),'raw_result':pin(raw)}
   (dest/'result.json').write_text(json.dumps(native_result,sort_keys=True,indent=2)+'\n')
   lib.ssh_direct_request_release(request);results.append(dict(name=row['name'],**native_result))
  shutdown_start=time.monotonic_ns()
  while True:
   joined=lib.ssh_direct_shutdown(ctx)
   if joined==0:break
   assert joined==1 and time.monotonic_ns()-shutdown_start<10000000000,('original join',joined)
   time.sleep(.001)
  joins=[lib.ssh_direct_join_result(ctx)for unused in range(4)];assert joins==[0]*4
  final=stats(ctx);assert final['allocated']==final['freed']==len(spec)and final['spawned']==final['reaped'],final
  assert final['owner_tid']==final['join_tid']==0 and final['join_done']==final['join_started']==1,final
  assert a.manifest.read_bytes()==meta_before and a.owner.read_bytes()==owner_before
  report={'passed':True,'observer':a.observe,'results':results,'owner':pin(owner_before),'manifest':pin(meta_before),'stats':final,'join_results':joins,'fd_before_start':fd_before,'fd_after_join':len(os.listdir('/proc/self/fd')),'all_child_custody_reaped':True,'all_requests_freed':True,'whole_borrowed_streams_retained_before_release':True}
  if state is not None:
   assert state[1]==state[3]==0;os.fsync(journal_fd);os.close(journal_fd);raw=(root/'native-journal.bin').read_bytes();assert len(raw)==state[2]
   at=0;calls=[];module_counts={}
   while at<len(raw):
    assert raw[at:at+8]==b'HSSJRN01'
    size=word(raw,at+8);ins=word(raw,at+80);work=word(raw,at+88);outs=word(raw,at+96);assert size==128+2*(ins+work+outs)
    before=raw[at+128:at+128+ins];after=raw[at+128+ins+work+outs:at+128+2*ins+work+outs];assert before==after
    module=word(raw,at+48);module_counts[module]=module_counts.get(module,0)+1;calls.append(word(raw,at+40));at+=size
   assert at==len(raw)and len(calls)==state[4]and sorted(calls)==list(range(1,len(calls)+1))
   report.update(journal=pin(raw),journal_calls=len(calls),module_counts=module_counts,whole_original_input_immutable=True)
  (root/'native-report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'passed':True,'stats':final,'observer':a.observe}),flush=True)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['runtime','manifest','owner','observer','original','fixture','output','fixture-area']:p.add_argument('--'+name,type=Path)
 p.add_argument('--worker',action='store_true');p.add_argument('--observe',action='store_true');a=p.parse_args()
 if a.worker:return native_worker(a)
 out=a.output;out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 fixture_raw=a.fixture.read_bytes();assert sha256(fixture_raw).hexdigest()=='8a095dd076f8674a187e4025f84673d3f868a880c0ac23d70d8d1ba79ca13f24'
 fixture=load(a.fixture,'host_actual_private_ssh')
 cases=[]
 def add(name,remote,data=b'',timeout=20000000000,env=None,target=None):cases.append({'name':name,'remote':remote,'data':data,'timeout_ns':timeout,'env':env or {},'target':target})
 add('true','/usr/bin/true');add('cat-empty','/bin/cat')
 add('binary-stdin','/bin/cat',bytes(range(256))*1024)
 add('exit-23',"/bin/sh -c 'printf stdout; printf stderr >&2; exit 23'")
 add('exit-255',"/bin/sh -c 'exit 255'")
 add('raw-streams',"/bin/sh -c 'printf "+'"'+r"\377\376\200"+'"'+"; printf "+'"'+r"\375\201"+'"'+" >&2'")
 for size in [1048575,1048577,8388607,8388608,8388609]:
  add('stdout-'+str(size),'/usr/bin/head -c '+str(size)+' /dev/zero')
 for size in [8388607,8388608,8388609]:
  add('stderr-'+str(size),'/usr/bin/head -c '+str(size)+' /dev/zero >&2')
 add('three-pipes-concurrent','/usr/bin/tee /dev/stderr',b'stdin-data\x00\xff'*262144)
 add('timeout-original-deadline','exec /bin/sleep 2',timeout=75000000)
 add('expired-before-spawn','/usr/bin/true',timeout=0)
 add('exec-argument-too-long',':'+'x'*131072)
 add('exec-no-path','/usr/bin/true',env={'PATH':'/no-host-ssh-entry'})
 add('connection-refused','/usr/bin/true',target='ssh://qq@127.0.0.1:1')
 reports=[]
 with fixture.LoopbackSSH(a.fixture_area)as network:
  for observed in [False,True]:
   cohort=out/('observed'if observed else'production-observer-off');cohort.mkdir()
   rows=[]
   for case in cases:
    name=case['name'];folder=cohort/'original'/name;folder.mkdir(parents=True)
    request={'target':case['target']or network.target,'remote':case['remote'],'timeout_ns':case['timeout_ns']}
    (folder/'request.json').write_text(json.dumps(request,ensure_ascii=False)+'\n');(folder/'input.bin').write_bytes(case['data'])
    rows.append({'name':name,'env':case['env']})
    run=network.run([str(a.original),str(folder)],env=case['env'],capture_output=True,timeout=30)
    (folder/'process.stdout').write_bytes(run.stdout);(folder/'process.stderr').write_bytes(run.stderr)
    assert run.returncode==0,(name,run.returncode,run.stderr.decode())
    original=json.loads((folder/'original-result.json').read_bytes());assert original['shutdown']=={'ok':True},(name,original)
   (cohort/'cases.json').write_text(json.dumps(rows,sort_keys=True,indent=2)+'\n')
   argv=['/usr/bin/python3','-B',str(Path(__file__).absolute()),'--worker','--runtime',str(a.runtime),'--manifest',str(a.manifest),'--owner',str(a.owner),'--observer',str(a.observer),'--output',str(cohort)]
   if observed:argv+=['--observe']
   run=network.run(argv,capture_output=True,timeout=180)
   (cohort/'worker.stdout').write_bytes(run.stdout);(cohort/'worker.stderr').write_bytes(run.stderr)
   assert run.returncode==0,(observed,run.returncode,run.stderr.decode())
   native=json.loads((cohort/'native-report.json').read_bytes());comparisons=[]
   for row in rows:
    name=row['name'];old=cohort/'original'/name;new=cohort/'native'/name
    original=json.loads((old/'original-result.json').read_bytes())['result'];actual=json.loads((new/'result.json').read_bytes())
    equal_kind=(original['kind']==0)==(actual['kind']==0);assert equal_kind,(observed,name,original,actual)
    if original['kind']==0:
     assert original['raw_status']==actual['raw_status']and(old/'stdout.bin').read_bytes()==(new/'stdout.bin').read_bytes()and(old/'stderr.bin').read_bytes()==(new/'stderr.bin').read_bytes(),(observed,name,original,actual)
    else:
     assert(old/'stdout.bin').read_bytes()==(new/'stdout.bin').read_bytes()==b''and(old/'stderr.bin').read_bytes()==(new/'stderr.bin').read_bytes()==b''
    comparisons.append({'name':name,'success_or_failure_equal':True,'complete_success_exit_and_streams_equal':original['kind']==0,'original_error':original.get('error'),'native_raw_error_reason':actual['reason'],'native_raw_errno':actual['errno'],'public_error_rendering_qualified':False})
   report={'passed':True,'observer':observed,'cases':len(rows),'whole_success_streams_and_exit_equal':True,'complete_failure_captures_retained':True,'comparisons':comparisons,'native_report':pin((cohort/'native-report.json').read_bytes())}
   (cohort/'comparison.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');reports.append(report)
 receipt=(a.fixture_area/'receipt.json').read_bytes();assert json.loads(receipt)['host_known_hosts_entire_capture_unchanged']
 assert a.fixture.read_bytes()==fixture_raw
 report={'schema':'hepta.runtime.host-general-ssh.actual-network.v1','passed':True,'cohorts':reports,'whole_original_direct_owner_used':True,'real_openssh':True,'original_ssh_argv_unchanged':True,'host_known_hosts_unchanged':True,'fixture':pin(fixture_raw),'fixture_receipt':pin(receipt),'original_capture_binary':pin(a.original.read_bytes()),'owner_library':pin(a.owner.read_bytes()),'actual_public_host_qualified':False,'whole_public_error_rendering_qualified':False,'elapsed_seconds':time.monotonic()-started}
 (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'passed':True,'cases_per_cohort':len(cases),'cohorts':2,'elapsed_seconds':report['elapsed_seconds']}),flush=True)
if __name__=='__main__':main()
