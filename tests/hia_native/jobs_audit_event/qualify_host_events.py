#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Five actual Host audit events against the complete original Rust append."""
from pathlib import Path
from hashlib import sha256
import argparse,ctypes,gzip,importlib.util,json,os,struct,sys,tempfile,time
ROOT=Path(__file__).resolve().parents[3]
sys.path[:0]=[str(ROOT/'scripts'),str(Path(__file__).parent)]
from jobs_audit_driver import Audit
from qualify_host_append import Client,snapshot,comparable,host_request,ENC,need
def pin(path):
 b=Path(path).read_bytes();return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
def cases():
 for flags in range(4):
  for signal in range(65):
   yield {'label':f'signal-intent-{flags}-{signal}','kind':1,'flags':flags,'number':signal,'result':'','action':'host_signal_requested','outcome':{'expected_identity_supplied':bool(flags&2),'phase':'intent','remote_operation_submitted':False,'signal':signal,'sudo':bool(flags&1)}}
 for unknown in [False,True]:
  for n,result in enumerate(['','ok','failed "quoted"\\backslash','\x00\x01\t\n\r','汉字é🙂','{"outcome_unknown":true}']):
   yield {'label':f'signal-result-{int(unknown)}-{n}','kind':2,'flags':int(unknown),'number':0,'result':result,'action':'host_signal_result','outcome':{'outcome_unknown':unknown,'phase':'result','result':result}}
 for code in [None,*range(-128,256)]:
  for timed in [None,False,True]:
   flags=int(code is not None)+2*int(timed is not None)+4*int(timed is True)
   yield {'label':f'privileged-result-{code}-{timed}','kind':4,'flags':flags,'number':0 if code is None else code%(1<<64),'result':'','action':'privileged_action','outcome':{'exit_code':code,'phase':'result','timed_out':timed}}
 for kind,action,outcome in [(3,'privileged_action_requested',{'phase':'intent','remote_operation_submitted':False}),(5,'privileged_action_reused',{'reused':True})]:
  for n,subject in enumerate(['','action','quote"\\','\x00\x01\t\n\r','汉字é🙂']):
   yield {'label':f'privileged-{kind}-{n}','kind':kind,'flags':0,'number':0,'result':'','subject':subject,'host':'host"\n🙂','action':action,'outcome':outcome}
 for size in [1048575,1048576,1048577,8384511,8384512,8384513,16777217]:
  result=('"' if size==1048577 else 'x')*size
  yield {'label':f'wide-signal-result-{size}','kind':2,'flags':1,'number':0,'result':result,'action':'host_signal_result','outcome':{'outcome_unknown':True,'phase':'result','result':result}}
 for name,size in [('host',16777217),('subject',16777217)]:
  row={'label':'wide-'+name,'kind':3,'flags':0,'number':0,'result':'','action':'privileged_action_requested','outcome':{'phase':'intent','remote_operation_submitted':False}};row[name]='汉'*(size//3)+'h'*(size%3);yield row
def invalid_frames(valid):
 for n in range(80):yield 'truncated-'+str(n),valid[:n]
 for at,values in [(8,[0,2,(1<<64)-1]),(16,[0,(1<<64)-1]),(24,[(1<<64)-1]),(32,[(1<<64)-1]),(40,[0,6,(1<<64)-1]),(48,[4,8,(1<<64)-1]),(56,[65,(1<<64)-1]),(64,[1,(1<<64)-1]),(72,[1,(1<<64)-1])]:
  for value in values:
   raw=bytearray(valid);struct.pack_into('<Q',raw,at,value);yield f'word-{at}-{value}',bytes(raw)
 for i in range(8):
  raw=bytearray(valid);raw[i]^=128;yield f'magic-{i}',bytes(raw)
 for v in [0,ord('x'),255]:
  raw=bytearray(valid);raw[80]=v;yield 'root-first-'+str(v),bytes(raw)
 yield 'extra-byte',valid+b'x'
 for kind,flags,number in [(2,2,0),(2,0,1),(3,1,0),(3,0,1),(5,1,0),(5,0,1),(4,4,0),(4,8,0),(4,0,1),(4,1,256),(4,1,(1<<64)-129)]:
  raw=bytearray(valid);struct.pack_into('<3Q',raw,40,kind,flags,number);yield f'kind-flags-number-{kind}-{flags}-{number}',bytes(raw)
 for at in [80+struct.unpack_from('<Q',valid,16)[0],80+struct.unpack_from('<Q',valid,16)[0]+struct.unpack_from('<Q',valid,24)[0]]:
  raw=bytearray(valid);raw[at]=255;yield f'invalid-utf8-{at}',bytes(raw)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['library','manifests','reference','output']:p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True)
 need(not(out/'report.json').exists(),'output already qualified')
 libc=ctypes.CDLL(None);libc.getauxval.argtypes=[ctypes.c_ulong];libc.getauxval.restype=ctypes.c_ulong
 before=len(os.listdir('/proc/self/fd'));audit=Audit(a.library,a.manifests,secure=libc.getauxval(23));reference=Client([str(a.reference.resolve())],out/'reference.stderr')
 start=time.monotonic();rows=[];success=False
 try:
  with tempfile.TemporaryDirectory(prefix='hha-codec-')as directory,gzip.GzipFile(filename=str(out/'complete-comparisons.jsonl.gz'),mode='wb',mtime=0)as corpus:
   base=Path(directory)
   for case in cases():
    index=len(rows);pair=[base/str(index)/name for name in ['reference','native']]
    for q in pair:q.mkdir(parents=True)
    host=case.get('host','host"\n🙂');subject=case.get('subject','123')
    request={'root':str(pair[1]/'state'),'host':host,'subject':subject,'host_kind':case['kind'],'host_flags':case['flags'],'host_number':case['number'],'host_result':case['result']}
    original={'root':str(pair[0]/'state'),'action':case['action'],'host':host,'subject':subject,'outcome':case['outcome']}
    wanted=reference.call(original)
    wire=host_request(request);begin=time.time_ns()//1000000;actual=audit.invoke(wire);end=time.time_ns()//1000000
    frame=bytes.fromhex(actual['frame_hex'])
    need(actual['code']==32 and frame==struct.pack('<8s3Q',b'HRCFGM01',0,0,0),case['label']+': actual append failed')
    need(wanted['ok'],case['label']+': original append failed')
    raw=(pair[1]/'state/audit/events.jsonl').read_bytes();value=json.loads(raw);want=json.loads(wanted['event'])
    need(begin<=value['at_unix_ms']<=end,case['label']+': actual timestamp outside invocation')
    want['at_unix_ms']=value['at_unix_ms'];need(raw==ENC(want)+b'\n',case['label']+': whole original event bytes differ')
    fs=[snapshot(q)for q in pair];need(comparable(fs[0])==comparable(fs[1]),case['label']+': whole original filesystem differs')
    record={'case':index,'label':case['label'],'request_hex':wire.hex(),'reference_input':original,'reference':wanted,'native':actual,'start_ms':begin,'finish_ms':end,'reference_filesystem':fs[0],'native_filesystem':fs[1]}
    corpus.write(ENC(record)+b'\n');rows.append({'case':index,'label':case['label'],'request_bytes':len(wire),'event_bytes':len(raw),'workspace_capacity':actual['state']['workspace_capacity']})
    if index%200==0:print(json.dumps({'completed_events':index+1}),flush=True)
   poison=base/'invalid';poison.mkdir()
   valid=host_request({'root':str(poison/'state'),'host':'host','subject':'123'});malformed=[]
   for label,wire in invalid_frames(valid):
    audit.close();audit=Audit(a.library,a.manifests,secure=libc.getauxval(23))
    old=snapshot(poison);actual=audit.invoke(wire)
    corpus.write(ENC({'before_assertion':label,'request_hex':wire.hex(),'native':actual,'before_filesystem':old,'after_filesystem':snapshot(poison)})+b'\n')
    need(actual['code']==0xffffffff and actual['frame_hex']=='',label+': invalid private frame not refused')
    need(snapshot(poison)==old,label+': malformed private request changed filesystem')
    need(actual['state']['poison']==1 and actual['state']['ready']==0 and actual['state']['live_handles']==0,label+': refusal did not revoke publication and close handles')
    repeated=audit.invoke(valid)
    need(repeated['code']==0xfffffffc and repeated['frame_hex']=='' and snapshot(poison)==old,label+': poisoned context reused')
    corpus.write(ENC({'poison_reuse':label,'native':repeated})+b'\n')
    record={'label':label,'request_hex':wire.hex(),'native':actual,'before_filesystem':old,'after_filesystem':snapshot(poison)}
    corpus.write(ENC(record)+b'\n');malformed.append(label)
   corpus.write(ENC({'complete_reference_transport':reference.rows})+b'\n')
  reference.finish();reference.process.stdout.close();success=True
 finally:
  if not success:reference.abort()
  audit.close()
 after=len(os.listdir('/proc/self/fd'));need(before==after,'audit event qualification leaked descriptors')
 report={'schema':'hepta.runtime.host-audit-five-events.actual-comparison.v1','passed':True,'event_cases':len(rows),'malformed_private_frames':len(malformed),'whole_original_events_and_filesystems_equal':True,'full_event_domain_rows':rows,'malformed_labels':malformed,'descriptors_before':before,'descriptors_after':after,'library':pin(a.library),'manifests':pin(a.manifests),'reference':pin(a.reference),'complete_comparisons':pin(out/'complete-comparisons.jsonl.gz'),'elapsed_seconds':time.monotonic()-start,'public_route_qualified':False}
 (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items()if k not in ['full_event_domain_rows','malformed_labels']}),flush=True)
if __name__=='__main__':main()
