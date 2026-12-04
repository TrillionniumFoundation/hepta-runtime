#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Whole original Command and native SSH-frame qualification; no public activation."""
from pathlib import Path
from hashlib import sha256
import argparse,gzip,json,os,random,select,struct,subprocess,sys,time
def pin(b):return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
def pack(*v):return struct.pack('<'+'Q'*len(v),*v)
def vector(items):return b''.join(pack(len(x))+x+b'\0' for x in items)
def request(target,remote,env=()):
 e=vector(env)
 return b'HHSCQ001'+pack(len(target),len(remote),len(e),len(env),0,0,0)+target+remote+e
def word(b,at=0):return struct.unpack_from('<Q',b,at)[0]
class Original:
 def __init__(self,path,output):
  self.error=(output/'original.stderr').open('xb')
  self.child=subprocess.Popen([str(path),'--binary'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.error)
 def exact(self,n):
  data=bytearray();deadline=time.monotonic()+60
  while len(data)<n:
   left=deadline-time.monotonic()
   if left<=0 or not select.select([self.child.stdout],[],[],left)[0]:raise TimeoutError('original Command observation')
   part=os.read(self.child.stdout.fileno(),min(1048576,n-len(data)))
   if not part:raise AssertionError(('original observer EOF',self.child.poll(),n,len(data)))
   data.extend(part)
  return bytes(data)
 def call(self,target,remote):
  raw=json.dumps({'target':target.decode(),'remote':remote.decode()},ensure_ascii=False,separators=(',',':')).encode()+b'\n'
  self.child.stdin.write(raw);self.child.stdin.flush()
  header=self.exact(32);assert header[:8]==b'HHSOR001' and word(header,24)==1
  program=self.exact(word(header,8));parts=[header,program];args=[]
  for unused in range(word(header,16)):
   size=self.exact(8);value=self.exact(word(size));parts.extend([size,value]);args.append(value)
  return program,args,b''.join(parts)
 def close(self):
  self.child.stdin.close();code=self.child.wait(timeout=30);self.child.stdout.close();self.error.close();assert code==0,code
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['runtime','manifest','original','output']:p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();r=a.runtime;out=a.output;out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 sys.path.insert(0,str(r/'scripts'));from hia_native_loader import NativeModule
 meta=json.loads(a.manifest.read_bytes());source=a.manifest.parent/meta['source']
 if not source.exists():source=Path(meta['source'])
 manifest_before=a.manifest.read_bytes();source_before=source.read_bytes();original_before=a.original.read_bytes()
 counts={'whole_original_command':0,'valid_native_frame':0,'nul_spawn_preparation':0,'malformed':0,'buffers':0,'wide':0}
 corpus_path=out/'whole-corpus.bin.gz';corpus=gzip.open(corpus_path,'xb',compresslevel=1);rows=[]
 def record(label,wire,observed,expected,code,output,work,category):
  info={'label':label,'category':category,'native_code':code}
  head=json.dumps(info,sort_keys=True).encode()
  chunks=[head,wire,observed,expected,output,work]
  corpus.write(b'HHSCAP01'+pack(*(len(x)for x in chunks)))
  for x in chunks:corpus.write(x)
  rows.append({'label':label,'category':category,'native_code':code,'input':pin(wire),'original':pin(observed),'output':pin(output),'work':pin(work)})
 def invoke(n,wire,capacity,work=97):
  code,got,w=n.invoke_raw(wire,output_capacity=capacity,workspace_capacity=work,output_fill=0xc7,workspace_fill=0xd1)
  assert w==b'\xd1'*work,('workspace mutated',code)
  return code,got,w
 oracle=Original(a.original,out)
 try:
  with NativeModule(a.manifest,manifest_sha256=sha256(manifest_before).hexdigest()) as n:
   def compare(label,target,remote,env=(),wide=False):
    program,args,observed=oracle.call(target,remote);counts['whole_original_command']+=1
    assert program==b'ssh' and args[-2:]==[b'<string-with-nul>' if b'\0' in x else x for x in [target,remote]]
    wire=request(target,remote,env)
    if b'\0' in target+remote:
     expected=b'HRWRR001'+pack(1,205,22,0,0,0,0);counts['nul_spawn_preparation']+=1
    else:
     payload=program+b'\0'+vector([program,*args])+vector(env)
     frame=b'HSDCMD01'+pack(3,len(args)+1,len(env),7,64+len(payload),0,0)+payload
     expected=b'HRWRR001'+pack(0,len(frame),0,0,0,0,0)+frame;counts['valid_native_frame']+=1
    code,got,w=invoke(n,wire,len(expected)+17)
    record(label,wire,observed,expected,code,got,w,'wide' if wide else 'valid')
    assert code==64 and got==expected+b'\xc7'*17,(label,code,pin(got),pin(expected))
    if wide:counts['wide']+=1
   samples=['','h','localhost','user@host','ssh://qq@127.0.0.1:2222','-oProxyCommand=x','a b\tc\n','a\'"\\$()'+chr(96)+';|&','中文😀','\u0085\u00a0\u2003\u2028\u3000','\x01\x1f\x7f']
   for ti,t in enumerate(samples):
    for ri,remote in enumerate(samples):compare('pair-%d-%d'%(ti,ri),t.encode(),remote.encode())
   rng=random.Random(20261204);alphabet=['a','Z','/',' ',':','\n','\t',"'","'",'\\','\u0085','中','😀']
   for i in range(257):
    t=''.join(rng.choice(alphabet)for unused in range(rng.randrange(1,1025))).encode()
    remote=''.join(rng.choice(alphabet)for unused in range(rng.randrange(0,2049))).encode()
    compare('generated-%d'%i,t,remote)
   environments=[[],[b''],[b'A=1'],[b'A=1',b'A=2'],[b'=',b'x'],[b'\xff=\xfe',b'K=\x80\x81'],[b'A='+bytes(range(1,256))],
    [b'Q='+b'x'*65537],[str(i).encode()+b'=v' for i in range(4097)]]
   for i,env in enumerate(environments):compare('environment-%d'%i,b'h',b'cat',env)
   for i,(t,remote)in enumerate([(b'\0',b'x'),(b'h',b'\0'),(b'a\0b',b'c\0d'),(b'\0',b'\0')]):compare('nul-%d'%i,t,remote)
   for size in [8191,8192,8193,1048575,1048576,1048577,8388607,8388608,8388609,16777217,134217696]:
    compare('wide-target-%d'%size,b'x'*size,b'cat',wide=True)
    compare('wide-command-%d'%size,b'h',b'x'*size,wide=True)
   good=request(b'h',b'r',[b'A=x'])
   malformed=[]
   for length in range(64):malformed.append(('short-%d'%length,good[:length]))
   for at in [0,40,48,56]:
    b=bytearray(good);b[at]^=1;malformed.append(('reserved-%d'%at,bytes(b)))
   for at in [8,16,24,32]:
    for value in [0,1,2,255,(1<<64)-1]:
     b=bytearray(good);struct.pack_into('<Q',b,at,value)
     if bytes(b)!=good:malformed.append(('size-%d-%d'%(at,value),bytes(b)))
   malformed.extend([('extra',good+b'\0'),('truncated-vector',good[:-1])])
   for t in [b'\x80',b'\xc0\x80',b'\xed\xa0\x80',b'\xf4\x90\x80\x80',b'\xe2\x82',b'\xff']:
    malformed.extend([('target-utf8-'+t.hex(),request(t,b'r')),('remote-utf8-'+t.hex(),request(b'h',t))])
   malformed.extend([('env-nul',request(b'h',b'r',[b'A=\0'])),('env-terminator',request(b'h',b'r',[b'A=x'])[:-1]+b'x')])
   for label,wire in malformed:
    code,got,w=invoke(n,wire,512)
    record(label,wire,b'',b'\xc7'*512,code,got,w,'malformed')
    assert code==0xffffffff and got==b'\xc7'*512,(label,code)
    counts['malformed']+=1
   for capacity in range(64):
    code,got,w=invoke(n,good,capacity)
    record('capacity-%d'%capacity,good,b'',b'\xc7'*capacity,code,got,w,'buffers')
    assert code==0xfffffffe and got==b'\xc7'*capacity;counts['buffers']+=1
   program,args,observed=oracle.call(b'h',b'r')
   payload=program+b'\0'+vector([program,*args])+vector([b'A=x'])
   frame=b'HSDCMD01'+pack(3,len(args)+1,1,7,64+len(payload),0,0)+payload
   expected=b'HRWRR001'+pack(0,len(frame),0,0,0,0,0)+frame
   for capacity in [64,65,95,127,len(expected)-1,len(expected),len(expected)+1,len(expected)+97]:
    for work in [0,1,8,97]:
     code,got,w=invoke(n,good,capacity,work)
     growth=b'HGRWS002'+pack(2,len(expected),0)
     full=growth+b'\xc7'*(capacity-32)if capacity<len(expected)else expected+b'\xc7'*(capacity-len(expected))
     record('capacity-%d-work-%d'%(capacity,work),good,observed,full,code,got,w,'buffers')
     assert code==(0xffffffd0 if capacity<len(expected)else 64)and got==full,(capacity,work,code)
     counts['buffers']+=1
  oracle.close();corpus.close()
  assert a.manifest.read_bytes()==manifest_before and source.read_bytes()==source_before and a.original.read_bytes()==original_before
  report={'schema':'hepta.runtime.host-ssh-command.whole-original.v1','passed':True,'counts':counts,'cases':len(rows),'manifest':pin(manifest_before),'native_source':pin(source_before),'original_binary':pin(original_before),'complete_original_command_argv_program_observed':True,'raw_non_utf8_environment_preserved':True,'original_three_pipes_flags':7,'full_mutable_buffers_retained':True,'complete_original_and_native_corpus':pin(corpus_path.read_bytes()),'source_before_after_equal':True,'actual_network_session_qualified':False,'actual_public_host_qualified':False,'elapsed_seconds':time.monotonic()-started,'cases_detail':rows}
  (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
  print(json.dumps({k:report[k]for k in ['passed','counts','cases','elapsed_seconds','complete_original_and_native_corpus']}),flush=True)
 except BaseException:
  corpus.close()
  if oracle.child.poll()is None:oracle.child.terminate();oracle.child.wait(timeout=10)
  oracle.child.stdin.close();oracle.child.stdout.close();oracle.error.close()
  raise
if __name__=='__main__':main()
