#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare whole native remote diagnostics with original Rust functions."""
from pathlib import Path
from hashlib import sha256
import argparse,gzip,json,os,random,select,struct,subprocess,sys,time
def pack(*v):return struct.pack('<'+'Q'*len(v),*v)
def word(b,at=0):return struct.unpack_from('<Q',b,at)[0]
def pin(b):return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
def request(mode,status=0,target=b'',stdout=b'',stderr=b'',diagnostic=b''):
 return b'HHSDQ001'+pack(1,mode,status,len(target),len(stdout),len(stderr),len(diagnostic),*([0]*8))+target+stdout+stderr+diagnostic
class Original:
 def __init__(self,path,out):
  self.error=(out/'original.stderr').open('xb');self.child=subprocess.Popen([str(path)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.error)
 def exact(self,n):
  data=bytearray();deadline=time.monotonic()+90
  while len(data)<n:
   left=deadline-time.monotonic()
   if left<=0 or not select.select([self.child.stdout],[],[],left)[0]:raise TimeoutError('original diagnostic observer')
   part=os.read(self.child.stdout.fileno(),min(1<<20,n-len(data)))
   if not part:raise AssertionError(('original EOF',self.child.poll(),n,len(data)))
   data.extend(part)
  return bytes(data)
 def call(self,raw):
  self.child.stdin.write(raw);self.child.stdin.flush();head=self.exact(32);assert head[:8]==b'HHSDOR01'
  diagnostic=self.exact(word(head,16));value=self.exact(word(head,24));return word(head,8),diagnostic,value,head+diagnostic+value
 def close(self):
  self.child.stdin.close();code=self.child.wait(timeout=30);self.child.stdout.close();self.error.close();assert code==0
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','manifest','original','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=False);started=time.monotonic();sys.path.insert(0,str(a.runtime/'scripts'));from hia_native_loader import NativeModule
 manifest_raw=a.manifest.read_bytes();meta=json.loads(manifest_raw);source=a.manifest.parent/meta['source'];source_raw=source.read_bytes();image=a.manifest.parent/meta['image'];image_raw=image.read_bytes();original_raw=a.original.read_bytes()
 counts={k:0 for k in ['lossy','trim','nonzero_remote','invalid_json_envelope','nonzero_process','malformed','buffer','wide']}
 corpus_path=out/'whole-comparisons.bin.gz';corpus=gzip.open(corpus_path,'xb',compresslevel=1);oracle=Original(a.original,out);failed=True
 def retain(label,category,wire,observed,expected,code,got,work):
  info=json.dumps({'label':label,'category':category,'code':code},sort_keys=True).encode();chunks=[info,wire,observed,expected,got,work]
  corpus.write(b'HHSDCAP1'+pack(*(len(x)for x in chunks)))
  for chunk in chunks:corpus.write(chunk)
  counts[category]+=1
 try:
  with NativeModule(a.manifest,manifest_sha256=sha256(manifest_raw).hexdigest())as n:
   def compare(label,mode,status=0,target=b'',stdout=b'',stderr=b'',wide=False,capacity_extra=17,workspace=97):
    raw=request(mode,status,target,stdout,stderr);kind,diagnostic,value,observed=oracle.call(raw)
    wire=request(mode,status,target,stdout,stderr,diagnostic)
    expected=b'HHPORS01'+pack(kind,len(value),0,0,0,0,0)+value
    code,got,work=n.invoke_raw(wire,output_capacity=len(expected)+capacity_extra,workspace_capacity=workspace,output_fill=0xc7,workspace_fill=0xd1)
    category=['','lossy','trim','nonzero_remote','invalid_json_envelope','nonzero_process'][mode]
    retain(label,category,wire,observed,expected,code,got,work)
    assert code==64 and got==expected+b'\xc7'*capacity_extra and work==b'\xd1'*workspace,(label,mode,code,pin(got),pin(expected))
    if wide:counts['wide']+=1
    return wire,observed,expected
   compare('empty-lossy',1);compare('empty-trim',2)
   for size in [1,2]:
    for i in range(256**size):
     raw=i.to_bytes(size,'big')
     compare('exhaustive-%d-%d'%(size,i),1,stdout=raw)
     compare('exhaustive-trim-%d-%d'%(size,i),2,stdout=raw)
   valid=''.join(chr(c)for c in range(0x110000)if not 0xd800<=c<=0xdfff).encode()
   compare('every-unicode-scalar',1,stdout=valid)
   spaces=[9,10,11,12,13,32,133,160,5760,*range(8192,8203),8232,8233,8239,8287,12288]
   near=sorted({max(0,c+d)for c in spaces+[0,28,29,30,31,6158,8203,65279]for d in [-1,0,1]})
   for c in near:
    v=chr(c).encode()
    for label,raw in [('only',v),('left',v+b'x'),('right',b'x'+v),('both',v+b'x'+v),('internal',b'a'+v+b'b')]:
     compare('whitespace-%d-%s'%(c,label),2,stdout=raw)
   boundary=[0,1,9,10,31,32,65,127,128,143,144,159,160,191,192,193,194,223,224,225,236,237,238,239,240,241,243,244,245,254,255]
   for lead in range(224,245):
    for second in boundary:
     for end in [b'',b'\x80',b'\xbf',b'\x7f',b'\x80\x80',b'\xbf\xbf',b'\x80\x7f']:
      raw=bytes([lead,second])+end
      compare('boundary-'+raw.hex(),1,stdout=raw)
   rng=random.Random(20261204)
   for i in range(4097):
    raw=rng.randbytes(rng.randrange(0,4097));compare('random-lossy-%d'%i,1,stdout=raw)
    if i<513:compare('random-trim-%d'%i,2,stdout=b'\xe3\x80\x80'+raw+b'\xc2\xa0')
   targets=[b'',b'host',b'user@host',b'-oProxyCommand=x',b"a'\"\\\n\0", '中文😀\u0085\u2003'.encode()]
   streams=[b'',b'\0',b'\xff',b' \n\t\r',b'\x1cword\x1f',b'\xe2\x82',b'\xe2\x82\xff',b'\xed\xa0\x80',b'\xf4\x90\x80\x80',b'\xe3\x80\x80value\xc2\xa0']
   statuses=[1,9,15,127,128,139,255,256,9<<8,10<<8,99<<8,100<<8,255<<8,0xffffffff]
   for i,status in enumerate(statuses):
    for j,stdout in enumerate(streams):
     for k,stderr in enumerate(streams):
      compare('remote-%d-%d-%d'%(status,j,k),3,status,targets[(i+j+k)%len(targets)],stdout,stderr)
    for k,stderr in enumerate(streams):compare('process-%d-%d'%(status,k),5,status,stderr=stderr)
   invalid=[b'',b' ',b'\xff',b'{}x',b'\xef\xbb\xbf{}',b'"unterminated',b'{"x":}',b'{"x":NaN}',b'[1,]',b'1e9999',b'"\xed\xa0\x80"',b'"\\ud800"',b'[[[',b'trux',b'{"x":1}\n tail']
   for i,raw in enumerate(invalid):
    for j,target in enumerate(targets):compare('json-%d-%d'%(i,j),4,target=target,stdout=raw)
   for size in [8191,8192,8193,1048575,1048576,1048577,8388607,8388608,8388609,16777217]:
    compare('wide-lossy-%d'%size,1,stdout=b'\xff'*size,wide=True)
    compare('wide-trim-%d'%size,2,stdout=b' '*size+b'\xff'+b' '*size,wide=True)
   compare('wide-original-capture-both',3,255<<8,b'h',b'\xff'*(8<<20),b'\xfe'*(8<<20),wide=True)
   compare('wide-original-target',3,23<<8,b'x'*134217696,b'\xff',b'\xfe',wide=True)
   compare('wide-invalid-json-stdout',4,target=b'h',stdout=b' '*((8<<20)-1)+b'x',wide=True)
   good,observed,expected=compare('buffer-baseline',3,23<<8,b'host',b'\xff \n',b'\xe3\x80\x80err\x1c')
   for cap in list(range(64))+[64,65,95,127,len(expected)-1,len(expected),len(expected)+1,len(expected)+97]:
    for wcap in [0,1,8,97]:
     code,got,work=n.invoke_raw(good,output_capacity=cap,workspace_capacity=wcap,output_fill=0xc7,workspace_fill=0xd1)
     if cap<64:want=0xfffffffe;full=b'\xc7'*cap
     elif cap<len(expected):want=0xffffffd0;full=b'HGRWS002'+pack(2,len(expected),0)+b'\xc7'*(cap-32)
     else:want=64;full=expected+b'\xc7'*(cap-len(expected))
     retain('buffer-%d-%d'%(cap,wcap),'buffer',good,observed,full,code,got,work)
     assert code==want and got==full and work==b'\xd1'*wcap,(cap,wcap,code,want)
   malformed=[('short-%d'%i,good[:i])for i in range(128)]
   for at in [0,8,*range(64,128,8)]:
    raw=bytearray(good);raw[at]^=1;malformed.append(('header-%d'%at,bytes(raw)))
   for at in [32,40,48,56]:
    for value in [0,1,256,0xffffffffffffffff]:
     raw=bytearray(good);struct.pack_into('<Q',raw,at,value)
     if bytes(raw)!=good:malformed.append(('extent-%d-%d'%(at,value),bytes(raw)))
   malformed.extend([('extra',good+b'x'),('short-payload',good[:-1]),('mode-zero',request(0)),('mode-six',request(6)),('raw-status-large',request(3,1<<32)),('mode1-status',request(1,1)),('mode1-target',request(1,target=b'x')),('mode2-stderr',request(2,stderr=b'x')),('mode3-success',request(3)),('mode3-diagnostic',request(3,1,diagnostic=b'x')),('mode4-nonzero',request(4,1,diagnostic=b'e')),('mode4-empty-error',request(4)),('mode4-stderr',request(4,stderr=b'x',diagnostic=b'e')),('mode5-success',request(5)),('mode5-target',request(5,1,target=b'h')),('mode5-stdout',request(5,1,stdout=b'x')),('target-utf8',request(3,1,target=b'\xff')),('diagnostic-utf8',request(4,diagnostic=b'\xff'))])
   for label,wire in malformed:
    code,got,work=n.invoke_raw(wire,output_capacity=1024,workspace_capacity=97,output_fill=0xc7,workspace_fill=0xd1)
    retain(label,'malformed',wire,b'',b'\xc7'*1024,code,got,work)
    assert code==0xffffffff and got==b'\xc7'*1024 and work==b'\xd1'*97,(label,code)
  oracle.close();corpus.close()
  assert a.manifest.read_bytes()==manifest_raw and source.read_bytes()==source_raw and image.read_bytes()==image_raw and a.original.read_bytes()==original_raw
  report={'schema':'hepta.runtime.host-remote-diagnostic.whole-original.v1','passed':True,'counts':counts,'elapsed_seconds':time.monotonic()-started,'manifest':pin(manifest_raw),'native_source':pin(source_raw),'native_image':pin(image_raw),'original_binary':pin(original_raw),'whole_comparison_corpus':pin(corpus_path.read_bytes()),'full_mutable_output_and_workspace_equal':True,'all_one_and_two_byte_sequences':True,'all_valid_unicode_scalars':True,'whole_original_decode_remote_json':True,'whole_original_process_rpc_transport_fixture':True,'mode4_parser_diagnostic_supplied_by_original':True,'native_json_parser_integration_qualified':False,'actual_public_host_qualified':False,'source_before_after_equal':True}
  (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report),flush=True);failed=False
 finally:
  if failed:
   corpus.close()
   if oracle.child.poll()is None:oracle.child.terminate();oracle.child.wait(timeout=30)
   oracle.error.close()
if __name__=='__main__':main()
