#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify native privileged decisions against whole original ledger and SHA."""
from pathlib import Path
from hashlib import sha256
import argparse,copy,gzip,json,os,random,select,struct,subprocess,sys,time
def pack(*v):return struct.pack('<'+'Q'*len(v),*v)
def word(b,at=0):return struct.unpack_from('<Q',b,at)[0]
def pin(b):return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
def encode(v):return json.dumps(v,ensure_ascii=False,separators=(',',':'),allow_nan=False,sort_keys=True).encode()
def request(mode,raw):return b'HPDLQ001'+pack(1,len(raw),mode,0,0,0,0)+raw
def answer(status,first=b'',second=b'',required=0):
 return b'HPDLR001'+pack(status,len(first),len(second),required,0,0,0)+first+second
class Original:
 def __init__(self,path,out):
  self.error=(out/'original.stderr').open('xb');self.child=subprocess.Popen([str(path),str(out/'original-files')],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.error)
 def exact(self,n):
  data=bytearray();deadline=time.monotonic()+180
  while len(data)<n:
   left=deadline-time.monotonic()
   if left<=0 or not select.select([self.child.stdout],[],[],left)[0]:raise TimeoutError('original privileged ledger observer')
   part=os.read(self.child.stdout.fileno(),min(1<<20,n-len(data)))
   if not part:raise AssertionError(('original EOF',self.child.poll(),n,len(data)))
   data.extend(part)
  return bytes(data)
 def call(self,mode,q):
  wire=request(mode,encode(q));self.child.stdin.write(wire);self.child.stdin.flush();head=self.exact(64);assert head[:8]==b'HPDLOR01' and word(head,56)==0
  first,second,canonical,identity,digest=[self.exact(word(head,at))for at in range(16,56,8)]
  assert len(identity)==64 and len(digest)==64
  return word(head,8),first,second,canonical,identity,digest,head+first+second+canonical+identity+digest
 def close(self):
  self.child.stdin.close();code=self.child.wait(timeout=30);self.child.stdout.close();self.error.close();assert code==0
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','manifest','sha-manifest','original','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=False);started=time.monotonic();sys.path.insert(0,str(a.runtime/'scripts'));from hia_native_loader import NativeModule
 identities={}
 for prefix,path in [('policy',a.manifest),('sha',a.sha_manifest)]:
  meta=json.loads(path.read_bytes())
  for label,member in [('manifest',path),('source',path.parent/meta['source']),('image',path.parent/meta['image'])]:identities[prefix+'_'+label]={'path':str(member),**pin(member.read_bytes())}
 identities['original']={'path':str(a.original),**pin(a.original.read_bytes())}
 counts={k:0 for k in ['binding','admission','completion','sha','growth','malformed','buffer','wide']}
 corpus_path=out/'whole-comparisons.bin.gz';corpus=gzip.open(corpus_path,'xb',compresslevel=1);oracle=Original(a.original,out);failed=True
 def retain(label,category,wire,observed,expected,code,got,work):
  info=encode({'label':label,'category':category,'code':code});chunks=[info,wire,observed,expected,got,work]
  corpus.write(b'HPDLCAP1'+pack(*(len(x)for x in chunks)))
  for chunk in chunks:corpus.write(chunk)
  counts[category]+=1
 try:
  with NativeModule(a.manifest,manifest_sha256=identities['policy_manifest']['sha256'])as native,NativeModule(a.sha_manifest,manifest_sha256=identities['sha_manifest']['sha256'])as sha:
   def native_sha(label,raw,expected):
    def step(op,payload,size):
     wire=b'HRCODEC1'+pack(op,0)+payload;code,got,work=sha.invoke_raw(wire,output_capacity=size+17,workspace_capacity=1184+97,output_fill=0xc7,workspace_fill=0xd1)
     retain(label+'-sha-'+str(op),'sha',wire,b'',b'',code,got,work)
     assert code==size and got[size:]==b'\xc7'*17 and work[1184:]==b'\xd1'*97
     return got[:size]
    state=step(3,b'',128)
    for at in range(0,len(raw),1<<20):state=step(4,state+raw[at:at+(1<<20)],128)
    got=step(5,state,32)
    assert got.hex().encode()==expected and got==sha256(raw).digest(),label
   def compare(label,mode,q,wide=False,hash_binding=False):
    status,first,second,canonical,identity,digest,observed=oracle.call(mode,q);wire=request(mode,canonical);expected=answer(status,first,second)
    code,growth,untouched=native.invoke_raw(wire,output_capacity=64+17,workspace_capacity=97,output_fill=0xc7,workspace_fill=0xd1)
    assert code==64 and growth[:16]==b'HPDLR001'+pack(4) and growth[16:32]==bytes(16) and growth[40:64]==bytes(24) and growth[64:]==b'\xc7'*17 and untouched==b'\xd1'*97,(label,'initial-growth',code,growth)
    needed=word(growth,32);assert 65536<=needed<=native.metadata['workspace_capacity']
    retain(label+'-work-growth','growth',wire,observed,b'',code,growth,untouched)
    code,got,work=native.invoke_raw(wire,output_capacity=len(expected)+17,workspace_capacity=needed+97,output_fill=0xc7,workspace_fill=0xd1)
    retain(label,['binding','admission','completion'][mode],wire,observed,expected,code,got,work)
    assert code==64 and got==expected+b'\xc7'*17 and work[needed:]==b'\xd1'*97,(label,mode,code,pin(got),pin(expected),got[:384],expected[:384])
    if hash_binding:
     assert mode==0 and status==3;native_sha(label+'-identity',first,identity);native_sha(label+'-binding',second,digest)
    if wide:counts['wide']+=1
    return wire,expected,needed,work,canonical,digest
   def base(**kw):
    q={'host':'node','action':'restart','key':'stable-key','payload':{'args':[],'ssh_target':'node','timeout':10},'record':None,'digest':'','result':None};q.update(kw);return q
   baseline=compare('binding-baseline',0,base(),hash_binding=True);digest=baseline[5].decode()
   compare('pending-baseline',1,base())
   values=[None,False,True,0,1,-1,18446744073709551615,-9223372036854775808,0.0,-0.0,1.5,1e-100,1e100,'','中文😀\0\n"\\',[],[1,None,{'b':2,'a':1}],{}, {'z':'last','a':1}, {'nested':{'x':[True,False,None]}}]
   for i,v in enumerate(values):
    compare('completion-%d'%i,2,base(result=v))
    compare('payload-%d'%i,1,base(payload=v))
    if isinstance(v,dict):compare('binding-value-%d'%i,0,base(payload=v),hash_binding=True)
   spaces=[9,10,11,12,13,32,133,160,5760,*range(8192,8203),8232,8233,8239,8287,12288]
   near=sorted({max(0,c+d)for c in spaces+[0,28,29,30,31,6158,8203,65279]for d in [-1,0,1]})
   keys=['', 'a\0b', '\0', 'a'*255, 'a'*256, 'a'*257]
   for c in near:
    ch=chr(c);keys.extend([ch,ch+'x', 'x'+ch,ch+'x'+ch])
   for unit in ['a','é','中','😀']:
    for size in range(0,259):
     if size%len(unit.encode())==0:keys.append(unit*(size//len(unit.encode())))
   for i,key in enumerate(keys):compare('key-%d'%i,1,base(key=key))
   names=['',' ', '\0', 'a"b\\c\n', '中文😀', ''.join(chr(c)for c in range(32)), '\u2028\u2029', 'x'*8193]
   for i,host in enumerate(names):
    for j,action in enumerate(names):
     q=base(host=host,action=action)
     compare('names-binding-%d-%d'%(i,j),0,q,hash_binding=True);compare('names-admit-%d-%d'%(i,j),1,q)
   def record(**kw):
    v={'version':2,'host':'node','action':'restart','idempotency_key':'stable-key','request_digest':digest,'state':'entered','result':None};v.update(kw);return v
   for version in range(256):compare('record-version-%d'%version,1,base(record=record(version=version)))
   for field in ['host','action','idempotency_key','request_digest']:
    for val in ['', 'different', '\0', '中文😀', 'x'*257]:
     compare('record-conflict-'+field+'-'+str(len(val)),1,base(record=record(**{field:val})))
   for state in ['entered','observed','','Entered','Observed','unknown','entered\0','observed\0',' entered','observed ','中文😀']:
    for i,value in enumerate(values):compare('record-state-'+state+'-'+str(i),1,base(record=record(state=state,result=value)))
   rng=random.Random(2026120402)
   for i in range(513):
    q=base(host='h'+rng.randbytes(rng.randrange(0,41)).hex(),action='a'+rng.randbytes(rng.randrange(0,41)).hex(),key='k'+rng.randbytes(rng.randrange(0,128)).hex(),payload={'value':rng.randrange(-(1<<63),(1<<64)),'nested':[rng.random(),rng.choice(values)],'str':'中'+chr(rng.randrange(32,127))},result=rng.choice(values))
    mode=i%3;compare('random-%d'%i,mode,q,hash_binding=(mode==0))
   # The serialized original pending/observed record limit is exactly 3 MiB.
   _,pending,_,_,_,_=compare('boundary-size-reference',1,base())
   overhead=len(pending)-64
   for delta in [-1,0,1]:
    host='n'*(3145728-overhead+len('node')+delta)
    compare('pending-limit-%d'%delta,1,base(host=host),wide=True)
   _,observed_record,_,_,_,_=compare('complete-size-reference',2,base(result=''))
   overhead=len(observed_record)-64
   for delta in [-1,0,1]:
    compare('complete-limit-%d'%delta,2,base(result='x'*(3145728-overhead+delta)),wide=True)
   for size in [1048575,1048576,1048577,8388607,8388608,8388609,16777217]:
    compare('wide-payload-%d'%size,0,base(payload={'value':'x'*size}),wide=True,hash_binding=True)
   compare('wide-host-value',1,base(host='x'*134217696),wide=True)
   compare('wide-completion-value',2,base(result=['x'*16777217]),wide=True)
   # A subsequent original read of completed Some(Null) becomes None and is refused.
   compare('observed-null-is-incomplete',1,base(record=record(state='observed',result=None)))
   good,expected,needed,work,canonical,_=compare('buffer-baseline',1,base())
   for cap in list(range(64))+[64,65,len(expected)-1,len(expected),len(expected)+1,len(expected)+97]:
    for wcap in [0,97,needed-1,needed,needed+97]:
     code,got,actual_work=native.invoke_raw(good,output_capacity=cap,workspace_capacity=wcap,output_fill=0xc7,workspace_fill=0xd1)
     if cap<64:want=0xfffffffe;full=b'\xc7'*cap;assert actual_work==b'\xd1'*wcap
     elif wcap<needed:want=64;full=answer(4,required=needed)+b'\xc7'*(cap-64);assert actual_work==b'\xd1'*wcap
     elif cap<len(expected):want=64;full=answer(5,required=len(expected))+b'\xc7'*(cap-64)
     else:want=64;full=expected+b'\xc7'*(cap-len(expected))
     retain('buffer-%d-%d'%(cap,wcap),'buffer',good,b'',full,code,got,actual_work)
     assert code==want and got==full,(cap,wcap,code,want)
     if cap>=64 and wcap>=needed:assert actual_work==work[:wcap]
   malformed=[('short-%d'%i,good[:i],0xffffffff)for i in range(64)]
   for at in [0,8,16,24,32,40,48,56]:
    v=bytearray(good);struct.pack_into('<Q',v,at,word(v,at)^(4 if at==24 else 1));malformed.append(('header-%d'%at,bytes(v),0xffffffff))
   malformed.extend([('trailing-wire',good+b'x',0xffffffff),('truncated-wire',good[:-1],0xffffffff)])
   q=json.loads(canonical)
   for key in q:
    v=copy.deepcopy(q);del v[key];malformed.append(('missing-'+key,request(1,encode(v)),0xffffffff))
   v=copy.deepcopy(q);v['extra']=1;malformed.append(('unknown-field',request(1,encode(v)),0xffffffff))
   for name in ['host','action','key','digest']:
    for value in [None,0,False,{},[]]:
     v=copy.deepcopy(q);v[name]=value;malformed.append(('type-'+name+'-'+str(value),request(1,encode(v)),0xffffffff))
   for value in ['', 'g'*64,'A'*64,'0'*63,'0'*65,'0'*63+'é']:
    v=copy.deepcopy(q);v['digest']=value;malformed.append(('digest-'+str(len(value)),request(1,encode(v)),0xffffffff))
   for field in record():
    v=copy.deepcopy(q);v['record']=record();del v['record'][field];malformed.append(('record-missing-'+field,request(1,encode(v)),0xffffffff))
   for value in [None,True,-1,256,1.5,'2']:
    v=copy.deepcopy(q);v['record']=record(version=value);malformed.append(('record-version-type-'+str(value),request(1,encode(v)),0xffffffff))
   for value in [True,False,0,[], 'record']:
    v=copy.deepcopy(q);v['record']=value;malformed.append(('record-type-'+str(value),request(1,encode(v)),0xffffffff))
   for raw in [b'',b' ',b'\xff',b'{',b'{}x',b'{"x":}',b'["unterminated',b'NaN',b'1e9999',br'"\ud800"']:
    malformed.append(('json-'+raw.hex(),request(1,raw),None))
   malformed.append(('noncanonical-key-order',request(1,json.dumps(dict(reversed(list(q.items()))),ensure_ascii=False,separators=(',',':')).encode()),0xfffffffd))
   for label,wire,want in malformed:
    code,got,actual_work=native.invoke_raw(wire,output_capacity=1024,workspace_capacity=max(needed,131072),output_fill=0xc7,workspace_fill=0xd1)
    retain(label,'malformed',wire,b'',b'\xc7'*1024,code,got,actual_work)
    assert (code in [0xffffffff,0xfffffffd]if want is None else code==want) and got==b'\xc7'*1024,(label,code,want)
  oracle.close();corpus.close()
  for v in identities.values():assert pin(Path(v['path']).read_bytes())=={k:v[k]for k in ['bytes','sha256']}
  report={'schema':'hepta.runtime.host-privileged-ledger-policy.whole-original.v1','passed':True,'counts':counts,'elapsed_seconds':time.monotonic()-started,'identities':identities,'whole_comparison_corpus':pin(corpus_path.read_bytes()),'all_semantic_outputs_original_byte_exact':True,'actual_original_private_filesystem_used':True,'actual_native_sha_vs_original_and_hashlib':True,'full_mutable_buffers_retained':True,'buffer_guard_source_and_tail_unchanged':True,'native_file_decoder_qualified':False,'native_filesystem_shard_and_public_host_qualified':False,'canonical_upstream_Value_precondition':True,'already_original_typed_existing_Record_precondition':True,'source_before_after_equal':True}
  (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report),flush=True);failed=False
 finally:
  if failed:
   corpus.close()
   if oracle.child.poll()is None:oracle.child.terminate();oracle.child.wait(timeout=30)
   oracle.error.close()
if __name__=='__main__':main()
