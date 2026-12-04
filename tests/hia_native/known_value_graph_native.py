#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare the complete known-Value formatter against the original locked Rust serializer."""
from pathlib import Path
import argparse,collections,ctypes,hashlib,json,random,struct,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule,NativeRejected
from tests.hia_native.json_native_cases import numeric_cases,value_cases
from tests.hia_native.span_raw_value_cases import leaf_cases,large_cases
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
SHA=lambda x:hashlib.sha256(x).hexdigest()
def graph(value):
 nodes=[];data=bytearray()
 def add(v,key=None):
  index=len(nodes);node=[0,0,0,0,0,0,0,0];nodes.append(node)
  if key is not None:
   b=key.encode();node[5:7]=[len(data),len(b)];data.extend(b)
  if v is None:pass
  elif type(v)is bool:node[0:2]=[1,int(v)]
  elif type(v)is int:node[0:2]=[2 if v<0 else 3,v&((1<<64)-1)]
  elif type(v)is tuple and v[0]=="f64":node[0:2]=[4,v[1]]
  elif type(v)is str:
   b=v.encode();node[0:3]=[5,len(data),len(b)];data.extend(b)
  elif type(v)is list:
   node[0]=6;node[2]=len(v)
   for x in v:add(x)
  elif type(v)is dict:
   node[0]=7;node[2]=len(v)
   for k,x in v.items():add(x,k)
  else:raise TypeError(v)
  node[3]=len(nodes)
 add(value)
 return b"HJVGRQ01"+PACK(1,0,len(nodes),0,len(data),0,0)+b"".join(PACK(*v)for v in nodes)+data
def raw_frame(value,mode=1):return b"HJVRAW01"+PACK(mode,len(value))+value
def request_mode(request,mode):return request[:16]+PACK(mode)+request[24:]
class Caller:
 def __init__(self,module):self.module=module;self.out=4096;self.work=65536;self.session=module.session(output_capacity=self.out,workspace_capacity=self.work);self.calls=0;self.grows=0
 def close(self):self.session.close()
 def __call__(self,wire):
  while True:
   self.calls+=1
   try:head=self.session(wire)
   except NativeRejected as e:
    if e.code!=0xffffffd0:raise
    h=ctypes.string_at(self.session._output,32);magic,kind,needed,reserved=struct.unpack("<8sQQQ",h)
    assert magic==b"HGRWS002"and kind in [1,2]and reserved==0
    if kind==1:assert needed>self.work;self.work=needed
    else:assert needed>self.out;self.out=needed
    self.grows+=1;self.session.close();self.session=self.module.session(output_capacity=self.out,workspace_capacity=self.work);continue
   assert len(head)==64 and head[:8]==b"HJVPRS01"
   size=struct.unpack_from("<Q",head,16)[0];assert size<=self.out-64
   body=ctypes.string_at(ctypes.addressof(self.session._output)+64,size)
   return head,body
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["manifest","oracle","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic();rows=[];nonfinite=[]
 for label,wire in numeric_cases():
  op=struct.unpack_from("<Q",wire,8)[0]
  if op==3:
   bits=struct.unpack_from("<Q",wire,24)[0]
   if (bits>>52)&2047==2047:nonfinite.append(bits);continue
   rows.append(("original-"+label,graph(("f64",bits)),False))
  else:rows.append(("original-"+label,raw_frame(wire[24:]),True))
 for label,wire,_ in value_cases():rows.append(("original-"+label,raw_frame(wire[24:]),True))
 for label,wire,_,_ in [*leaf_cases(),*large_cases()]:
  mode=2 if wire[:8]==b"HJSMS002"else 1;rows.append(("retained-rawvalue-"+label,raw_frame(wire[24:],mode),True))
 extra=[None,False,True,0,1,(1<<64)-1,-1,-(1<<63),"",[],{},{"$serde_json::private::RawValue":"invalid"},{"z":1,"$serde_json::private::RawValue":"[1]"},{"":{},"\0":"\0\b\f\n\r\t\"\\"},{"z":[{},[]],"a":{"雪":1,"é":2,"a":3,"😀":4}}]
 for boundary in [-(1<<63),0,(1<<63)-1,(1<<64)-1]:
  for delta in range(-3,4):
   n=boundary+delta
   if -(1<<63)<=n<(1<<64):extra.append(n)
 rng=random.Random(0x56414c5052455454)
 keys=["", "\0", "a", "a\0", "aa", "z", "é", "雪", "\ue000", "😀", "\U0010ffff"]
 for _ in range(64):
  rng.shuffle(keys);extra.append({k:[i,("f64",0x8000000000000000),{"z":True,"a":None}]for i,k in enumerate(keys)})
 for i,v in enumerate(extra):rows.append(("explicit-known-"+str(i),graph(v),False))
 for depth in [1,2,126,127,128,129,253,256,512]:
  v=None
  for _ in range(depth):v=[v]
  rows.append(("explicit-known-depth-"+str(depth),graph(v),False))
 rows.append(("explicit-known-wide-9MiB",graph("x"*(9<<20)+"\0雪🙂"),False))
 rows.append(("explicit-known-wide-escaping",graph("\0"*((2<<20)+1)),False))
 wire=b"".join(PACK(len(req))+req for _,req,_ in rows);(a.output/"oracle-input.bin").write_bytes(wire)
 original=subprocess.run([str(a.oracle)],input=wire,capture_output=True,check=True,timeout=120);assert not original.stderr
 (a.output/"oracle-output.bin").write_bytes(original.stdout);cursor=0;categories=collections.Counter();results=[];controls=[];valid=errors=0
 with NativeModule(a.manifest,manifest_sha256=SHA(a.manifest.read_bytes()))as module:
  native=Caller(module)
  try:
   for index,(label,request,raw)in enumerate(rows):
    status,gsize,csize,psize=struct.unpack_from("<QQQQ",original.stdout,cursor);cursor+=32
    g=original.stdout[cursor:cursor+gsize];cursor+=gsize
    compact=original.stdout[cursor:cursor+csize];cursor+=csize
    pretty=original.stdout[cursor:cursor+psize];cursor+=psize
    if status:
     assert status==1 and raw and not gsize and not csize;errors+=1
     results.append(dict(index=index,category=label,status="ORIGINAL_VALUE_ADMISSION_REFUSAL",diagnostic_sha256=SHA(pretty)));continue
    target=g if raw else request;assert len(target)>=128 and target[:8]==b"HJVGRQ01"
    for mode,wanted in [(0,compact),(1,pretty)]:
     head,body=native(request_mode(target,mode))
     assert head==b"HJVPRS01"+PACK(mode,len(wanted),struct.unpack_from("<Q",target,24)[0],0,0,0,0),(index,label,mode,"header",head)
     assert body==wanted,(index,label,mode,"serializer",body[:200],wanted[:200],len(body),len(wanted))
    valid+=1;categories[label]+=1
    results.append(dict(index=index,category=label,status="PASS",input_sha256=SHA(target),compact_sha256=SHA(compact),pretty_sha256=SHA(pretty),compact_bytes=len(compact),pretty_bytes=len(pretty)))
    if label.startswith("explicit-known-wide")or label.startswith("explicit-known-depth"):print("VALUE_FRONTIER",label,len(pretty),flush=True)
   assert cursor==len(original.stdout)
   total_calls=native.calls;growths=native.grows
  finally:native.close()
  malformed=[]
  seed=graph({"b":[None,True],"a":"text"})
  malformed.extend(seed[:i]for i in range(64))
  for at,value in [(0,0),(8,0),(8,2),(16,2),(24,0),(24,(1<<64)-1),(32,1),(40,(1<<64)-1),(48,1),(56,1),(64,9),(72,1),(80,3),(88,0),(88,100),(96,1),(104,1),(112,1),(120,1)]:
   b=bytearray(seed);struct.pack_into("<Q",b,at,value);malformed.append(bytes(b))
  malformed.extend([seed[:-1],seed+b"x"])
  for bits in nonfinite:malformed.append(graph(("f64",bits)))
  for raw in [b"\xff",b"\xc0\x80",b"\xed\xa0\x80",b"\xf4\x90\x80\x80"]:
   b=bytearray(graph("x"*len(raw)));b[-len(raw):]=raw;malformed.append(bytes(b))
  duplicate=bytearray(graph({"a":None,"b":False}));struct.pack_into("<QQ",duplicate,64+2*64+40,0,1);malformed.append(bytes(duplicate))
  wrong_count=bytearray(graph([None]));struct.pack_into("<Q",wrong_count,80,0);malformed.append(bytes(wrong_count))
  invalid_span=bytearray(graph("x"));struct.pack_into("<Q",invalid_span,72,2);malformed.append(bytes(invalid_span))
  scalar_end=bytearray(graph([None]));struct.pack_into("<Q",scalar_end,64+64+24,1);malformed.append(bytes(scalar_end))
  for i,request in enumerate(malformed):
   code,out,work=module.invoke_raw(request,output_capacity=4096,workspace_capacity=65536,output_fill=0xc7,workspace_fill=0xd1)
   assert code==0xffffffff and out==b"\xc7"*4096,("malformed",i,hex(code),request[:128])
   controls.append(dict(category="malformed-known-graph",index=i,code=code,status="PASS"))
  known=graph({"é":[1,-1,None],"a":"\0\n😀"});count=struct.unpack_from("<Q",known,24)[0];data=struct.unpack_from("<Q",known,40)[0];required=((16384+data+15)&~15)+count*24
  reference=Caller(module)
  try:head,body=reference(request_mode(known,1))
  finally:reference.close()
  extent=64+len(body)
  for outcap in [0,1,31,32,63,extent-1,extent,extent+37]:
   for workcap in [0,1,required-1,required,required+29]:
    code,out,work=module.invoke_raw(request_mode(known,1),output_capacity=outcap,workspace_capacity=workcap,output_fill=0xc7,workspace_fill=0xd1)
    if outcap<32:assert code==0xfffffffe and out==b"\xc7"*outcap and work==b"\xd1"*workcap
    elif workcap<required:assert code==0xffffffd0 and out==b"HGRWS002"+PACK(1,required,0)+b"\xc7"*(outcap-32) and work==b"\xd1"*workcap
    elif outcap<extent:assert code==0xffffffd0 and out==b"HGRWS002"+PACK(2,extent,0)+b"\xc7"*(outcap-32)
    else:assert code==64 and out==head+body+b"\xc7"*(outcap-extent)
    assert work[required:]==b"\xd1"*max(0,workcap-required)
    controls.append(dict(category="complete-buffer-boundary",output=outcap,workspace=workcap,code=code,status="PASS"))
 report=dict(schema="hepta.runtime.known-value-graph.native.v1",status="PASS",input_cases=len(rows),complete_original_known_values=valid,original_value_admission_refusals=errors,nonfinite_typed_refusals=len(nonfinite),whole_buffer_controls=len(controls),native_calls=total_calls,growths=growths,original_oracle_sha256=SHA(a.oracle.read_bytes()),manifest_sha256=SHA(a.manifest.read_bytes()),input_corpus_sha256=SHA(wire),original_output_corpus_sha256=SHA(original.stdout),original_corpora={n:SHA((ROOT/"tests/hia_native"/n).read_bytes())for n in ["json_native_cases.py","span_raw_value_cases.py"]},scope="Known Value serializer only; original raw Value/Map admission retained in Rust observer, not claimed as native parser",public_process_business=False,elapsed_seconds=time.monotonic()-start,cases=results,controls=controls)
 (a.output/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k not in ["cases","controls"]}),flush=True)
if __name__=="__main__":main()
