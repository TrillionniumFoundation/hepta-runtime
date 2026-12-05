#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check complete original controller wire and capability production in HIA."""
from pathlib import Path
import argparse,ctypes,hashlib,json,struct,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'scripts'))
from hia_native_loader import NativeModule
SHA=lambda b:hashlib.sha256(b).hexdigest()
def make(args=b'{}',host=b'{}',caps=b'',state=b'/state',env=()):
 bank=b'HPRBANK1'+struct.pack('<QQQ',1,13,64)+bytes(range(32))
 records=[struct.pack('<QQQ32sQ',i,1000+i,4096+i,hashlib.sha256(bytes([i])).digest(),0)for i in range(13)]
 bank+=b''.join(records)
 request=struct.pack('<8s9Q',b'HPRWQ001',1,len(args),len(host),len(caps),len(state),2,3,1,0)+args+host+caps+state
 environment=b''.join(struct.pack('<Q',len(x))+x+b'\0'for x in env)
 source=struct.pack('<8s15Q',b'HPRFPQ01',1,123,3,4,5,len(request),len(env),len(environment),*([0]*7))+bank+request+environment
 program=b'hia-process-controller'
 command_body=program+b'\0'+struct.pack('<Q',len(program))+program+b'\0'+environment
 command=struct.pack('<8s7Q',b'HSDCMD01',len(program),1,len(env),7,64+len(command_body),0,0)+command_body
 parts=[args,host,b'{}',caps or b'{}',b'"process_start"',state,bytes(range(32)).hex().encode()]
 business=struct.pack('<8s8Q',b'HPRJB001',*map(len,parts),1)+b''.join(parts)
 stdin=struct.pack('<8s7Q',b'HIAMBI01',len(business),123,(1<<64)-1,12,0,0,14)+b''.join(records[1:])+struct.pack('<8s3Q',b'HIAOWN03',3,4,5)+business
 cap=struct.pack('<8s3Q',b'HPEXFD01',1000,15,0)+struct.pack('<15Q',*range(1001,1013),3,4,5)
 expected=struct.pack('<8s7Q',b'HPRFPR01',len(command),len(stdin),len(cap),64,len(command)+len(stdin)+len(cap),0,0)+command+stdin+cap
 return source,expected
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--manifest',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic();rows=[];guard=bytes(range(32))
 report=dict(schema='hepta.runtime.process-hub-frames.native.v1',status='RUNNING',public_process_business=False)
 with NativeModule(a.manifest,manifest_sha256=SHA(a.manifest.read_bytes()))as m:
  def check(label,source,cap,code,payload):
   ib=ctypes.create_string_buffer(guard+source+guard,len(source)+64);ob=ctypes.create_string_buffer(guard+b'\xc7'*cap+guard,cap+64);wb=ctypes.create_string_buffer(guard+b'\xd1'*17+guard,81)
   before_i=ib.raw;before_w=wb.raw
   returned=int(m._entry(ctypes.byref(ib,32),len(source),ctypes.byref(ob,32),cap,ctypes.byref(wb,32),17))
   assert returned==code and ib.raw==before_i and wb.raw==before_w and ob.raw==guard+payload+b'\xc7'*(cap-len(payload))+guard,(label,returned,code)
   rows.append(dict(name=label,input_bytes=len(source),input_sha256=SHA(source),output_capacity=cap,returned=returned,full_output_sha256=SHA(ob.raw),complete_workspace_unchanged=True,complete_input_unchanged=True))
  try:
   cases=[]
   for args in [b'{}',b'{"host":"x"}','{"host":"中🙂","stdin":"line\\n"}'.encode()]:
    for caps in [b'',b'{}',b'{"experimental":{"v":true}}']:
     for env in [(),(b'X=a',),(b'',b'X=\xff\x80',b'KEY=a=b')]:cases.append(make(args=args,caps=caps,env=env,state='/任务/🙂'.encode()))
   for i,(source,wanted)in enumerate(cases):
    check('complete-'+str(i),source,len(wanted)+37,64,wanted)
   source,wanted=make(env=(b'PATH=/usr/bin',))
   for cap in [0,1,31,32,63,64,len(wanted)-1,len(wanted),len(wanted)+37]:
    if cap<32:check('output-'+str(cap),source,cap,0xfffffffe,b'')
    elif cap<len(wanted):check('output-'+str(cap),source,cap,0xffffffd0,struct.pack('<8s3Q',b'HGRWS002',2,len(wanted),0))
    else:check('output-'+str(cap),source,cap,64,wanted)
   bad=[('truncated',source[:-1]),('trailing',source+b'x'),('empty',b'')]
   def word(at,value):b=bytearray(source);struct.pack_into('<Q',b,at,value);return bytes(b)
   for at,value in [(0,0),(8,2),(16,0),(16,1<<32),(24,2),(32,3),(40,1000),(48,79),(48,1<<63),(56,2),(64,1<<63),(72,1),(120,1),(128,0),(136,2),(144,12),(152,63),(192,1),(200,2),(208,0),(248,1),(264,1000),(1024,0),(1032,2),(1040,1<<63),(1072,0),(1080,2),(1088,2),(1096,1)]:
    bad.append(('word-'+str(at)+'-'+str(value),word(at,value)))
   modified=bytearray(source);modified[-2]=0;bad.append(('embedded-env-nul',bytes(modified)))
   for name,wire in bad:check(name,wire,len(wanted)+32,0xffffffff,b'')
   for size in [1048577,9437185,33554433]:
    source,wanted=make(args=b'{"host":"x"}',host=b'{"ssh_target":"'+b'x'*size+b'"}',env=(b'BINARY=\xff',))
    check('wide-host-'+str(size),source,len(wanted),64,wanted)
    check('wide-host-short-'+str(size),source,32,0xffffffd0,struct.pack('<8s3Q',b'HGRWS002',2,len(wanted),0))
   report.update(status='PASS',controls=len(rows),cases=rows,elapsed_seconds=time.monotonic()-start,manifest_sha256=SHA(a.manifest.read_bytes()),whole_original_controller_wire_equal=True,no_new_host_byte_cap=True)
  except BaseException as e:report.update(status='FAILED',error=repr(e),traceback=traceback.format_exc(),cases=rows);raise
  finally:(a.output/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(json.dumps({k:v for k,v in report.items()if k!='cases'}),flush=True)
if __name__=='__main__':main()
