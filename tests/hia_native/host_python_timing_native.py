#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Whole-byte binary64 controls against the actual CPython C API and float operations."""
from pathlib import Path
from hashlib import sha256
import argparse,ctypes,gzip,json,math,random,struct,sys,time
PACK=lambda xs:struct.pack('<'+'Q'*len(xs),*xs)
WORD=lambda s:int.from_bytes(s.encode(),'little')
BITS=lambda v:struct.unpack('<Q',struct.pack('<d',v))[0]
FLOAT=lambda v:struct.unpack('<d',struct.pack('<Q',v))[0]
MAX=2**64-1
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','manifest','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(a.runtime/'scripts'))
 from hia_native_loader import NativeModule
 module=NativeModule(a.manifest,manifest_sha256=sha256(a.manifest.read_bytes()).hexdigest())
 source=module.source_path.read_bytes();clock=ctypes.pythonapi.PyTime_AsSecondsDouble;clock.argtypes=[ctypes.c_int64];clock.restype=ctypes.c_double
 archive=gzip.open(a.output/'complete-cases-and-buffers.bin.gz','xb',compresslevel=1);digest=sha256();counts=[0]*5
 sb=ctypes.create_string_buffer(80);ob=ctypes.create_string_buffer(80);wb=ctypes.create_string_buffer(16);started=time.monotonic()
 def check(op,x,y=0):
  if op==0:answer=clock(x)
  elif op==1:answer=FLOAT(x)+FLOAT(y)
  elif op==2:answer=FLOAT(x)-FLOAT(y)
  elif op==3:answer=FLOAT(x)*1000.0
  else:
   answer=math.ceil(FLOAT(x))
   if answer>=2**64:answer=None
  expected=None if answer is None or(op<4 and not math.isfinite(answer))else(answer if op==4 else BITS(answer))
  raw=PACK([WORD('HPTMQ001'),1,op,x,y,0,0,0]);ctypes.memmove(sb,raw+b'\xc7'*16,80);ctypes.memset(ob,0xa5,80);ctypes.memset(wb,0x5a,16)
  code=module._entry(sb,64,ob,64,wb,0);output=ob.raw[:64]
  assert sb.raw==raw+b'\xc7'*16 and ob.raw[64:]==b'\xa5'*16 and wb.raw==b'\x5a'*16
  wanted=b'\xa5'*64 if expected is None else PACK([WORD('HPTMR001'),1,expected,0])+b'\xa5'*32
  blob=PACK([code])+raw+output+wb.raw;archive.write(blob);digest.update(blob);counts[op]+=1
  if code!=(0xffffffff if expected is None else 32)or output!=wanted:
   failure={'op':op,'x':x,'y':y,'x_float':None if op==0 else FLOAT(x).hex(),'y_float':None if op==0 else FLOAT(y).hex(),'code':code,'expected':expected,'actual':list(struct.unpack('<8Q',output)),'case_index':sum(counts)}
   (a.output/'failure.json').write_text(json.dumps(failure,sort_keys=True,indent=2)+'\n');raise AssertionError(failure)
 try:
  rng=random.Random(0x4850544d)
  ns={0,1,999999999,1000000000,1000000001,2**63-1}
  for bit in range(64):
   for delta in range(-65,66):
    v=2**bit+delta
    if 0<=v<2**63:ns.add(v)
  for value in[1,2,3,15,17,10**3,10**6,2**31,2**32,9007199254]:
   for delta in range(-128,129):
    v=value*10**9+delta
    if 0<=v<2**63:ns.add(v)
  for _ in range(40000):ns.add(rng.randrange(2**63))
  for sec in range(2**32,2**32+1001):ns.add(sec*10**9)
  for v in sorted(ns):check(0,v)
  fractions=[0,1,2,3,2**51-1,2**51,2**51+1,2**52-3,2**52-2,2**52-1]
  values=[(e<<52)|f for e in range(2047)for f in fractions]
  for value in values:
   check(1,value,0);check(2,value,value);check(3,value);check(4,value)
   for delta in[-1,1]:
    b=value+delta
    if 0<=b<0x7ff0000000000000:check(2,value,b)
  for _ in range(30000):
   x=rng.randrange(0x7ff0000000000000);y=rng.randrange(0x7ff0000000000000)
   check(1,x,y);check(2,x,y)
  # Every relevant timeout boundary is also tested after actual PyTime conversion.
  for _ in range(12000):
   start=rng.randrange(2**63-20_000_000_000);delta=rng.choice([0,1,2,999999999,1000000000,2999999999,3000000000,3000000001,14999999999,15000000000,15000000001])
   t=BITS(clock(start));deadline=BITS(clock(start)+15.0);now=BITS(clock(start+delta))
   check(1,t,BITS(15.0));check(2,deadline,now)
   remaining=FLOAT(deadline)-FLOAT(now)
   if remaining>0:check(3,BITS(min(3.0,remaining)));check(4,BITS(min(3.0,remaining)*1000.0))
  assert module.source_path.read_bytes()==source
  report={'schema':'hepta.runtime.host-python-timing.native.v1','passed':True,'calls':sum(counts),'counts':counts,'actual_CPython_PyTime_AsSecondsDouble_oracle':True,'positive_finite_binary64_all_exponent_classes_and_mantissa_edges':True,'complete_source_output_and_zero_workspace_with_guards_retained':True,'source_sha256':sha256(source).hexdigest(),'manifest_sha256':module.manifest_sha256,'image_sha256':module.metadata['image_sha256'],'corpus_sha256':digest.hexdigest(),'elapsed_seconds':time.monotonic()-started,'subprocess_and_service_integration_qualified':False}
  (a.output/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report),flush=True)
 finally:archive.close();module.close()
if __name__=='__main__':main()
