#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Full binary64 multiplication and actual CPython C timeout-conversion controls."""
from pathlib import Path
from hashlib import sha256
import argparse,ctypes,gzip,json,math,random,struct,sys,time
PACK=lambda xs:struct.pack('<'+'Q'*len(xs),*xs)
WORD=lambda s:int.from_bytes(s.encode(),'little')
BITS=lambda v:struct.unpack('<Q',struct.pack('<d',v))[0]
FLOAT=lambda v:struct.unpack('<d',struct.pack('<Q',v))[0]
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','manifest','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(a.runtime/'scripts'))
 from hia_native_loader import NativeModule
 module=NativeModule(a.manifest,manifest_sha256=sha256(a.manifest.read_bytes()).hexdigest());source=module.source_path.read_bytes()
 convert=ctypes.pythonapi._PyTime_FromSecondsObject;convert.argtypes=[ctypes.POINTER(ctypes.c_int64),ctypes.py_object,ctypes.c_int];convert.restype=ctypes.c_int
 archive=gzip.open(a.output/'complete-cases-and-buffers.bin.gz','xb',compresslevel=1);digest=sha256();counts=[0,0];controls=0;started=time.monotonic()
 sb=ctypes.create_string_buffer(96);ob=ctypes.create_string_buffer(80);wb=ctypes.create_string_buffer(16)
 def invoke(raw,outsize,expected_code,expected_output):
  padded=raw+b'\xc7'*(96-len(raw));ctypes.memmove(sb,padded,96);ctypes.memset(ob,0xa5,80);ctypes.memset(wb,0x5a,16)
  code=module._entry(sb,len(raw),ob,outsize,wb,0);output=ob.raw
  blob=PACK([len(raw),outsize,code])+sb.raw+output+wb.raw;archive.write(blob);digest.update(blob)
  if code!=expected_code or output!=expected_output or sb.raw!=padded or wb.raw!=b'\x5a'*16:
   failure={'request':raw.hex(),'output_capacity':outsize,'expected_code':expected_code,'actual_code':code,'expected_output':expected_output.hex(),'actual_output':output.hex(),'case':sum(counts)+controls}
   (a.output/'failure.json').write_text(json.dumps(failure,sort_keys=True,indent=2)+'\n');raise AssertionError(failure)
 def check(op,value):
  if op==5:
   answer=FLOAT(value)*1e9;expected=BITS(answer)if math.isfinite(answer)else None
  else:
   answer=ctypes.c_int64()
   try:
    status=convert(ctypes.byref(answer),FLOAT(value),3);assert status==0
    expected=answer.value;assert expected>=0
   except OverflowError:expected=None
  raw=PACK([WORD('HPTMWQ01'),1,op,value,0,0,0,0])
  wanted=b'\xa5'*80 if expected is None else PACK([WORD('HPTMR001'),1,expected,0])+b'\xa5'*48
  invoke(raw,64,0xffffffff if expected is None else 32,wanted);counts[op-5]+=1
 try:
  fractions=[0,1,2,3,2**51-1,2**51,2**51+1,2**52-3,2**52-2,2**52-1]
  values={(e<<52)|f for e in range(2047)for f in fractions}
  rng=random.Random(0x48505754)
  for _ in range(50000):values.add(rng.randrange(0x7ff0000000000000))
  for n in[0,1,2,3,500_000,1_000_000,2_000_000,4_000_000,8_000_000,16_000_000,32_000_000,50_000_000,3_000_000_000,2**53-1,2**53,2**63-1]:
   x=n/1e9
   for _ in range(20):
    if x>=0 and math.isfinite(x):values.add(BITS(x))
    x=math.nextafter(x,math.inf)
   x=n/1e9
   for _ in range(20):
    if x>=0 and math.isfinite(x):values.add(BITS(x))
    x=math.nextafter(x,-math.inf)
  for value in sorted(values):check(5,value);check(6,value)
  good=PACK([WORD('HPTMWQ01'),1,6,BITS(0.05),0,0,0,0])
  for size in range(32):
   controls+=1;invoke(good,size,0xfffffffe,b'\xa5'*80)
  for size in list(range(64))+[65,72,80]:
   controls+=1;invoke((good+b'\0'*16)[:size],64,0xffffffff,b'\xa5'*80)
  for index in[0,1,2,4,5,6,7]:
   for value in[2**64-1,17]:
    words=list(struct.unpack('<8Q',good));words[index]=value;controls+=1;invoke(PACK(words),64,0xffffffff,b'\xa5'*80)
  for op in[5,6]:
   for value in[0x7ff0000000000000,0x7ff0000000000001,0x8000000000000000,0xffffffffffffffff]:
    controls+=1;invoke(PACK([WORD('HPTMWQ01'),1,op,value,0,0,0,0]),64,0xffffffff,b'\xa5'*80)
  assert module.source_path.read_bytes()==source
  report={'schema':'hepta.runtime.host-python-wait-timing.native.v1','passed':True,'calls':sum(counts),'operation_counts':counts,'controls':controls,'actual_CPython_FromSecondsObject_timeout_rounding':True,'all_positive_finite_exponent_classes_and_mantissa_edges':True,'whole_input_output_workspace_and_guards':True,'source_sha256':sha256(source).hexdigest(),'manifest_sha256':module.manifest_sha256,'image_sha256':module.metadata['image_sha256'],'corpus_sha256':digest.hexdigest(),'elapsed_seconds':time.monotonic()-started,'subprocess_service_integration_qualified':False}
  (a.output/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report),flush=True)
 finally:archive.close();module.close()
if __name__=='__main__':main()
