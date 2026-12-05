#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare native startup options with whole CPython functions and actual initial PyConfig."""
from pathlib import Path
import argparse,base64,ctypes,gzip,hashlib,json,os,random,struct,subprocess,sys,time
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda s:int.from_bytes(s.encode(),"little")
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
KEYS=(b"PYTHONHASHSEED",b"PYTHON_GIL",b"PYTHONPROFILEIMPORTTIME",b"PYTHONTRACEMALLOC",b"PYTHONINTMAXSTRDIGITS",b"PYTHON_CPU_COUNT",b"PYTHON_THREAD_INHERIT_CONTEXT",b"PYTHON_CONTEXT_AWARE_WARNINGS",b"PYTHON_FROZEN_MODULES")
def request(env):
 payload=b"".join(PACK(len(x))+x for x in env)
 return PACK(WORD("HOBSOQ01"),1,len(env),len(payload),0,0,0,0)+payload
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ("runtime","manifest","reference","output"):p.add_argument("--"+name,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True);p.add_argument("--reference-sha256",required=True);a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 assert PIN(a.reference.read_bytes())["sha256"]==a.reference_sha256
 reference=ctypes.CDLL(str(a.reference));original=reference.startup_options_original;original.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];original.restype=ctypes.c_uint64
 module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);native=FN(module._address)
 corpus=gzip.open(out/"whole-native-buffers.bin.gz","xb",compresslevel=1);corpus_sha=hashlib.sha256();calls=0
 def record(parts):
  raw=PACK(len(parts),*[len(x)for x in parts])+b"".join(parts);corpus.write(raw);corpus_sha.update(raw)
 def buffer(raw):return ctypes.create_string_buffer(b"\xb7"*32+raw+b"\xd3"*32,len(raw)+64)
 def guard(x):assert x.raw[:32]==b"\xb7"*32 and x.raw[-32:]==b"\xd3"*32
 def invoke(wire,capacity=512,workspace=256,state=None):
  nonlocal calls
  ib=buffer(wire);ob=buffer(b"\xa9"*capacity);wb=buffer(b"\xc5"*workspace if state is None else state);initial=(ib.raw[32:-32],ob.raw[32:-32],wb.raw[32:-32])
  code=int(native(ctypes.addressof(ib)+32,len(wire),ctypes.addressof(ob)+32,capacity,ctypes.addressof(wb)+32,workspace));calls+=1
  guard(ib);guard(ob);guard(wb);assert ib.raw[32:-32]==wire
  after=(ib.raw[32:-32],ob.raw[32:-32],wb.raw[32:-32]);record([PACK(code),*initial,*after])
  return code,after[1],after[2]
 def compare(wire):
  initial=b"\xa9"*512;rb=buffer(initial);inp=buffer(wire);want=int(original(ctypes.addressof(inp)+32,len(wire),ctypes.addressof(rb)+32,512));guard(rb);guard(inp);assert inp.raw[32:-32]==wire and want<0xffff0000
  got,body,state=invoke(wire);assert got==want and body==rb.raw[32:-32],("whole C function response differs",PIN(wire),got,want,body[:320].hex(),rb.raw[32:352].hex())
  again,b2,w2=invoke(wire);assert (again,b2,w2)==(got,body,state)
  return body[:got]
 values=[b"",b"0",b"-0",b"+0",b"1",b"2",b"3",b"639",b"640",b"4300",b"-1",b"-2",b"random",b"default",b"on",b"off",b"Random",b" 640",b"\t\r\n\v\f640",b"640 ",b"  ",b"+",b"-",b"++1",b"-+1",b"0x10",b"1_0",b"\xff",b"\xc2\xa0640"]
 for n in (-18446744073709551617,-18446744073709551616,-18446744073709551615,-9223372036854775809,-9223372036854775808,-4294967296,-2147483649,-2147483648,2147483647,2147483648,4294967295,4294967296,9223372036854775807,9223372036854775808,18446744073709551615,18446744073709551616):
  for lead in (b"",b" ",b"\t",b"000"):
   values.append(lead+str(n).encode())
 cases=[[]]
 for key in KEYS:
  for value in values:cases.append([key+b"="+value])
  for bad in (b"bad",b"1 ",b"\xff",b"-1"):
   cases.extend([[key+b"=",key+b"="+bad],[key+b"="+bad,key+b"="],[key+b"=1",key+b"="+bad],[key+b"="+bad,key+b"=1"]])
  cases.extend([[key],[key+b"_EXTRA=1",key+b"=0"],[b"=ignored",key+b"=1"]])
 rng=random.Random(0x484941534f5054);alphabet=b"0123456789+- abcdef\t\r\n\x80\xff"
 for _ in range(4096):
  env=[]
  for __ in range(rng.randrange(1,5)):
   key=rng.choice(KEYS);value=bytes(rng.choice(alphabet)for ___ in range(rng.randrange(0,35)));env.append(key+b"="+value)
  cases.append(env)
 for first in KEYS:
  for second in KEYS:
   if first!=second:cases.append([second+b"=bad",first+b"=-1"])
 for key in (b"PYTHONHASHSEED",b"PYTHONINTMAXSTRDIGITS",b"PYTHONTRACEMALLOC"):
  cases.append([key+b"="+b"0"*1048577]);cases.append([key+b"="+b"0"*1048577+b"1"])
 cases.append([b"E"+str(i).encode()+b"=x"for i in range(5000)]+[b"PYTHONINTMAXSTRDIGITS=640"])
 cases.append([b"PYTHONINTMAXSTRDIGITS="+b" "*4194304+b"640"])
 cases.append([b"PYTHONHASHSEED="+b"0"*4194304+b"18446744073709551615"])
 with gzip.open(out/"whole-input-cases.jsonl.gz","xb",compresslevel=1)as f:
  for env in cases:f.write((json.dumps([base64.b64encode(x).decode()for x in env])+"\n").encode())
 successes=0;fatals=0
 for index,env in enumerate(cases):
  try:response=compare(request(env))
  except BaseException:
   (out/"failed-case.json").write_text(json.dumps({"index":index,"env":[base64.b64encode(x).decode()for x in env]},indent=2)+"\n");raise
  if struct.unpack_from("<Q",response,8)[0]:fatals+=1
  else:successes+=1
 controls=0
 good=request([b"PYTHONINTMAXSTRDIGITS=640"]);bad=[]
 for n in range(64):bad.append(good[:n])
 for offset in (0,8,16,24,32,40,48,56,64):
  for value in (1,3,0xffffffffffffffff):
   b=bytearray(good);struct.pack_into("<Q",b,offset,value)
   if bytes(b)!=good:bad.append(bytes(b))
 bad.extend([request([b"PYTHONINTMAXSTRDIGITS=64\0"]),good+b"x",request([b"x"])+b"\0"])
 for wire in bad:
  code,body,state=invoke(wire);assert code==0xffffffff and body==b"\xa9"*512 and state==b"\xc5"*256;controls+=1
 for size in [0,1,7,8,63,64,127,128,255]:
  code,body,state=invoke(good,workspace=size);assert code==0xfffffffe and body==b"\xa9"*512 and state==b"\xc5"*size;controls+=1
 for env in ([],[b"PYTHONHASHSEED=bad"],[b"PYTHONINTMAXSTRDIGITS=-1"],[b"PYTHON_FROZEN_MODULES=wrong"]):
  wire=request(env);expected=compare(wire)
  for cap in (0,1,7,8,63,64,127,len(expected)-1):
   code,body,state=invoke(wire,capacity=cap);assert code==0xfffffffe and body==b"\xa9"*cap;controls+=1
  code,body,state=invoke(wire,capacity=len(expected));assert code==len(expected)and body==expected;controls+=1
 # A dirty previous workspace must not supply defaults to the next request.
 state=b"\x7a"*256
 for env in ([b"PYTHONHASHSEED=99",b"PYTHONINTMAXSTRDIGITS=640"],[],[b"PYTHON_GIL=0"],[],[b"PYTHON_CPU_COUNT=2"],[]):
  expected=compare(request(env));code,body,state=invoke(request(env),state=state);assert body[:code]==expected;controls+=1
 live_source=a.runtime/"authoring/host_observation/startup_options_live_config.c";live=out/"live-config.so"
 command=["/usr/bin/cc","-shared","-fPIC","-I/usr/include/python"+str(sys.version_info.major)+"."+str(sys.version_info.minor),"-o",str(live),str(live_source)]
 result=subprocess.run(command,capture_output=True);(out/"live-compile.stdout").write_bytes(result.stdout);(out/"live-compile.stderr").write_bytes(result.stderr);assert result.returncode==0,result.stderr
 actual_code="import ctypes,json;a=(ctypes.c_uint64*10)();lib=ctypes.PyDLL("+repr(str(live))+");lib.observe_startup_config.argtypes=[ctypes.POINTER(ctypes.c_uint64)];lib.observe_startup_config(a);print(json.dumps(list(a)))"
 worker=out/"raw-environment-exec.py"
 worker.write_text('import sys,json,base64,ctypes\nrows=[base64.b64decode(x)for x in json.load(open(sys.argv[1]))]\nargs=[b"/usr/bin/python3",b"-S",b"-B",b"-c",sys.argv[2].encode()]\nlib=ctypes.CDLL(None,use_errno=True);lib.execve.argtypes=[ctypes.c_char_p,ctypes.POINTER(ctypes.c_char_p),ctypes.POINTER(ctypes.c_char_p)];lib.execve.restype=ctypes.c_int\nav=(ctypes.c_char_p*(len(args)+1))(*args,None);ev=(ctypes.c_char_p*(len(rows)+1))(*rows,None)\nlib.execve(args[0],av,ev);raise OSError(ctypes.get_errno(),"execve")\n')
 actual=[[]]
 for key in KEYS:
  vals=[b"",b"0",b"1",b"2",b"bad",b" 1",b"1 "]
  if key==b"PYTHONHASHSEED":vals +=[b"random",b"4294967295",b"-18446744073709551615"]
  if key==b"PYTHONINTMAXSTRDIGITS":vals +=[b"639",b"640",b"4300",b"2147483647",b"2147483648"]
  if key==b"PYTHON_CPU_COUNT":vals +=[b"default"]
  if key==b"PYTHON_FROZEN_MODULES":vals +=[b"on",b"off"]
  for value in vals:actual.append([key+b"="+value])
  actual.extend([[key+b"=",key+b"=bad"],[key+b"=bad",key+b"=1"]])
 for first,second in zip(KEYS,KEYS[1:]):actual.append([second+b"=bad",first+b"=bad"])
 actual.append([b"PYTHONUTF8=bad",b"PYTHONHASHSEED=bad"]);actual_rows=[];actual_success=0;actual_fatal=0;retained_priority=0
 for index,env in enumerate(actual):
  root=out/"actual"/str(index);root.mkdir(parents=True,exist_ok=False);keys={x.split(b"=",1)[0]for x in env}
  full=[x for x in (b"PATH=/usr/bin:/bin",b"LC_ALL=C.UTF-8",b"PYTHONUTF8=1",b"PYTHONDONTWRITEBYTECODE=1")if x.split(b"=",1)[0]not in keys]+env
  envpath=root/"environment.json";envpath.write_text(json.dumps([base64.b64encode(x).decode()for x in full])+"\n")
  args=[sys.executable,"-I","-B",str(worker),str(envpath),actual_code];done=subprocess.run(args,capture_output=True,timeout=20)
  (root/"original.stdout").write_bytes(done.stdout);(root/"original.stderr").write_bytes(done.stderr)
  if any(x.startswith(b"PYTHONUTF8=")and x not in(b"PYTHONUTF8=0",b"PYTHONUTF8=1",b"PYTHONUTF8=")for x in full):
   payload=b"".join(PACK(len(x))+x for x in full);loc=b"C.UTF-8";codeset=b"UTF-8";old=PACK(WORD("HOBSPR01"),1,1,len(full),len(payload),len(loc),len(codeset),0,0,0,0,0)+payload+loc+codeset
   code,body,state=invoke(old);frame=body[:code];assert done.returncode==1 and frame[128:]==done.stderr;retained_priority+=1
  else:
   frame=compare(request(full))
   if struct.unpack_from("<Q",frame,8)[0]:
    assert done.returncode==1 and done.stdout==b"" and done.stderr==frame[128:],(env,done.returncode,done.stderr,frame[128:]);actual_fatal+=1
   else:
    assert done.returncode==0 and json.loads(done.stdout)==list(struct.unpack("<10Q",frame[16:96])),(env,done.returncode,done.stdout,done.stderr,frame.hex());actual_success+=1
  (root/"native-response.bin").write_bytes(frame);actual_rows.append({"index":index,"returncode":done.returncode,"env":PIN(request(full)),"stdout":PIN(done.stdout),"stderr":PIN(done.stderr),"native_response":PIN(frame),"passed":True})
 corpus.close();module.close();report={"status":"PASS","whole_original_C_functions":13,"original_reference":PIN(a.reference.read_bytes()),"pure_cases":len(cases),"pure_success":successes,"pure_fatal":fatals,"controls":controls,"actual_Python_startups":len(actual_rows),"actual_success":actual_success,"actual_core_fatal":actual_fatal,"retained_preinitialization_error_priority":retained_priority,"actual_rows":actual_rows,"native_calls":calls,"complete_three_buffer_corpus_sha256":corpus_sha.hexdigest(),"all_response_bytes_match_original_functions":True,"actual_initial_PyConfig_fields_equal":True,"actual_fatal_stderr_complete_equal":True,"actual_parser_compiler_and_function_budgets_unchanged":True,"filesystem_locale_and_complete_startup_and_public_host_qualified":False,"elapsed_seconds":time.monotonic()-started}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in("status","pure_cases","controls","actual_Python_startups","native_calls","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
