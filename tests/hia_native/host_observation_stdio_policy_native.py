#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Whole original stream-option functions, actual PyConfig, retained byte domains and buffers."""
from pathlib import Path
import argparse,base64,ctypes,gzip,hashlib,itertools,json,os,random,struct,subprocess,sys,time
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda s:int.from_bytes(s.encode(),"little")
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
def request(env=(),locale=b"C.UTF-8",codeset=b"UTF-8",utf8=0,codec=1,encoding=None,errors=None,use_environment=1):
 payload=b"".join(PACK(len(x))+x for x in env)
 return PACK(WORD("HOBIOQ01"),1,utf8,codec,int(locale is not None),len(locale or b""),len(codeset),len(env),len(payload),int(encoding is not None),len(encoding or b""),int(errors is not None),len(errors or b""),use_environment,0,0)+payload+(locale or b"")+codeset+(encoding or b"")+(errors or b"")
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","manifest","reference","live-reference","output"):p.add_argument("--"+name,type=Path,required=True)
 for name in("manifest-sha256","reference-sha256","live-reference-sha256"):p.add_argument("--"+name,required=True)
 a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);tick=time.monotonic()
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 assert PIN(a.reference.read_bytes())["sha256"]==a.reference_sha256 and PIN(a.live_reference.read_bytes())["sha256"]==a.live_reference_sha256
 lib=ctypes.PyDLL(str(a.reference));original=lib.stdio_policy_original;original.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];original.restype=ctypes.c_uint64
 module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);native=FN(module._address)
 corpus=gzip.open(out/"whole-native-buffers.bin.gz","xb",compresslevel=1);digest=hashlib.sha256();calls=0
 def guardbuf(raw):return ctypes.create_string_buffer(b"\xb7"*32+raw+b"\xd3"*32,len(raw)+64)
 def guard(b):assert b.raw[:32]==b"\xb7"*32 and b.raw[-32:]==b"\xd3"*32
 def invoke(wire,capacity=4096,workspace=256,state=None):
  nonlocal calls
  ib=guardbuf(wire);ob=guardbuf(b"\xa9"*capacity);wb=guardbuf(b"\xc5"*workspace if state is None else state)
  initial=[ib.raw[32:-32],ob.raw[32:-32],wb.raw[32:-32]]
  code=int(native(ctypes.addressof(ib)+32,len(wire),ctypes.addressof(ob)+32,capacity,ctypes.addressof(wb)+32,workspace));calls+=1
  guard(ib);guard(ob);guard(wb);assert ib.raw[32:-32]==wire
  after=[ib.raw[32:-32],ob.raw[32:-32],wb.raw[32:-32]]
  parts=[PACK(code),*initial,*after];raw=PACK(len(parts),*[len(v)for v in parts])+b"".join(parts);corpus.write(raw);digest.update(raw)
  return code,after[1],after[2]
 def compare(wire):
  capacity=max(4096,3*len(wire)+256);ib=guardbuf(wire);ob=guardbuf(b"\xa9"*capacity)
  want=int(original(ctypes.addressof(ib)+32,len(wire),ctypes.addressof(ob)+32,capacity));guard(ib);guard(ob);assert ib.raw[32:-32]==wire and want<0xffff0000,("original reference",want,PIN(wire))
  got,body,state=invoke(wire,capacity);assert got==want and body==ob.raw[32:-32],("whole original stdio result",PIN(wire),got,want,body[:256].hex(),ob.raw[32:288].hex())
  replay=invoke(wire,capacity);assert replay==(got,body,state)
  return body[:got]
 values=[b"",b":",b"::",b"ascii",b"ASCII",b"utf-8",b"UTF_8",b"latin1",b"ascii:",b":ignore",b":strict",b"utf-8:surrogateescape",b"latin1:replace",b"utf-8:strict:more",b":unknown",b"unknown:ignore",b"\xff:\xfe",b":\xff",b"\xed\xa0\x80:\xf4\x90\x80\x80",b" \tutf-8: strict ",bytes(range(1,256))]
 locales=[None,b"",b"C",b"POSIX",b"C.UTF-8",b"C.utf8",b"UTF-8",b"en_US.UTF-8",b"en_US.ISO8859-1",b"\xff"]
 cases=[]
 for value,locale,utf8,codec in itertools.product(values,locales,(0,1),(1,2)):
  cases.append(request([b"PYTHONIOENCODING="+value],locale,b"UTF-8" if codec==1 else b"ANSI_X3.4-1968",utf8,codec))
 for codec,utf8 in itertools.product((1,2),(0,1)):
  for encoding,errors,value in itertools.product((None,b"",b"pre-encoding",b"\xff"),(None,b"",b"pre-errors",b"\xfe"),values):
   cases.append(request([b"PYTHONIOENCODING="+value],b"C",b"ANSI_X3.4-1968",utf8,codec,encoding,errors))
 for codec,codeset,locale in itertools.product((1,2),(b"",b"UTF-8",b"ASCII",b"ISO-8859-1",b"\xff"),locales):
  cases.append(request([],locale,codeset,0,codec))
 for first,second in itertools.product(values,values):
  cases.append(request([b"PYTHONIOENCODING="+first,b"PYTHONIOENCODING="+second]))
 for env in [[],[b""],[b"PYTHONIOENCODING"],[b"PYTHONIOENCODING_EXTRA=x",b"PYTHONIOENCODING=:ignore"],[b"=ignored",b"PYTHONIOENCODING=ascii"],[b"X=1"]]:
  for use in(0,1):cases.append(request(env,use_environment=use))
 rng=random.Random(0x484941494f);alphabet=b"utf8ASCII: \t_-0123456789\x80\xbf\xc0\xed\xff"
 for _ in range(2048):
  value=bytes(rng.choice(alphabet)for __ in range(rng.randrange(65)))
  cases.append(request([b"PYTHONIOENCODING="+value],rng.choice(locales),rng.choice([b"",b"UTF-8",b"\xff"]),rng.randrange(2),rng.choice([1,2]),rng.choice([None,b"",b"preset"]),rng.choice([None,b"",b"preset"]),rng.randrange(2)))
 for size in(65535,65536,65537,1048575,1048576,1048577):
  cases.append(request([b"PYTHONIOENCODING="+b"\xff"*size+b":ignore"],codec=2))
 cases.append(request([b"K"+str(i).encode()+b"=v"for i in range(5000)]+[b"PYTHONIOENCODING=:backslashreplace"]))
 with gzip.open(out/"complete-inputs.bin.gz","xb",compresslevel=1)as f:
  for wire in cases:f.write(PACK(len(wire))+wire)
 for index,wire in enumerate(cases):
  try:compare(wire)
  except BaseException:(out/"failed-input.bin").write_bytes(wire);(out/"failed-index.json").write_text(json.dumps({"index":index})+"\n");raise
 controls=0;good=request([b"PYTHONIOENCODING=utf-8:surrogateescape"]);bad=[good[:n]for n in range(128)]
 for offset,value in [(0,0),(8,0),(8,2),(16,2),(24,0),(24,3),(32,2),(40,2**64-1),(48,2**64-1),(56,2**64-1),(64,2**64-1),(72,2),(80,1),(88,2),(96,1),(104,2),(112,1),(120,1),(128,2**64-1)]:
  b=bytearray(good);struct.pack_into("<Q",b,offset,value);bad.append(bytes(b))
 bad +=[request([b"PYTHONIOENCODING=x\0"]),request([],locale=b"C\0"),good+b"x"]
 for wire in bad:
  code,body,state=invoke(wire);assert code==0xffffffff and body==b"\xa9"*4096 and state==b"\xc5"*256;controls+=1
 for size in(0,1,7,8,15,63,64,127,128,255):
  code,body,state=invoke(good,workspace=size);assert code==0xfffffffe and body==b"\xa9"*4096 and state==b"\xc5"*size;controls+=1
 for wire in (good,request(),request([b"PYTHONIOENCODING=\xff:\xfe"],codec=2)):
  want=compare(wire)
  for cap in sorted(set([0,1,7,8,31,63,64,len(want)-1])):
   code,body,state=invoke(wire,capacity=cap);assert code==0xfffffffe and body==b"\xa9"*cap;controls+=1
  code,body,state=invoke(wire,capacity=len(want));assert code==len(want)and body==want;controls+=1
 state=b"\x7a"*256
 for wire in(cases[0],cases[48],request(),good,request(),cases[-1]):
  want=compare(wire);cap=max(4096,3*len(wire)+256);code,body,state=invoke(wire,capacity=cap,state=state);assert body[:code]==want;controls+=1
 actual_code="import ctypes,sys,os,locale,json,base64;codec=1 if sys.getfilesystemencoding()=='utf-8' else 2 if sys.getfilesystemencoding()=='ascii' else 0;buf=ctypes.create_string_buffer(65536);lib=ctypes.PyDLL("+repr(str(a.live_reference))+");fn=lib.observe_stdio_config;fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64];fn.restype=ctypes.c_uint64;n=fn(buf,len(buf),sys.flags.utf8_mode,codec);assert n<len(buf);v={'frame':base64.b64encode(buf.raw[:n]).decode(),'locale':locale.setlocale(locale.LC_CTYPE,None),'codeset':locale.nl_langinfo(locale.CODESET),'utf8':sys.flags.utf8_mode,'codec':codec,'filesystem_encoding':sys.getfilesystemencoding(),'stdout_encoding':sys.stdout.encoding,'stdout_errors':sys.stdout.errors};os.write(1,json.dumps(v,ensure_ascii=True).encode()+b'\\n')"
 worker=out/"raw-environment-exec.py"
 worker.write_text('import sys,json,base64,ctypes\nrows=[base64.b64decode(x)for x in json.load(open(sys.argv[1]))]\nargs=[b"/usr/bin/python3",b"-S",b"-B",b"-c",sys.argv[2].encode()]\nlib=ctypes.CDLL(None,use_errno=True);lib.execve.argtypes=[ctypes.c_char_p,ctypes.POINTER(ctypes.c_char_p),ctypes.POINTER(ctypes.c_char_p)];lib.execve.restype=ctypes.c_int\nav=(ctypes.c_char_p*(len(args)+1))(*args,None);ev=(ctypes.c_char_p*(len(rows)+1))(*rows,None)\nlib.execve(args[0],av,ev);raise OSError(ctypes.get_errno(),"execve")\n')
 encodings=[b"",b"ascii",b"ASCII",b"utf-8",b"utf8",b"UTF_8",b"latin1",b"iso8859_1",b"cp1252",b"utf-16",b"utf-16-le",b"utf-32",b"utf-32-be",b"shift_jis",b"euc_jp",b"koi8_r",b"cp437",b"mac_roman"]
 errors=[b"",b"strict",b"ignore",b"replace",b"surrogateescape",b"surrogatepass",b"backslashreplace",b"xmlcharrefreplace",b"namereplace"]
 actual=[]
 for locale,utf8 in[(b"C",b"0"),(b"C",b"1"),(b"C.UTF-8",b"0"),(b"C.UTF-8",b"1")]:
  for encoding,error in itertools.product(encodings,errors):
   actual.append([b"LC_ALL="+locale,b"PYTHONUTF8="+utf8,b"PYTHONCOERCECLOCALE=0",b"PYTHONIOENCODING="+encoding+b":"+error])
 actual +=[[b"LC_ALL=C",b"PYTHONUTF8=0",b"PYTHONIOENCODING=",b"PYTHONIOENCODING=ascii:ignore"],[b"LC_ALL=C.UTF-8",b"PYTHONIOENCODING=:ignore",b"PYTHONIOENCODING=ascii:replace"]]
 actual_rows=[]
 for index,env in enumerate(actual):
  root=out/"actual"/str(index);root.mkdir(parents=True,exist_ok=False);full=[b"PATH=/usr/bin:/bin",b"PYTHONDONTWRITEBYTECODE=1"]+env;envpath=root/"environment.json";envpath.write_text(json.dumps([base64.b64encode(x).decode()for x in full])+"\n")
  done=subprocess.run([sys.executable,"-I","-B",str(worker),str(envpath),actual_code],capture_output=True,timeout=20);(root/"original.stdout").write_bytes(done.stdout);(root/"original.stderr").write_bytes(done.stderr)
  assert done.returncode==0,(index,env,done.returncode,done.stdout,done.stderr)
  result=json.loads(done.stdout);assert result["codec"]in(1,2);wire=request(full,result["locale"].encode(),result["codeset"].encode(),result["utf8"],result["codec"]);want=base64.b64decode(result["frame"]);selection=compare(wire)
  current=bytearray(wire);struct.pack_into("<Q",current,0,WORD("HOBINQ01"));wire=bytes(current);capacity=max(4096,3*len(wire)+256)
  code,body,state=invoke(wire,capacity=capacity,workspace=8960);assert invoke(wire,capacity=capacity,workspace=8960)==(code,body,state);got=body[:code]
  (root/"native-selection-before-normalization.bin").write_bytes(selection)
  (root/"native-request.bin").write_bytes(wire);(root/"native-response.bin").write_bytes(got)
  assert got==want,("actual initialized stream config differs",index,env,result,got.hex(),want.hex())
  actual_rows.append({"index":index,"env":PIN(wire),"stdout":PIN(done.stdout),"stderr":PIN(done.stderr),"native_response":PIN(got),"passed":True})
 corpus.close();module.close()
 report={"status":"PASS","whole_original_C_functions":9,"original_reference":PIN(a.reference.read_bytes()),"pure_cases":len(cases),"controls":controls,"actual_Python_startups":len(actual),"actual_rows":actual_rows,"actual_initial_stdio_fields_and_stderr_errors_equal":True,"complete_three_buffer_corpus_sha256":digest.hexdigest(),"native_calls":calls,"compiler_and_profile_limits_unchanged":True,"native_codec_lookup_and_stream_read_write_and_complete_startup_and_public_host_qualified":False,"elapsed_seconds":time.monotonic()-tick}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in("status","pure_cases","controls","actual_Python_startups","native_calls","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
