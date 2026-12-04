#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare HIA locale.alias parsing with the complete original GNU source and real files."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,random,struct,subprocess,sys,time
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
WORD=lambda t:int.from_bytes(t.encode(),"little")
WRAPPER=r"""
#define _GNU_SOURCE 1
#include <stdint.h>
#include <locale.h>
#include "localealias.c"
int observe(const char *directory,const char *name,void **output,size_t *extent){
 locale_t loc=newlocale(LC_ALL_MASK,"C",NULL),previous=uselocale(loc);
 string_space=NULL;string_space_act=0;string_space_max=0;map=NULL;nmap=0;maxmap=0;
 size_t added=read_alias_file(directory,strlen(directory));
 if(added!=nmap)abort();
 struct alias_map key={name,NULL},*found=nmap?bsearch(&key,map,nmap,sizeof(*map),(int(*)(const void*,const void*))alias_compare):NULL;
 size_t n=found?strlen(found->value):0,total=64+n;unsigned char *raw=calloc(1,total);if(!raw)abort();
 memcpy(raw,"HLOCAS01",8);uint64_t words[7]={found?0:1,n,nmap,found?(size_t)(found-map):0,0,0,0};memcpy(raw+8,words,sizeof(words));
 if(n)memcpy(raw+64,found->value,n);
 free(string_space);free(map);string_space=NULL;map=NULL;string_space_act=string_space_max=nmap=maxmap=0;
 uselocale(previous);freelocale(loc);*output=raw;*extent=total;return 0;
}
void observe_free(void *p){free(p);}
"""
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in ("runtime","manifest","authority","output"):p.add_argument("--"+key,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True)
 a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);original=out/"original";original.mkdir()
 src=a.authority/"intl/localealias.c";raw=src.read_bytes();blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest();assert blob=="5ab48d317d0c7c6614139f1c11a2187f143990a0"
 (original/"localealias.c").write_bytes(raw);(original/"gettextP.h").write_text("#define HAVE_STRCASECMP 1\n");(original/"lock.h").write_text("#define __libc_lock_define_initialized(a,b)\n#define __libc_lock_lock(a)\n#define __libc_lock_unlock(a)\n")
 (original/"observer.c").write_text(WRAPPER);library=original/"observer.so";command=["cc","-std=gnu11","-O2","-shared","-fPIC","-Wl,-Bsymbolic","-DPATH_SEPARATOR=58",'-DLOCALE_ALIAS_PATH="/nonexistent"',"-I",str(original),str(original/"observer.c"),"-o",str(library)]
 completed=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE);(out/"compile.argv.json").write_text(json.dumps(command,indent=2));(out/"compile.stdout").write_bytes(completed.stdout);(out/"compile.stderr").write_bytes(completed.stderr);assert completed.returncode==0,completed.stderr.decode()
 lib=ctypes.CDLL(str(library));lib.observe.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(ctypes.c_size_t)];lib.observe.restype=ctypes.c_int;lib.observe_free.argtypes=[ctypes.c_void_p]
 fixture=out/"fixture";fixture.mkdir();datafile=fixture/"locale.alias"
 def observe(name,data):
  datafile.write_bytes(data);ptr=ctypes.c_void_p();n=ctypes.c_size_t();assert lib.observe(bytes(fixture),name,ctypes.byref(ptr),ctypes.byref(n))==0
  value=ctypes.string_at(ptr,n.value);lib.observe_free(ptr);return value
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);source=(a.runtime/"native/host_observation_locale_alias.hepta").read_bytes()
 calls=[];malformed=0;started=time.monotonic();archive=gzip.open(out/"complete-native-buffers.bin.gz","xb",compresslevel=1);digest=hashlib.sha256()
 def wire(name,data):return PACK(WORD("HLOCAQ01"),1,len(name),len(data),0,0,0,0)+name+data
 def check(request,expected,label,output_capacity=None,workspace_capacity=512,expected_code=None):
  capacity=output_capacity if output_capacity is not None else max(128,len(expected)+17)
  code,result,work=module.invoke_raw(request,output_capacity=capacity,workspace_capacity=workspace_capacity,output_fill=165,workspace_fill=90)
  body=PACK(len(request),code,len(result),len(work))+request+result+work;position=archive.tell();archive.write(body);archive.flush();digest.update(body)
  target=len(expected) if expected_code is None else expected_code
  assert code==target,(label,code,target)
  assert result==expected+b"\xa5"*(capacity-len(expected)),(label,result[:512].hex(),expected.hex(),request.hex()[:2000])
  if expected_code==0xffffffff or (expected_code==0xfffffffe and (workspace_capacity<256 or capacity<64)):assert work==b"\x5a"*workspace_capacity
  if workspace_capacity>=256:assert work[256:]==b"\x5a"*(workspace_capacity-256)
  calls.append(dict(label=label,input=PIN(request),code=code,complete_buffer_offset=position))
 cases=[]
 physical=Path("/usr/share/locale/locale.alias")
 if physical.is_file():
  data=physical.read_bytes();(out/"physical-locale.alias").write_bytes(data);names={b"C",b"POSIX",b"C.UTF-8",b"nonexistent"}
  for row in data.splitlines():
   row=row.strip()
   if row and not row.startswith(b"#") and len(row.split())>=2:names.update((row.split()[0],row.split()[0].upper(),row.split()[0].lower()))
  cases.extend(("physical/"+str(i),name,data) for i,name in enumerate(sorted(names)))
 for count in range(0,41):
  data=b"".join(b"z z\n"+(b"key" if i%2==0 else b"KEY")+b" value"+str(i).encode()+b"\n"+b"a a\n" for i in range(count))
  for name in (b"key",b"KeY",b"a",b"z",b"missing"):cases.append(("duplicates/"+str(count)+"/"+name.decode(),name,data))
 for size in (0,1,2,3,389,390,391,392,393,394,395,396,397,398,399,400,401,798,799,800,1197):
  for end in (b"",b"\n",b"\r\n",b"\0\n",b"\0invisible\n"):
   data=b"  key "+b"v"*size+end+b"tail later\nkey last\n"
   cases.append(("line-limit/"+str(size)+"/"+end.hex(),b"key",data));cases.append(("tail/"+str(size)+"/"+end.hex(),b"tail",data))
 for c in range(256):
  data=b"key"+bytes([c])+b"value\nnext later\n";cases.append(("separator/"+str(c),b"key",data));cases.append(("following/"+str(c),b"next",data))
 for prefix in (b"",b"\0",b" \t\r\v\f",b"#",b" \t#",b"\xff",b"\xc3\xa9"):
  for data in (b"key value\n",b"key\0hidden\nnext ok\n",b"key value\0hidden\nnext ok\n",b"key value"+b"\0"*400+b"\nnext ok\n"):
   cases.append(("prefix/"+prefix.hex()+"/"+hashlib.sha256(data).hexdigest()[:8],b"key",prefix+data))
 rng=random.Random(0xa11a5);alphabet=bytes(range(256))
 for i in range(600):
  rows=[];count=rng.randrange(0,20)
  for j in range(count):
   key=rng.choice((b"key",b"KEY",b"x",b"z",bytes(rng.randrange(1,256) for _ in range(rng.randrange(1,15)))))
   value=bytes(rng.choice(alphabet) for _ in range(rng.randrange(0,450)))
   rows.append(rng.choice((b"",b" ",b"\t",b"#"))+key+rng.choice((b" ",b"\t",b"\n",b"\0"))+value+rng.choice((b"\n",b"\r\n",b"",b"\0")))
  data=b"".join(rows)
  for name in (b"key",b"x",b"missing"):cases.append(("random/"+str(i)+"/"+name.decode(),name,data))
 for size in (65535,65536,1048577,8388609):
  cases.append(("wide-comment/"+str(size),b"key",b"#"+b"x"*size+b"\nkey tail\n"))
 for index,(label,name,data) in enumerate(cases):
  expected=observe(name,data);check(wire(name,data),expected,label)
  if index%300==0:print("ALIASES",index,len(cases),flush=True)
 sample=wire(b"key",b"key value\n");expected=observe(b"key",b"key value\n")
 for size in range(64):check(sample[:size],b"",("short",size),expected_code=0xffffffff);malformed+=1
 for offset in (0,8,16,24,32,40,48,56):
  bad=bytearray(sample);struct.pack_into("<Q",bad,offset,0xffffffffffffffff);check(bytes(bad),b"",("bad-word",offset),expected_code=0xffffffff);malformed+=1
 bad=bytearray(sample);bad[64]=0;check(bytes(bad),b"","NUL-name",expected_code=0xffffffff);malformed+=1
 for n in (0,1,63,len(expected)-1):check(sample,b"",("short-output",n),output_capacity=n,expected_code=0xfffffffe);malformed+=1
 for n in (0,1,255):check(sample,b"",("short-work",n),workspace_capacity=n,expected_code=0xfffffffe);malformed+=1
 archive.close()
 report=dict(status="PASS",source=PIN(source),manifest=PIN(a.manifest.read_bytes()),whole_original_source=dict(path=str(src),git_blob_sha1=blob,**PIN(raw)),original_library=PIN(library.read_bytes()),cases=len(cases),native_calls=len(calls),malformed_and_buffer_controls=malformed,whole_buffers_sha256=digest.hexdigest(),calls=calls,elapsed_seconds=time.monotonic()-started,multiple_alias_search_paths_qualified=False,complete_startup_qualified=False,complete_hardware_network_public_qualified=False)
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k] for k in ("status","cases","native_calls","malformed_and_buffer_controls","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
