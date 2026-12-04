#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare native charset aliases with complete original GNU normalization/cache functions."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,random,struct,subprocess,sys,time
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
WORD=lambda t:int.from_bytes(t.encode(),"little")
PINS={"iconv/gconv_cache.c":"11c3320af60336c2fdc1e6fc99e569415b0b5071","iconv/gconv_charset.h":"b3035ea82d68b036ce0e87a8a7857ae772ab7efd","iconv/iconvconfig.h":"f8cdad77eff45fca435f7fdc0561b85f9e43ae4b","intl/hash-string.h":"11e5a65726a68bd0e33085da9b27e8b38a7832bc"}
PREFIX=r"""
#define _GNU_SOURCE 1
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <locale.h>
#include "iconvconfig.h"
#include "hash-string.h"
static locale_t observer_c;
#define _nl_C_locobj_ptr observer_c
static void *gconv_cache;
static size_t cache_size;
"""
SUFFIX=r"""
int observe(const char *first,const char *second,void *cache,size_t n,void **output,size_t *extent){
 observer_c=newlocale(LC_ALL_MASK,"C",NULL);if(!observer_c)abort();
 char *a=malloc(strlen(first)+3),*b=malloc(strlen(second)+3);if(!a||!b)abort();
 strip(a,first);strip(b,second);upstr(a,a);upstr(b,b);gconv_cache=cache;cache_size=n;
 size_t left=(size_t)-1,right=(size_t)-1;find_module_idx(a,&left);find_module_idx(b,&right);
 int result=0;if(__gconv_compare_alias_cache(a,b,&result)!=0)abort();
 size_t an=strlen(a),bn=strlen(b),total=64+an+bn;unsigned char *raw=calloc(1,total);if(!raw)abort();
 memcpy(raw,"HLOCGS01",8);uint64_t words[7]={result==0?0:1,an,bn,left,right,0,0};memcpy(raw+8,words,sizeof(words));memcpy(raw+64,a,an);memcpy(raw+64+an,b,bn);
 free(a);free(b);freelocale(observer_c);observer_c=(locale_t)0;gconv_cache=NULL;cache_size=0;*output=raw;*extent=total;return 0;
}
void observe_free(void *p){free(p);}
"""
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in ("runtime","manifest","authority","hash-source","output"):p.add_argument("--"+key,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True);a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);original=out/"original";original.mkdir()
 sources={};proof=[]
 for path,expected in PINS.items():
  raw=(a.authority/path).read_bytes();blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest();assert blob==expected
  sources[path]=raw.decode();(original/Path(path).name).write_bytes(raw);proof.append(dict(path=path,git_blob_sha1=blob,**PIN(raw)))
 raw=a.hash_source.read_bytes();assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="f2aa51a44548d2d4ad3dff65ab85dbceb0131050";(original/"hash-string.c").write_bytes(raw);proof.append(dict(path="intl/hash-string.c",**PIN(raw)))
 cache=sources["iconv/gconv_cache.c"];charset=sources["iconv/gconv_charset.h"]
 selected=[cache[cache.index("static int\nfind_module_idx ("):cache.index("\n\n#ifndef STATIC_GCONV",cache.index("static int\nfind_module_idx ("))],
  cache[cache.index("int\n__gconv_compare_alias_cache ("):cache.index("\n\nint\n__gconv_lookup_cache (")],
  charset[charset.index("static inline void __attribute__"):]]
 driver=PREFIX+"\n"+selected[2]+"\n"+selected[0]+"\n"+selected[1]+"\n"+SUFFIX;(original/"observer.c").write_text(driver)
 library=original/"observer.so";command=["cc","-std=gnu11","-O2","-shared","-fPIC","-Wl,-Bsymbolic","-Dattribute_hidden=","-I",str(original),str(original/"observer.c"),str(original/"hash-string.c"),"-o",str(library)]
 completed=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE);(out/"compile.argv.json").write_text(json.dumps(command,indent=2));(out/"compile.stdout").write_bytes(completed.stdout);(out/"compile.stderr").write_bytes(completed.stderr);assert completed.returncode==0,completed.stderr.decode()
 lib=ctypes.CDLL(str(library));lib.observe.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(ctypes.c_size_t)];lib.observe.restype=ctypes.c_int;lib.observe_free.argtypes=[ctypes.c_void_p]
 cache_paths=[Path("/usr/lib/gconv/gconv-modules.cache"),Path("/usr/lib/x86_64-linux-gnu/gconv/gconv-modules.cache")]
 source_cache=next(p for p in cache_paths if p.is_file());data=source_cache.read_bytes();(out/"actual-gconv-modules.cache").write_bytes(data)
 cache_buffer=ctypes.create_string_buffer(data,len(data))
 def observe(first,second,raw=data):
  cache_arg=cache_buffer if raw is data else ctypes.create_string_buffer(raw,len(raw));ptr=ctypes.c_void_p();n=ctypes.c_size_t();assert lib.observe(first,second,cache_arg,len(raw),ctypes.byref(ptr),ctypes.byref(n))==0
  answer=ctypes.string_at(ptr,n.value);lib.observe_free(ptr);assert cache_arg.raw==raw;return answer
 u16=lambda b,at:struct.unpack_from("<H",b,at)[0]
 strings,table,slots=u16(data,4),u16(data,6),u16(data,8);entries={}
 for i in range(slots):
  at=table+i*4;off=u16(data,at)
  if off:entries[data[strings+off:data.index(0,strings+off)]]=u16(data,at+2)
 assert len(entries)>100
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);source=(a.runtime/"native/host_observation_locale_charset.hepta").read_bytes();calls=[];malformed=0;started=time.monotonic()
 archive=gzip.open(out/"complete-native-buffers.bin.gz","xb",compresslevel=1);digest=hashlib.sha256()
 def wire(first,second,blob=data):return PACK(WORD("HLOCGQ01"),1,len(first),len(second),len(blob),0,0,0)+first+second+blob
 def check(request,expected,label,output_capacity=None,workspace_capacity=None,expected_code=None):
  first,second=struct.unpack_from("<2Q",request,16) if len(request)>=32 else (0,0)
  capacity=output_capacity if output_capacity is not None else max(128,len(expected)+17)
  workcap=workspace_capacity if workspace_capacity is not None else 1024+min(len(request),first+second)
  code,result,work=module.invoke_raw(request,output_capacity=capacity,workspace_capacity=workcap,output_fill=165,workspace_fill=90)
  body=PACK(len(request),code,len(result),len(work))+request+result+work;pos=archive.tell();archive.write(body);digest.update(body)
  target=len(expected) if expected_code is None else expected_code
  assert code==target,(label,code,target)
  assert result==expected+b"\xa5"*(capacity-len(expected)),(label,result[:500].hex(),expected.hex())
  if expected_code==0xffffffff or (expected_code==0xfffffffe and (workcap<512+first+second or capacity<64)):assert work==b"\x5a"*workcap
  if workcap>=512+first+second:assert work[512+first+second:]==b"\x5a"*(workcap-512-first-second)
  calls.append(dict(label=label,input=PIN(request),code=code,complete_buffer_offset=pos))
 names=sorted(entries);pairs=[]
 canonical={}
 for name,index in entries.items():canonical.setdefault(index,name)
 for name in names:
  for other in (name,name.lower(),canonical[entries[name]],b"UTF-8",b"__definitely_unknown__"):pairs.append((name,other))
 for a1 in (b"",b"utf8",b"UTF-8",b"Us-Ascii",b"ISO_8859-1",b"latin1",b"ISO-10646/UTF8/",b"CP1252",b"nonexistent",b"u_t_F8"):
  for suffix in (b"",b"/",b"//",b"///",b"//TRANSLIT",b"/IGNORE/",b"///ignored"):
   for extra in (b"",b" !\t",b"\xff\x80"):
    pairs.append((extra+a1+suffix+extra,a1))
 rng=random.Random(0x6c0c);alphabet=bytes(range(1,256))
 for _ in range(600):pairs.append((bytes(rng.choice(alphabet) for _ in range(rng.randrange(0,150))),rng.choice(names)))
 pairs += [(b"x"*n,b"x"*n) for n in (65535,65536,131070,1048577)]
 for i,(first,second) in enumerate(pairs):
  expected=observe(first,second);check(wire(first,second),expected,"original/"+str(i))
  if i%500==0:print("CHARSETS",i,len(pairs),flush=True)
 first=b"UTF-8";second=b"ASCII";sample=wire(first,second);base=observe(first,second)
 for n in range(16):
  bad=data[:n];normalized=base[64:];an,bn=struct.unpack_from("<2Q",base,16);expected=PACK(WORD("HLOCGS01"),2,an,bn,0xffffffffffffffff,0xffffffffffffffff,0,0)+normalized;check(wire(first,second,bad),expected,"bad-cache-short/"+str(n));malformed+=1
 for off,values in ((0,(0,1,0xffffffff)),(4,(len(data),65535)),(6,(len(data),65535)),(8,(0,1,2,65535)),(10,(len(data),65535)),(12,(len(data)+1,65535))):
  for value in values:
   bad=bytearray(data);struct.pack_into("<I" if off==0 else "<H",bad,off,value)
   an,bn=struct.unpack_from("<2Q",base,16);expected=PACK(WORD("HLOCGS01"),2,an,bn,0xffffffffffffffff,0xffffffffffffffff,0,0)+base[64:];check(wire(first,second,bytes(bad)),expected,("bad-cache",off,value));malformed+=1
 for n in range(64):check(sample[:n],b"",("short",n),expected_code=0xffffffff);malformed+=1
 for off in (0,8,16,24,32,40,48,56):
  bad=bytearray(sample);struct.pack_into("<Q",bad,off,0xffffffffffffffff);check(bytes(bad),b"",("bad-word",off),expected_code=0xffffffff);malformed+=1
 bad=bytearray(sample);bad[64]=0;check(bytes(bad),b"","NUL-name",expected_code=0xffffffff);malformed+=1
 for n in (0,1,63,len(base)-1):check(sample,b"",("short-out",n),output_capacity=n,expected_code=0xfffffffe);malformed+=1
 for n in (0,1,511,512+len(first)+len(second)-1):check(sample,b"",("short-work",n),workspace_capacity=n,expected_code=0xfffffffe);malformed+=1
 archive.close()
 report=dict(status="PASS",source=PIN(source),manifest=PIN(a.manifest.read_bytes()),whole_original_sources=proof,retained_whole_functions=[PIN(t.encode()) for t in selected],original_library=PIN(library.read_bytes()),actual_cache=dict(path=str(source_cache),entries=len(entries),**PIN(data)),original_cases=len(pairs),native_calls=len(calls),malformed_and_buffer_controls=malformed,whole_buffers_sha256=digest.hexdigest(),calls=calls,elapsed_seconds=time.monotonic()-started,gconv_path_configuration_fallback_qualified=False,complete_startup_qualified=False,complete_hardware_network_public_qualified=False)
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k] for k in ("status","original_cases","native_calls","malformed_and_buffer_controls","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
