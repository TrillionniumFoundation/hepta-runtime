#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare HIA locale path enumeration with complete unmodified GNU original functions."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,itertools,json,random,struct,subprocess,sys,time
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
WORD=lambda t:int.from_bytes(t.encode(),"little")
ORIGINALS={
 "intl/l10nflist.c":"e99d88080b7d5512c31b964a4116e8d876a2c445",
 "intl/explodename.c":"f4b04e7478d6f47e8ba5f2bc70d28fcac054f687",
 "intl/loadinfo.h":"359e58257883bdb76dcf6d8e74b11dd92015b84e",
 "string/argz-ctsep.c":"3a2dcc9931271c449364036ccac020a41d65a36f",
 "string/argz-addsep.c":"509559dee427a6b1ea570cb048c3890c795d1bbb"}
DRIVER=r"""
#define _GNU_SOURCE 1
#include <argz.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "loadinfo.h"
extern error_t __argz_create_sep(const char *,int,char **,size_t *);
extern error_t __argz_add_sep(char **,size_t *,const char *,int);
static void word(unsigned char **p,uint64_t v){memcpy(*p,&v,8);*p+=8;}
int observe(const char *name,const char *path,const char *defaults,void **output,size_t *extent){
 char *copy=strdup(name),*dirs=NULL;size_t dirlen=0;
 const char *language,*modifier,*territory,*codeset,*normal;
 if(!copy)return -1;
 int mask=_nl_explode_name(copy,&language,&modifier,&territory,&codeset,&normal);
 if(mask<0){free(copy);return -2;}
 if(__argz_create_sep(path,':',&dirs,&dirlen)||__argz_add_sep(&dirs,&dirlen,defaults,':')||!dirlen){free(copy);return -3;}
 struct loaded_l10nfile *list=NULL,*root=_nl_make_l10nflist(&list,dirs,dirlen,mask,language,territory,codeset,normal,modifier,"LC_CTYPE",1);
 if(!root){free(dirs);free(copy);return -4;}
 size_t cs=codeset?strlen(codeset):0,ns=(mask&XPG_NORM_CODESET)?strlen(normal):0,count=0,total=64+cs+ns;
 if(!root->decided){++count;total+=8+strlen(root->filename);}
 for(size_t i=0;root->successor[i];++i)if(!root->successor[i]->decided){++count;total+=8+strlen(root->successor[i]->filename);}
 unsigned char *raw=malloc(total),*p=raw;if(!raw)return -5;
 word(&p,0x3130534f434f4c48ULL);word(&p,codeset!=NULL);word(&p,mask);word(&p,cs);word(&p,ns);word(&p,count);word(&p,0);word(&p,0);
 if(cs){memcpy(p,codeset,cs);p+=cs;}if(ns){memcpy(p,normal,ns);p+=ns;}
 if(!root->decided){size_t n=strlen(root->filename);word(&p,n);memcpy(p,root->filename,n);p+=n;}
 for(size_t i=0;root->successor[i];++i)if(!root->successor[i]->decided){size_t n=strlen(root->successor[i]->filename);word(&p,n);memcpy(p,root->successor[i]->filename,n);p+=n;}
 if((size_t)(p-raw)!=total)abort();
 while(list){struct loaded_l10nfile *next=list->next;free((void*)list->filename);free(list);list=next;}
 if(mask&XPG_NORM_CODESET)free((void*)normal);free(dirs);free(copy);*output=raw;*extent=total;return 0;
}
void observe_free(void *p){free(p);}
"""
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in ("runtime","manifest","authority","authority-extra","output"):p.add_argument("--"+key,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True)
 a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);original=out/"original";original.mkdir()
 records=[]
 for path,wanted in ORIGINALS.items():
  source=next((root/path for root in (a.authority,a.authority_extra) if (root/path).is_file()),None);assert source is not None,path
  raw=source.read_bytes();blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest();assert blob==wanted,(path,blob,wanted)
  (original/Path(path).name).write_bytes(raw);records.append(dict(path=path,git_blob_sha1=blob,**PIN(raw)))
 (original/"observer.c").write_text(DRIVER);library=original/"observer.so"
 command=["cc","-std=gnu11","-O2","-shared","-fPIC","-Wl,-Bsymbolic","-D_GNU_SOURCE=1","-DHAVE_ARGZ_H=1","-DHAVE_ARGZ_COUNT=1","-DHAVE_ARGZ_STRINGIFY=1","-DHAVE_ARGZ_NEXT=1","-DHAVE_STPCPY=1","-DIS_IN(x)=0","-Dweak_alias(a,b)=","-include","locale.h","-I",str(original),*[str(original/x) for x in ("l10nflist.c","explodename.c","argz-ctsep.c","argz-addsep.c","observer.c")],"-o",str(library)]
 completed=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE);(out/"compile.argv.json").write_text(json.dumps(command,indent=2));(out/"compile.stdout").write_bytes(completed.stdout);(out/"compile.stderr").write_bytes(completed.stderr);assert completed.returncode==0,completed.stderr.decode()
 lib=ctypes.CDLL(str(library));lib.observe.argtypes=[ctypes.c_char_p]*3+[ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(ctypes.c_size_t)];lib.observe.restype=ctypes.c_int;lib.observe_free.argtypes=[ctypes.c_void_p]
 def observe(name,path,default):
  ptr=ctypes.c_void_p();n=ctypes.c_size_t();assert lib.observe(name,path,default,ctypes.byref(ptr),ctypes.byref(n))==0
  raw=ctypes.string_at(ptr,n.value);lib.observe_free(ptr)
  _,present,mask,cs,ns,count,z1,z2=struct.unpack_from("<8Q",raw);assert z1==z2==0;at=64;codes=raw[at:at+cs];at+=cs;normal=raw[at:at+ns];at+=ns;paths=[]
  for _ in range(count):
   size=struct.unpack_from("<Q",raw,at)[0];at+=8;paths.append(raw[at:at+size]);at+=size
  assert at==len(raw);return (present,mask,codes,normal,paths,raw)
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256)
 source=(a.runtime/"native/host_observation_locale_paths.hepta").read_bytes();case_rows=[];calls=0;malformed=0;started=time.monotonic()
 archive=gzip.open(out/"complete-native-buffers.bin.gz","xb",compresslevel=1);digest=hashlib.sha256()
 def wire(name,path,default,cursor):return PACK(WORD("HLOCPQ01"),1,cursor,len(name),len(path),len(default),0,0)+name+path+default
 def check(raw,expected,label,workcap=None,outcap=None,code_expected=None):
  nonlocal calls
  workcap=workcap if workcap is not None else 2048+len(raw);outcap=outcap if outcap is not None else max(128,len(expected)+17)
  code,result,work=module.invoke_raw(raw,output_capacity=outcap,workspace_capacity=workcap,output_fill=165,workspace_fill=90)
  target=len(expected) if code_expected is None else code_expected
  assert code==target,(label,code,target)
  assert result==expected+b"\xa5"*(outcap-len(expected)),(label,result[:300].hex(),expected[:300].hex())
  body=PACK(len(raw),code,len(result),len(work))+raw+result+work;position=archive.tell();archive.write(body);digest.update(body);calls+=1
  if workcap>=256 and code==0xffffffef:
   need=struct.unpack_from("<Q",work,208)[0];assert need==len(raw)-64+1056
   assert work[:208]==b"\x5a"*208 and work[216:]==b"\x5a"*(workcap-216)
  elif code in (0xffffffff,0xfffffffe):assert work==b"\x5a"*workcap,(label,"refused work changed")
  elif code!=0xffffffee:
   needed=1056+len(raw)-64
   assert work[needed:]==b"\x5a"*max(0,workcap-needed),(label,"tail changed")
  return position,work
 names=set([b"",b"C",b"POSIX",b"C.UTF-8",b"C.utf8",b"en_US.UTF-8@TRANSLIT",b".utf8",b"_US.UTF-8",b"@modifier",b"foo__US..utf8@@strange",b"../C.utf8",b"/absolute"])
 for language,territory,codeset,modifier in itertools.product((b"en",b"C",b"x-\xff"),(b"",b"_US",b"_"),(b"",b".UTF-8",b".utf8",b".123",b".---",b".",b".u_t_F8"),(b"",b"@euro",b"@")):names.add(language+territory+codeset+modifier)
 rng=random.Random(0x10ca1e);alphabet=b"ABCxyz._@-:!0129"+bytes(range(128,256))
 for _ in range(180):names.add(bytes(rng.choice(alphabet) for _ in range(rng.randrange(0,70))))
 paths=(b"",b"/one",b"/a:/b",b":/a::/b:",b":",b":::",b"/same:/same",b".:../relative:/")
 pairs=[(name,path,b"/usr/lib/locale") for name in sorted(names) for path in paths]
 pairs += [(b"x_T.UTF-8@m",b"/a:/b",d) for d in (b":",b":/x:",b"/a:/b",b"/",b".")]
 pairs += [(b"en_US.UTF-8@x",b"x"*size,b"/usr/lib/locale") for size in (65535,65536,131070,1048577)]
 pairs += [(b"x"*size+b"_US.UTF-8@euro",b"/a",b"/d") for size in (255,256,4097,65537)]
 for index,(name,path,default) in enumerate(pairs):
  present,mask,codes,normal,candidates,original_raw=observe(name,path,default)
  start=calls
  for cursor,candidate in enumerate(candidates):
   expected=PACK(WORD("HLOCPS01"),0,cursor+1,len(codes),len(normal),len(candidate),mask,present,0,0,0,0)+codes+normal+candidate
   check(wire(name,path,default,cursor),expected,("path",index,cursor))
  for cursor in (len(candidates),len(candidates)+1,0xffffffffffffffff):
   expected=PACK(WORD("HLOCPS01"),1,cursor,len(codes),len(normal),0,mask,present,0,0,0,0)+codes+normal
   check(wire(name,path,default,cursor),expected,("done",index,cursor))
  case_rows.append(dict(index=index,name_hex=name.hex(),path=PIN(path),default_hex=default.hex(),candidates=len(candidates),original=PIN(original_raw),first_native_call=start,native_calls=calls-start))
  if index%250==0:print("PATHS",index,len(pairs),calls,flush=True)
 sample=wire(b"en_US.UTF-8@euro",b"/x:/y",b"/usr/lib/locale",0);present,mask,codes,normal,candidates,_=observe(b"en_US.UTF-8@euro",b"/x:/y",b"/usr/lib/locale");expected=PACK(WORD("HLOCPS01"),0,1,len(codes),len(normal),len(candidates[0]),mask,present,0,0,0,0)+codes+normal+candidates[0]
 for size in range(64):
  check(sample[:size],b"",("short-header",size),code_expected=0xffffffff);malformed+=1
 for offset in (0,8,24,32,40,48,56):
  for value in (0,2,0xffffffffffffffff):
   bad=bytearray(sample);struct.pack_into("<Q",bad,offset,value)
   if bytes(bad)==sample:continue
   if offset in (24,32,40) and value not in (0xffffffffffffffff,):continue
   check(bytes(bad),b"",("bad-word",offset,value),code_expected=0xffffffff);malformed+=1
 for offset in (64,69,len(sample)-1):
  bad=bytearray(sample);bad[offset]=0;check(bytes(bad),b"",("NUL",offset),code_expected=0xffffffff);malformed+=1
 for workcap in (0,1,255):
  check(sample,b"",("short-work",workcap),workcap=workcap,code_expected=0xfffffffe);malformed+=1
 for workcap in (256,512,1024):
  check(sample,b"",("grow-work",workcap),workcap=workcap,code_expected=0xffffffef);malformed+=1
 for outcap in (0,1,95):
  check(sample,b"",("short-out",outcap),outcap=outcap,code_expected=0xfffffffe);malformed+=1
 for outcap in (96,len(expected)-1):
  _,work=check(sample,b"",("grow-out",outcap),outcap=outcap,code_expected=0xffffffee);assert struct.unpack_from("<Q",work,216)[0]==len(expected);malformed+=1
 archive.close()
 report=dict(status="PASS",source=PIN(source),manifest=PIN(a.manifest.read_bytes()),whole_original_sources=records,original_library=PIN(library.read_bytes()),cases=len(pairs),native_calls=calls,malformed_and_buffer_controls=malformed,whole_buffers_sha256=digest.hexdigest(),case_rows=case_rows,elapsed_seconds=time.monotonic()-started,actual_file_reads_qualified=False,complete_startup_qualified=False,complete_hardware_network_public_qualified=False)
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k] for k in ("status","cases","native_calls","malformed_and_buffer_controls","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
