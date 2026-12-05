#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build an observer around four whole pinned GNU locale intern functions."""
from pathlib import Path
import argparse,hashlib,json,subprocess
PINS={"locale/loadlocale.c":(10283,"d870b2d7064be7813f88faac4996ede36ebc6ebf12c564d4f8d9818d74a110af"),"locale/localeinfo.h":(15593,"e35769f13ed7e4b95408724db8b353eb26a794fe4718041082000bd932ab8e3e"),"locale/categories.def":(21128,"2140d76267679ba5924ceaebcf0a1899a4fcc6d2e56f9e66b1320073127900f2")}
def pin(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def span(raw,start,end):
 at=raw.index(start);return raw[at:raw.index(end,at)+len(end)]
PREFIX=r"""
#define _GNU_SOURCE 1
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <locale.h>
#include <langinfo.h>
#include <errno.h>
#include <sys/types.h>
#define __set_errno(value) (errno=(value))
#define LIMAGIC(category) ((unsigned int)(0x20090720 ^ (category)))
"""
SUFFIX=r"""
_Static_assert(sizeof(struct __locale_data)==56,"original LP64 locale layout");
_Static_assert(offsetof(struct __locale_data,values)==56,"original values");
_Static_assert(sizeof(struct lc_ctype_data)==24,"original complete private cache");
_Static_assert(offsetof(struct lc_ctype_data,outdigit_translation_needed)==8,"private bool");
_Static_assert(offsetof(struct lc_ctype_data,outdigit_bytes)==9,"private lengths");
_Static_assert(offsetof(struct lc_ctype_data,outdigit_bytes_all_equal)==19,"private equal");
static void observer_put(unsigned char*p,uint64_t v){memcpy(p,&v,8);}
static uint32_t observer_u32(const unsigned char*p){uint32_t v;memcpy(&v,p,4);return v;}
/* This classifier solely excludes reads outside the explicitly supplied
   mapping. It does not replace any validation or cache calculation in the
   four complete original functions below. Original early refusal is kept. */
static unsigned observer_readable(const unsigned char*s,size_t available,size_t n) {
 if(n<8||observer_u32(s)!=LIMAGIC(LC_CTYPE))return 0;
 uint32_t count=observer_u32(s+4);
 if(count<_nl_category_num_items[LC_CTYPE]||8+(uint64_t)count*4>=n)return 0;
 for(uint32_t i=0;i<count;i++){
  uint32_t off=observer_u32(s+8+(uint64_t)i*4);
  if(off>n)return 0;
  if(i<_nl_category_num_items[LC_CTYPE]&&_nl_value_types[LC_CTYPE][i]==word){
   if(!LOCFILE_ALIGNED_P(off))return 0;
   if(off>available||available-off<4)return 258;
  }
 }
 for(unsigned i=0;i<10;i++){
  uint32_t off=observer_u32(s+8+(uint64_t)(_NL_ITEM_INDEX(_NL_CTYPE_OUTDIGIT0_MB)+i)*4);
  if(off>=available)return 259;
  if(s[off]=='0'+i){
   if(available-off<2)return 259;
   if(s[off+1]==0)continue;
  }
  if(memchr(s+off,0,available-off)==NULL)return 259;
 }
 return 0;
}
uint64_t original_lc_ctype_intern(const unsigned char*s,uint64_t size,uint64_t at,uint64_t n,unsigned char*o,uint64_t capacity) {
 if(at>size||n>size-at)return 0xffffffffu;
 if(capacity<160)return 0xfffffffeu;
 unsigned inaccessible=observer_readable(s+at,size-at,n);
 struct __locale_data*data=NULL;int saved=0;
 if(!inaccessible){errno=0;data=_nl_intern_locale_data(LC_CTYPE,s+at,n);saved=errno;}
 uint64_t status=inaccessible?2:(data?0:(saved==EINVAL?1:3));
 uint64_t count=data?data->nstrings:0;
 if(count>(capacity-160)/16){free(data);return 0xfffffffeu;}
 memset(o,0,160);
 memcpy(o,"HLMVRS01",8);observer_put(o+8,status);observer_put(o+16,96+count*16);
 memcpy(o+64,"HLCIRS01",8);observer_put(o+72,status);
 if(!data){observer_put(o+80,inaccessible?0:(unsigned)saved);observer_put(o+88,inaccessible);return 64;}
 observer_put(o+24,at);observer_put(o+32,n);
 observer_put(o+40,data->values[_NL_ITEM_INDEX(_NL_CTYPE_MB_CUR_MAX)].word);
 observer_put(o+88,count);observer_put(o+96,data->filesize);
 observer_put(o+104,sizeof(*data)+count*sizeof(union locale_data_value));observer_put(o+112,sizeof(struct lc_ctype_data));
 memcpy(o+128,data->private,sizeof(struct lc_ctype_data));
 for(uint64_t i=0;i<count;i++){
  int w=i<_nl_category_num_items[LC_CTYPE]&&_nl_value_types[LC_CTYPE][i]==word;
  observer_put(o+160+i*16,w);
  observer_put(o+168+i*16,w?data->values[i].word:(uint64_t)(data->values[i].string-data->filedata));
 }
 free(data);return 64;
}
"""
def build(original,output):
 root=original.resolve(strict=True);out=output.absolute();out.mkdir(parents=True,exist_ok=False);sources={}
 for rel,(n,sha)in PINS.items():
  b=(root/rel).read_bytes();assert pin(b)==dict(bytes=n,sha256=sha),rel;sources[rel]=b
 load=sources["locale/loadlocale.c"].decode();info=sources["locale/localeinfo.h"].decode()
 structs=[span(info,"struct __locale_data\n{","\n};"),span(info,"enum value_type\n{","\n};"),span(info,"struct lc_ctype_data\n{","\n};")]
 align=span(info,"#define LOCFILE_ALIGN\t", "#define LOCFILE_ALIGNED_P(x)\t(((x) & LOCFILE_ALIGN_MASK) == 0)")
 at=load.index("static const size_t _nl_category_num_items[]");end=load.index("\nvoid\n_nl_load_locale",at);whole=load[at:end]
 assert whole.count("_nl_intern_locale_data_fill_cache_ctype (")==2 and whole.count("struct __locale_data *\n_nl_intern_locale_data (")==1
 license=load[:load.index("#include <assert.h>")]
 generated=license+PREFIX+"\n".join(structs)+"\n"+align+"\n"+whole+"\n"+SUFFIX
 (out/"original_lc_ctype_intern.c").write_text(generated);(out/"categories.def").write_bytes(sources["locale/categories.def"])
 argv=["cc","-O2","-std=gnu11","-shared","-fPIC","-Wall","-Wextra","-Werror","-o",str(out/"original_lc_ctype_intern.so"),str(out/"original_lc_ctype_intern.c")]
 run=subprocess.run(argv,capture_output=True);(out/"cc.stdout").write_bytes(run.stdout);(out/"cc.stderr").write_bytes(run.stderr);assert run.returncode==0,run.stderr.decode()
 proof=dict(schema="hepta.runtime.locale-intern.original-functions.v1",complete_original_function_count=4,complete_original_static_type_tables=True,source_inputs={k:pin(v)for k,v in sources.items()},whole_original_region=pin(whole.encode()),whole_original_structures=[pin(x.encode())for x in structs],source=pin(generated.encode()),library=pin((out/"original_lc_ctype_intern.so").read_bytes()),system_langinfo_header=pin(Path("/usr/include/langinfo.h").read_bytes()),explicit_excluded_memory_domain="original unbounded C read outside the supplied mapping; distinct status2, never reported as original EINVAL",original_malloc_and_cache_code_unchanged=True,argv=argv)
 (out/"composition.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n");return proof
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--original",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();print(json.dumps(build(a.original,a.output)),flush=True)
if __name__=="__main__":main()
