#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe all twelve original GNU category intern functions with complete predecessor source."""
from pathlib import Path
import argparse,ctypes,hashlib,importlib.util,json,struct,subprocess
PRIOR_SHA="d71167f83de7c4763476eba11d50c54b224c70691535487de9439a748fd1bfd2"
SUFFIX="\nstatic unsigned all_category_readable(unsigned cat,const unsigned char*s,size_t available,size_t n){\n if(cat==LC_CTYPE)return observer_readable(s,available,n);\n if(n<8||observer_u32(s)!=LIMAGIC(cat))return 0;\n uint32_t count=observer_u32(s+4);\n if(count<_nl_category_num_items[cat]||8+(uint64_t)count*4>=n)return 0;\n for(uint32_t i=0;i<count;i++){\n  uint32_t off=observer_u32(s+8+(uint64_t)i*4);\n  if(off>n)return 0;\n  if(i>=_nl_category_num_items[cat])return 0;\n  if(_nl_value_types[cat][i]==word){\n   if(!LOCFILE_ALIGNED_P(off))return 0;\n   if(off>available||available-off<4)return 258;\n  }\n }\n return 0;\n}\nuint64_t original_all_category_profile(uint64_t cat,unsigned char*o,uint64_t cap){\n if(cat>=13||cat==LC_ALL)return 0xffffffffu;\n uint64_t n=_nl_category_num_items[cat],need=16+8*n;\n if(cap<need)return 0xfffffffeu;\n observer_put(o,n);observer_put(o+8,LIMAGIC(cat));\n for(uint64_t i=0;i<n;i++)observer_put(o+16+8*i,_nl_value_types[cat][i]==word);\n return need;\n}\n\nuint64_t original_all_category_intern(const unsigned char*s,uint64_t size,uint64_t at,uint64_t n,uint64_t cat,unsigned char*o,uint64_t capacity){\n if(cat>=13||cat==LC_ALL||at>size||n>size-at)return 0xffffffffu;\n if(capacity<160)return 0xfffffffeu;\n unsigned inaccessible=all_category_readable(cat,s+at,size-at,n);\n struct __locale_data*data=NULL;int saved=0;\n if(!inaccessible){errno=0;data=_nl_intern_locale_data(cat,s+at,n);saved=errno;}\n uint64_t status=inaccessible?2:(data?0:(saved==EINVAL?1:3)),count=data?data->nstrings:0;\n if(count>(capacity-160)/16){free(data);return 0xfffffffeu;}\n memset(o,0,160);memcpy(o,\"HLMVRS01\",8);observer_put(o+8,status);observer_put(o+16,96+count*16);\n memcpy(o+64,\"HLAIRS01\",8);observer_put(o+72,status);observer_put(o+120,cat);\n if(!data){observer_put(o+80,inaccessible?0:(unsigned)saved);observer_put(o+88,inaccessible);return 64;}\n observer_put(o+24,at);observer_put(o+32,n);\n observer_put(o+88,count);observer_put(o+96,data->filesize);\n observer_put(o+104,sizeof(*data)+count*sizeof(union locale_data_value));\n if(cat==LC_CTYPE){\n  observer_put(o+40,data->values[_NL_ITEM_INDEX(_NL_CTYPE_MB_CUR_MAX)].word);\n  observer_put(o+112,sizeof(struct lc_ctype_data));memcpy(o+128,data->private,sizeof(struct lc_ctype_data));\n }\n for(uint64_t i=0;i<count;i++){\n  int w=i<_nl_category_num_items[cat]&&_nl_value_types[cat][i]==word;\n  observer_put(o+160+i*16,w);\n  observer_put(o+168+i*16,w?data->values[i].word:(uint64_t)(data->values[i].string-data->filedata));\n }\n free(data);return 64;\n}\n"

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def build(runtime,original,output):
 r=runtime.resolve(strict=True);root=original.resolve(strict=True);out=output.resolve();out.mkdir(parents=True,exist_ok=False)
 prior=r/"authoring/host_observation/author_locale_intern_reference.py";raw=prior.read_bytes();assert pin(raw)["sha256"]==PRIOR_SHA
 sp=importlib.util.spec_from_file_location("all_category_original_prior",prior);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
 old=m.build(root,out/"retained");whole=(out/"retained/original_lc_ctype_intern.c").read_bytes()
 complete=whole+b"\n"+SUFFIX.encode();source=out/"original_all_category_intern.c";source.write_bytes(complete)
 (out/"categories.def").write_bytes((root/"locale/categories.def").read_bytes())
 authority=json.loads((root/"authority.json").read_bytes());primary={}
 for rel in("locale/langinfo.h","locale/locale.h"):
  row=next(x for x in authority["whole_files"]if x["path"]==rel);b=(root/rel).read_bytes();assert pin(b)==dict(bytes=row["bytes"],sha256=row["sha256"])
  assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==row["git_blob_sha1"];primary[rel]=row
  (out/Path(rel).name).write_bytes(b)
 def compile_one(name,headers):
  target=out/name;c=["cc","-O2","-std=gnu11","-shared","-fPIC","-Wl,-Bsymbolic","-Wall","-Wextra","-Werror"]
  if headers:c+=["-I",str(out)]
  c+=["-o",str(target),str(source)];x=subprocess.run(c,capture_output=True)
  (out/(name+".stdout")).write_bytes(x.stdout);(out/(name+".stderr")).write_bytes(x.stderr);assert x.returncode==0,x.stderr.decode();return target,c
 native,argv=compile_one("original_all_category_intern.so",True);host,hostargv=compile_one("host_all_category_intern.so",False)

 def profile(path):
  lib=ctypes.CDLL(str(path));f=lib.original_all_category_profile;f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;rows=[]
  for cat in range(13):
   if cat==6:continue
   b=ctypes.create_string_buffer(8192);n=int(f(cat,b,8192));assert 16<=n<=8192 and n%8==0;words=struct.unpack("<"+"Q"*(n//8),b.raw[:n]);assert words[0]*8+16==n
   rows.append(dict(category=cat,count=words[0],magic=words[1],word_indices=[i for i,x in enumerate(words[2:])if x]))
  return rows
 rows=profile(native);assert rows==profile(host),"complete original versus actual system category table drift"
 assert rows[0]["count"]==86 and rows[0]["word_indices"]==[13,17,18,19,30,51,52,53,54,55,56,57,58,59,60,61,66,68,70,71]
 p=dict(schema="hepta.runtime.gnu-locale-all-category-profile.v1",original_commit="04e750e75b73957cf1c791535a3f4319534a52fc",categories=rows,complete_original_tables=True,whole_system_and_original_header_table_projections_equal=True)
 (out/"profile.json").write_text(json.dumps(p,sort_keys=True,indent=2)+"\n")
 report=dict(schema="hepta.runtime.gnu-locale-all-category.original.v1",status="PASS",whole_prior_author=pin(raw),whole_prior_generated_source=pin(whole),whole_original_four_functions_and_tables_unchanged=True,complete_all_category_struct_fields=True,explicit_unsafe_mapping_domain=True,primary_headers=primary,source=pin(complete),library=pin(native.read_bytes()),profile=pin((out/"profile.json").read_bytes()),argv=argv,actual_system_header_argv=hostargv,retained=old)
 (out/"composition.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");return report
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","original","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();print(json.dumps(build(a.runtime,a.original,a.output)),flush=True)
if __name__=="__main__":main()
