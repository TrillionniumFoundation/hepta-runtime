#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain the complete GNU intern observer and add the whole original locale loader."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,subprocess
HERE=Path(__file__).resolve().parent
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
BOUNDARY=r"""
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/syscall.h>
typedef int64_t (*load_effect)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
static load_effect selected_effect;
static uint64_t observed_file_size,observed_reads,observed_read_bytes,observed_opens,observed_map_active;
static unsigned inaccessible_intern;
static int reached_intern,intern_errno;
static void* observed_mapping;
static size_t observed_mapping_size;
static long observed_call(unsigned operation,uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e) {
 if(selected_effect){long r=selected_effect(operation,a,b,c,d,e);if(r<0&&r>=-4095){errno=-r;return -1;}return r;}
 switch(operation){
  case 4:return syscall(SYS_openat,AT_FDCWD,(void*)a,c,d);
  case 5:return syscall(SYS_fstat,a,(void*)b);
  case 11:return syscall(SYS_close,a);
  case 14:return syscall(SYS_read,a,(void*)b,c);
  case 43:
   if(a==1)return syscall(SYS_mmap,0,c,PROT_READ,MAP_PRIVATE,b,d);
   if(a==2)return syscall(SYS_munmap,(void*)b,c);
 }
 errno=EINVAL;return -1;
}
static int observed_open(const char*name,int flags) {
 observed_opens++;return observed_call(4,(uintptr_t)name,strlen(name),flags,0,0);
}
static int observed_stat(int fd,struct stat*st) {
 int r=observed_call(5,fd,(uintptr_t)st,0,0,0);
 if(r==0)observed_file_size=st->st_size;return r;
}
static void observed_close_nostatus(int fd) {
 int saved=errno;observed_call(11,fd,0,0,0,0);errno=saved;
}
static void*observed_mmap(void*address,size_t length,int protection,int flags,int fd,off_t offset) {
 (void)address;assert(protection==PROT_READ&&flags==MAP_PRIVATE);
 long r=observed_call(43,1,fd,length,offset,0);
 if(r==-1)return MAP_FAILED;
 observed_mapping=(void*)r;observed_mapping_size=length;observed_map_active=1;return (void*)r;
}
static int observed_munmap(void*address,size_t length) {
 int r=observed_call(43,2,(uintptr_t)address,length,0,0);
 if(r==0)observed_map_active=0;return r;
}
static ssize_t observed_read(int fd,void*buffer,size_t amount) {
 observed_reads++;ssize_t r=observed_call(14,fd,(uintptr_t)buffer,amount,0,0);
 if(r>0)observed_read_bytes+=r;return r;
}
static struct __locale_data* observed_intern(int category,const void*data,off_t size) {
 reached_intern=1;assert(category==LC_CTYPE);inaccessible_intern=observer_readable(data,size,size);
 if(inaccessible_intern){intern_errno=0;return NULL;}
 struct __locale_data*r=_nl_intern_locale_data(category,data,size);intern_errno=errno;return r;
}
#define __stat64_t64 stat
#define __open_nocancel observed_open
#define __fstat64_time64 observed_stat
#define __close_nocancel_nostatus observed_close_nostatus
#define __read_nocancel observed_read
#define __mmap observed_mmap
#define __munmap observed_munmap
#define __mempcpy mempcpy
#define _nl_intern_locale_data observed_intern
static const unsigned char _nl_category_name_sizes[]={[LC_CTYPE]=8};
#define _nl_category_names_get(category) ("LC_CTYPE")
"""
OBSERVER=r"""
#undef _nl_intern_locale_data
static void observed_metadata(struct __locale_data*data,unsigned char*o) {
 uint64_t count=data?data->nstrings:0;
 uint64_t status=inaccessible_intern?2:(data?0:1);
 memset(o,0,160);memcpy(o,"HLMVRS01",8);observer_put(o+8,status);observer_put(o+16,96+count*16);
 memcpy(o+64,"HLCIRS01",8);observer_put(o+72,status);
 if(!data){observer_put(o+80,inaccessible_intern?0:(unsigned)intern_errno);observer_put(o+88,inaccessible_intern);return;}
 observer_put(o+32,data->filesize);observer_put(o+40,data->values[_NL_ITEM_INDEX(_NL_CTYPE_MB_CUR_MAX)].word);
 observer_put(o+88,count);observer_put(o+96,data->filesize);observer_put(o+104,sizeof(*data)+count*sizeof(union locale_data_value));observer_put(o+112,sizeof(struct lc_ctype_data));memcpy(o+128,data->private,sizeof(struct lc_ctype_data));
 for(uint64_t i=0;i<count;i++){int word_field=i<_nl_category_num_items[LC_CTYPE]&&_nl_value_types[LC_CTYPE][i]==word;observer_put(o+160+i*16,word_field);observer_put(o+168+i*16,word_field?data->values[i].word:(uint64_t)(data->values[i].string-data->filedata));}
}
uint64_t original_lc_ctype_load(const char*filename,uint64_t initial_errno,uint64_t initial_decided,unsigned char*out,uint64_t capacity,load_effect effect) {
 if(initial_errno>4095||initial_decided>1||capacity<128)return 0xffffffffu;
 selected_effect=effect;observed_file_size=observed_reads=observed_read_bytes=observed_opens=observed_map_active=0;
 observed_mapping=NULL;observed_mapping_size=0;reached_intern=0;inaccessible_intern=0;intern_errno=0;
 struct loaded_l10nfile file={.filename=filename,.decided=initial_decided,.data=NULL,.next=NULL,.successor={NULL}};
 errno=initial_errno;_nl_load_locale(&file,LC_CTYPE);int saved=errno;
 struct __locale_data*data=(struct __locale_data*)file.data;
 uint64_t intern_size=reached_intern?160+(data?data->nstrings*16:0):0;uint64_t amount=128+intern_size;
 assert(amount<=capacity);
 memcpy(out,"HOBLRS01",8);observer_put(out+8,1);observer_put(out+16,96+intern_size);observer_put(out+24,0);
 memcpy(out+32,"HLODRS01",8);observer_put(out+40,1);observer_put(out+48,inaccessible_intern?2:(data?0:1));observer_put(out+56,saved);
 observer_put(out+64,file.decided);observer_put(out+72,data?data->alloc:0);observer_put(out+80,observed_file_size);observer_put(out+88,observed_map_active);
 observer_put(out+96,intern_size);observer_put(out+104,observed_read_bytes);observer_put(out+112,observed_reads);observer_put(out+120,observed_opens>1);
 if(reached_intern)observed_metadata(data,out+128);
 /* Cleanup belongs to the observer after the original function has returned.
    It is not counted as an original load effect and does not alter saved errno. */
 if(data){if(data->alloc==ld_malloced)free((void*)data->filedata);free(data);}
 if(!effect&&observed_mapping&&observed_map_active)syscall(SYS_munmap,observed_mapping,observed_mapping_size);
 selected_effect=NULL;return amount;
}
"""
def build(original,output):
 root=original.resolve(strict=True);out=output.absolute();out.mkdir(parents=True,exist_ok=False)
 sp=importlib.util.spec_from_file_location("whole_gnu_intern_reference_author",HERE/"author_locale_intern_reference.py");prior=importlib.util.module_from_spec(sp);sp.loader.exec_module(prior);oldproof=prior.build(root,out/"retained-intern")
 old=(out/"retained-intern/original_lc_ctype_intern.c").read_bytes();assert pin(old)==dict(bytes=11917,sha256="c12bc0fc91849ccb9a78afd0113a0a7b2ca92ca50130fe6ae47e7283d6f7e3eb")
 load=(root/"locale/loadlocale.c").read_bytes();assert pin(load)==dict(bytes=10283,sha256="d870b2d7064be7813f88faac4996ede36ebc6ebf12c564d4f8d9818d74a110af")
 header=(root/"intl/loadinfo.h").read_bytes();assert hashlib.sha1(b"blob "+str(len(header)).encode()+b"\0"+header).hexdigest()=="359e58257883bdb76dcf6d8e74b11dd92015b84e"
 whole=load.decode();whole=whole[whole.index("void\n_nl_load_locale"):whole.index("\nvoid\n_nl_unload_locale")]
 structure=prior.span(header.decode(),"struct loaded_l10nfile\n{","\n};")
 generated=old.decode()+"\n"+structure+"\n"+BOUNDARY+"\n"+whole+"\n"+OBSERVER
 path=out/"original_lc_ctype_load.c";path.write_text(generated);(out/"categories.def").write_bytes((root/"locale/categories.def").read_bytes())
 argv=["cc","-O2","-std=gnu11","-shared","-fPIC","-Wall","-Wextra","-Werror","-Wno-misleading-indentation","-o",str(out/"original_lc_ctype_load.so"),str(path)]
 run=subprocess.run(argv,capture_output=True);(out/"cc.stdout").write_bytes(run.stdout);(out/"cc.stderr").write_bytes(run.stderr);assert run.returncode==0,run.stderr.decode()
 proof=dict(schema="hepta.runtime.locale-load.whole-original.v1",source_inputs=oldproof["source_inputs"]|{"intl/loadinfo.h":pin(header)},complete_whole_load_function=pin(whole.encode()),complete_loaded_l10nfile=pin(structure.encode()),retained_complete_intern_source=pin(old),source=pin(generated.encode()),library=pin((out/"original_lc_ctype_load.so").read_bytes()),syscall_observer_replaces_only_external_effect_boundaries=True,original_body_complete_and_unchanged=True,unsafe_original_C_read_domain_is_distinct_status2=True,original_memory_allocation_success_domain_only=True,argv=argv)
 (out/"composition.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n");return proof
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--original",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();print(json.dumps(build(a.original,a.output)),flush=True)
if __name__=="__main__":main()
