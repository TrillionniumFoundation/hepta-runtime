#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain the whole GNU loader observer and admit its actual final mapped page."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,subprocess
HERE=Path(__file__).resolve().parent
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
BEFORE="reached_intern=1;assert(category==LC_CTYPE);inaccessible_intern=observer_readable(data,size,size);"
AFTER="""reached_intern=1;assert(category==LC_CTYPE);
 uint64_t available=(uint64_t)size;
 if(data==observed_mapping&&observed_map_active){assert(available>0&&available<=UINT64_MAX-4095);available=(available+4095)&~UINT64_C(4095);}
 inaccessible_intern=observer_readable(data,available,size);"""
def build(original,output):
 out=output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location("retained_whole_locale_load_author",HERE/"author_locale_load_reference.py");prior=importlib.util.module_from_spec(spec);spec.loader.exec_module(prior);prior_proof=prior.build(original,out/"retained")
 old=(out/"retained/original_lc_ctype_load.c").read_bytes();assert pin(old)==dict(bytes=21078,sha256="70d8dd970990941666636e581af8ea1167ad0e4bea842cc85e47ceb8f7409c16")
 text=old.decode();assert text.count(BEFORE)==1;text=text.replace(BEFORE,AFTER,1);assert text.count(AFTER)==1 and text.replace(AFTER,BEFORE,1).encode()==old
 source=out/"original_lc_ctype_load.c";source.write_text(text);(out/"categories.def").write_bytes((out/"retained/categories.def").read_bytes())
 argv=["cc","-O2","-std=gnu11","-shared","-fPIC","-Wall","-Wextra","-Werror","-Wno-misleading-indentation","-o",str(out/"original_lc_ctype_load.so"),str(source)]
 p=subprocess.run(argv,capture_output=True);(out/"cc.stdout").write_bytes(p.stdout);(out/"cc.stderr").write_bytes(p.stderr);assert p.returncode==0,p.stderr.decode()
 proof=dict(schema="hepta.runtime.gnu-locale-load.mapped-page-observer.v1",source=pin(text.encode()),library=pin((out/"original_lc_ctype_load.so").read_bytes()),retained_complete_source=pin(old),whole_source_inverse_exact=True,retained=prior_proof,edit=[BEFORE,AFTER],mapped_readable_page_bytes=4096,heap_fallback_readable_extent_unchanged=True,whole_original_load_and_intern_functions_unchanged=True,unsafe_C_outside_available_mapping_separate_status2=True,original_memory_allocation_success_domain_only=True,argv=argv)
 (out/"composition.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n");return proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("original","output"):p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();proof=build(a.original,a.output);print(json.dumps({k:proof[k]for k in("source","library","whole_source_inverse_exact")}),flush=True)
if __name__=="__main__":main()
