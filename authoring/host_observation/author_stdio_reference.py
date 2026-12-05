#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Materialize nine complete original CPython functions for stream-option qualification."""
from pathlib import Path
import argparse,hashlib,importlib.util,json
HERE=Path(__file__).resolve().parent
SOURCES={"Python/preconfig.c":"7b4168c466712a894119ada9604d3571016d3142","Python/initconfig.c":"4b0d665b9b1c90e56a1c9ddd372d4fc7fde9eff0","Python/pylifecycle.c":"6963635213a09071f0e7376ac091b0b2036945cd","Python/fileutils.c":"78603d40704f14de4d5ebe86eaa9612fa50f7d8a"}
FUNCTIONS=[("Python/preconfig.c","_Py_GetEnv"),("Python/initconfig.c","config_get_env"),("Python/initconfig.c","PyConfig_SetString"),("Python/initconfig.c","config_set_bytes_string"),("Python/pylifecycle.c","_Py_IsLocaleCoercionTarget"),("Python/fileutils.c","_Py_GetLocaleEncoding"),("Python/initconfig.c","config_get_stdio_errors"),("Python/initconfig.c","config_get_locale_encoding"),("Python/initconfig.c","config_init_stdio_encoding")]
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def outputs(cpython_source):
 spec=importlib.util.spec_from_file_location("stream_whole_function_extract",HERE/"author_startup_options_reference.py");prior=importlib.util.module_from_spec(spec);spec.loader.exec_module(prior)
 texts={};pins={}
 for name,expected in SOURCES.items():
  raw=(cpython_source/name).read_bytes();assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==expected;tokens=raw.decode();texts[name]=tokens;pins[name]={"git_blob":expected,**pin(raw)}
 s=texts["Python/pylifecycle.c"];start=s.index("typedef struct _CandidateLocale {");stop=s.index("\n};",start)+3;targets=s[start:stop].encode();assert b'_TARGET_LOCALES[]'in targets and targets.endswith(b'};')
 pieces=[];functions=[]
 for path,name in FUNCTIONS:
  raw=prior.extract(texts[path],name).encode();pieces.append(raw);functions.append({"name":name,"path":path,**pin(raw)})
 prefix=(HERE/"stdio_reference_prefix.c").read_bytes();suffix=(HERE/"stdio_reference_suffix.c").read_bytes()
 raw=prefix+b"\n"+targets+b"\n\n"+b"\n".join(pieces)+b"\n"+suffix
 proof={"schema":"hepta.runtime.host-stdio.original-c-functions.v1","source":pin(raw),"whole_original_functions":functions,"whole_cpython_inputs":pins,"whole_locale_target_declaration":pin(targets),"prefix":pin(prefix),"suffix":pin(suffix),"byte_decoding_uses_original_CPython_Unicode_codecs":True,"captured_locale_and_preinitialization_are_explicit_preconditions":True,"qualification_only_not_production":True}
 return raw,proof
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--cpython-source",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);raw,proof=outputs(a.cpython_source);(a.output/"stdio-original.c").write_bytes(raw);(a.output/"source-proof.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n");print(json.dumps(proof["source"]),flush=True)
if __name__=="__main__":main()
