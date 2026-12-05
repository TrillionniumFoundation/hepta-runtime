#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive an explicit failed-spawn/errno-zero admission variant from full HIA."""
import argparse
import hashlib
import json
from pathlib import Path
SOURCE="native/ssh_request_admission.hepta"
SOURCE_SHA256="b46de2b5d186a21725edeb463a8008eb351e2a300e60ba750e4441dd2052bf2b"
OLD_HEADER="hia-asm.v1 hepta.hia.program.v8 ssh_request_admission\n"
NEW_HEADER="hia-asm.v1 hepta.hia.program.v8 runtime_ssh_exec_path_admission_v1\n"
OLD="  v243:bool = bool.or(v240,v242)\n"
NEW="  v243:bool = bool.or(v242,v242)\n"
CONTEXT="""block b18(v182:mutbuf,v183:mutbuf,v184:u64,v186:u64,v187:u64)
  v239:u64 = const() {"value":0}
  v240:bool = compare.eq(v186,v239)
  v241:u64 = const() {"value":4095}
  v242:bool = compare.gt(v186,v241)
"""
def identity(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def derive(runtime):
    raw=(runtime/SOURCE).read_bytes();text=raw.decode()
    assert hashlib.sha256(raw).hexdigest()==SOURCE_SHA256
    assert text.startswith(OLD_HEADER) and text.count(CONTEXT+OLD)==1
    assert text.index("fn f1(")<text.index(CONTEXT)<text.index("fn f2(")
    modified=text.replace(OLD_HEADER,NEW_HEADER,1).replace(CONTEXT+OLD,CONTEXT+NEW,1).encode()
    assert modified.decode().replace(NEW_HEADER,OLD_HEADER,1).replace(CONTEXT+NEW,CONTEXT+OLD,1)==text
    result=dict(schema="hepta.runtime.ssh-exec-search-admission-source.v1",
        original_path=SOURCE,original=identity(raw),source=identity(modified),
        author=identity(Path(__file__).read_bytes()),
        delta=[dict(before=OLD_HEADER,after=NEW_HEADER),
               dict(function="f1",block="b18",before=OLD,after=NEW)],
        retained_checks=["explicit failed-spawn tag","error at most4095","success capability",
                         "effect sequence","original request identity","original guard custody"],
        newly_admitted="failed spawn with errno0 after confirmed original failed-exec reap",
        old_zero_error_refusal_unchanged=True,original_actor_qualification_reused=False,
        public_route_qualified=False)
    return modified,(json.dumps(result,sort_keys=True,indent=2)+"\n").encode()
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();source,proof=derive(a.runtime.resolve(strict=True));a.output.mkdir(parents=True)
    prefix=a.output/"public_process_exec_path_admission_v1"
    prefix.with_suffix(".hepta").write_bytes(source)
    prefix.with_name(prefix.name+"_composition.json").write_bytes(proof)
if __name__=="__main__":main()
