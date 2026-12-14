#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain all original twelve cases and add actual pre-admission domains."""
import ast,hashlib,json,types
from pathlib import Path
PRIOR=dict(bytes=8209,sha256="1a5ef05031fe42e684a2bcb45a20b9a463be5b07370041ed492ece917b029f31")
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def derive(runtime,folder):
    folder=Path(folder);raw=(folder/"derive_custody.py").read_bytes();assert pin(raw)==PRIOR
    m=types.ModuleType("prequeue_all_prior_cases");m.__file__=str(folder/"derive_custody.py")
    exec(compile(raw,m.__file__,"exec",dont_inherit=True),m.__dict__)
    original,prior=m.cases(runtime,folder)
    text=original.decode();changes=[]
    extra=(folder/"prequeue_case_extra.py").read_text()
    tree=ast.parse(text);fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="worker")
    lines=text.splitlines(keepends=True)
    old="".join(lines[fn.lineno-1:fn.end_lineno])
    new=extra.rstrip("\n")
    def edit(before,after,count=1):
        nonlocal text
        assert before!=after and text.count(before)==count and after not in text,before
        text=text.replace(before,after);changes.append(dict(before=before,after=after,count=count))
    edit(old,new)
    edit('str(self.trace), str(executable), str(folder)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,',
         'str(self.trace), str(executable), str(folder), PREQUEUE_CASE_OPTION], stdin=subprocess.PIPE, stdout=subprocess.PIPE,')
    edit('"trace=execve,clone,fork,vfork,setpgid,getpgrp,getpid,prctl,pipe2,fcntl,dup3,read,write,close,"',
         '"trace=execve,clone,clone3,fork,vfork,setpgid,getpgrp,getpid,prctl,pipe2,fcntl,dup3,read,write,close,"')
    edit('    assert report["status"] == "OWNED_MASTER_CUSTODY_TWELVE_CASES_EXECUTED"\n',
         '    assert report["status"] == "PREQUEUE_THIRTY_TWO_CASES_EXECUTED"\n')
    edit('assert observed["status"] == "OWNED_MASTER_CUSTODY_TWELVE_CASES_EXECUTED" and not observed["cleanup_errors"]',
         'assert observed["status"] == "PREQUEUE_THIRTY_TWO_CASES_EXECUTED" and not observed["cleanup_errors"]')
    edit('report.update(status="OWNED_MASTER_CUSTODY_TWELVE_CASES_EXECUTED", passed=len(observed["cases"]),',
         'report.update(status="PREQUEUE_THIRTY_TWO_CASES_EXECUTED", passed=len(observed["cases"]),')
    inverse=text
    for row in reversed(changes):
        assert inverse.count(row["after"])==row["count"]
        inverse=inverse.replace(row["after"],row["before"])
    assert inverse.encode()==original
    def method(t,name):
        x=ast.parse(t)
        return next(n for n in x.body if isinstance(n,ast.FunctionDef) and n.name==name)
    # The disposable namespace, actual kernel tracing and every original
    # 3/8/9/110-second caller guard remain present in the independent program.
    assert 'timeout=110)' in text and 'self.process.wait(timeout=8)' in text
    assert ast.dump(method(original,"verify_trace"),include_attributes=False)==ast.dump(method(text,"verify_trace"),include_attributes=False)
    additions=text.encode()
    return {"qualify_prequeue_original.py":original,"qualify_prequeue_cases.py":additions},dict(
        schema="hepta.runtime.prequeue-case-source-relation.v1",
        prior_twelve=prior,original_twelve_program=pin(original),
        additional_program=pin(additions),extra=pin(extra.encode()),changes=changes,
        complete_prior_program_inverse_exact=True,
        original_twelve_case_program_byte_exact=True,all_original_time_limits_unchanged=True,
        additional_cases=32,original_cases=12,actual_native_qualified=False,
        prequeue_cancellation_qualified=False,public_hub_integrated=False,production_activated=False)
if __name__=="__main__":
    import argparse,os
    os.umask(0o022);p=argparse.ArgumentParser()
    for n in ("runtime","source","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    values,proof=derive(a.runtime,a.source)
    for name,raw in values.items():(a.output/name).write_bytes(raw)
    (a.output/"PREQUEUE_CASE_RELATION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(status="PREQUEUE_CASE_SOURCE_PASS",products=len(values),additional_cases=32,native_execution=False)))
