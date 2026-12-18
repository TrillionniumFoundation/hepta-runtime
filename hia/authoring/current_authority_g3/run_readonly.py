#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the four original readonly gates on a complete current capsule.

This consumes prior actual native/Rust evidence. It grants no native mapping,
installation or production authority. The original execution wrapper, sixteen
mutation methods, qualification function and eleven-probe guard are unchanged.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time
import traceback
import types

BASE='runtime-source/tests/hia_native/public_authority_ci/owner-reference/tests/hia_native/caller_owner_export/'
EXECUTION={'bytes':8636,'sha256':'1fcbd73f03d22958bb9d9cc16399edd3c19116ecf7edf2a850abd8b810c22aaa'}
CONTROLS={'bytes':6992,'sha256':'fa6e076ea054b06d9c4c8229ba620ac55f42cf5a1b0f00f68151366292598fa7'}
QUALIFICATION={'bytes':14344,'sha256':'992a0edf13f98bd03c2daf5283a4117bdd6d96e221e33e73f83b49e45cbad179'}
GUARD={'bytes':6434,'sha256':'9336c0bd5362e055efaa5db55986bd113f50f0f726d47a1c2d3bdece49279537'}
RUNTIME='fe512d82019e6b93007c01875e2d7b145153068b'
HEPTA='03b2e88c5c4b512d72331cc9870909ef59ea5556'

def require(ok,reason):
    if not ok:raise ValueError(reason)

def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

def encoded(value):return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()

def stamp(value):
    return (value.st_dev,value.st_ino,value.st_mode,value.st_nlink,value.st_uid,
            value.st_gid,value.st_size,value.st_mtime_ns,value.st_ctime_ns)

def regular(path):
    path=Path(path).absolute()
    require(path.resolve(strict=True)==path,'canonical single source pathname required')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        first=os.fstat(fd)
        require(stat.S_ISREG(first.st_mode) and first.st_nlink==1
                and not stat.S_IMODE(first.st_mode)&0o7000,'single-link regular source required')
        chunks=[]
        while block:=os.read(fd,1<<20):chunks.append(block)
        raw=b''.join(chunks)
        require(len(raw)==first.st_size and stamp(first)==stamp(os.fstat(fd))==stamp(path.lstat()),
                'complete source changed during capture')
        return raw,stamp(first)
    finally:os.close(fd)

def source_module(name,path,raw):
    require(name not in sys.modules,'captured orchestrator module already owned')
    module=types.ModuleType(name);module.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True),module.__dict__)
    return module

def bootstrap(path,raw):
    require(type(raw) is bytes and raw,'complete captured semantic program required')
    return ('import sys\np='+repr(str(path))+'\nr='+repr(raw)+
            '\nsys.argv=[p]+sys.argv[1:]\n'+
            'exec(compile(r,p,"exec",dont_inherit=True),{"__name__":"__main__","__file__":p})\n')

def live_origins(capsule):
    """Outside the read-only guard, re-read every actual original identity."""
    total=0
    for name,row in capsule.origins.items():
        require(row['path']==name,'sealed original pathname differs')
        raw,identity=regular(name)
        require(identity==tuple(row['identity']) and pin(raw)=={k:row[k] for k in ('bytes','sha256')}
                and stat.S_IMODE(identity[2])==row['mode'],
                'actual original source/producer bytes or physical identity changed: '+name)
        total+=len(raw)
    return {'files':len(capsule.origins),'bytes':total,
            'complete_original_bytes_and_identities_checked':True}

def fresh_output(path):
    path=Path(path).absolute()
    require(path.parent.resolve(strict=True)==path.parent,'output parent is not canonical')
    path.mkdir(mode=0o700,exist_ok=False)
    return path

def run(args):
    # Claim one exclusive domain before loading any supplied source or reader.
    out=fresh_output(args.output)
    qualification=out/'qualification';qualification.mkdir(mode=0o700,exist_ok=False)
    began=time.monotonic();driver=None;source_files={};complete=None
    result={'schema':'hia.current-authority-original-readonly-four-gates.v1','status':'INCOMPLETE',
        'runtime_commit':RUNTIME,'hepta_commit':HEPTA,'source_sha256':args.source_sha256,
        'native_or_rust_executions':0,'nineteen_role_installation_qualified':False,
        'production_activated':False,'whole_public_runtime_qualified':False}
    try:
        reader_path=Path(args.semantic_reader).absolute()
        reader_raw,reader_identity=regular(reader_path)
        require(pin(reader_raw)['sha256']==args.semantic_reader_sha256,'complete selected semantic program differs')
        source_files[str(reader_path)]=(reader_raw,reader_identity)
        own_path=Path(__file__).absolute();source_files[str(own_path)]=regular(own_path)
        reader=source_module('_current_readonly_four_gate_reader',reader_path,reader_raw)
        original=Path(args.capture).absolute()
        driver=reader.Driver(original,args.source_sha256)
        complete=driver.capsule.Capsule(original,args.source_sha256)
        require(complete.source['metadata']['runtime_source']['commit']==RUNTIME
                and complete.source['metadata']['hepta_source']['commit']==HEPTA,
                'frozen current source tuple differs')
        result['originals_before']=live_origins(complete)
        for name,wanted in (('controls.py',CONTROLS),('qualify.py',QUALIFICATION),
                            ('verify_readonly.py',GUARD),('execution.py',EXECUTION)):
            raw=driver.preload(BASE+name)
            require(pin(raw)==wanted,'complete original gate source differs: '+name)
        execution=driver.register('execution',BASE+'execution.py')
        require(tuple(execution.LIMITS[n] for n in ('reader-controls','readonly-one','readonly-two'))==(180,60,60),
                'original independent reader deadlines changed')
        parent=qualification/'capture'
        driver.controls.copy_capture(original,parent)
        checks=qualification/'checks';checks.mkdir(mode=0o700,exist_ok=False)
        env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',PYTHONHASHSEED='0')
        literal=bootstrap(reader_path,reader_raw)
        prefix=[sys.executable,'-I','-B','-c',literal]
        common=['--source-sha256',args.source_sha256]
        receipts=[]
        receipts.append(execution.execute(checks,'reader-controls',prefix+
            ['--capture',parent,*common,'--phase','controls','--output',qualification/'controls'],
            cwd=qualification,env=env))
        for label,name in (('readonly-one','relocated-one'),('readonly-two','relocated-two')):
            target=qualification/name
            driver.controls.copy_capture(parent,target)
            receipts.append(execution.execute(checks,label,prefix+
                ['--capture',target,*common,'--phase','readonly','--foreign-path',parent/'CAPTURE.json'],
                cwd=qualification,env=env))
        evidence=driver.qualification_namespace['qualification'](qualification,args.source_sha256)
        driver.common.put(qualification/'QUALIFICATION.json',evidence)
        final=out/'final-reader';final.mkdir(mode=0o700,exist_ok=False)
        final_receipt=execution.execute(final,'reader-controls',prefix+
            ['--capture',parent,*common,'--phase','verify','--output',qualification],cwd=out,env=env)
        final_raw=driver.original_read(final/'processes/reader-controls.stdout')
        final_observed=json.loads(final_raw,object_pairs_hook=driver.capsule.unique)
        require(final_observed['evidence']==evidence and final_observed['before']==final_observed['after']
                and len(final_observed['probes'])==11 and final_observed['source_bound_guard'] is True
                and final_observed['reader_writes']==0 and final_observed['native_or_rust_executions']==0
                and tuple(final_observed[k] for k in ('pid','ppid','pgid'))==
                    tuple(final_receipt[k] for k in ('pid','parent_pid','pgid'))
                and driver.original_read(final/'processes/reader-controls.stderr')==b'',
                'complete fourth actual read-only qualification differs')
        controls=driver.common.document(qualification/'controls/report.json')
        require(len(controls['rows'])==16 and evidence['reader_refusals']==16,
                'all sixteen original actual refusals required')
        require(len({r['pid'] for r in receipts+[final_receipt]})==4,
                'four independent original reader processes required')
        result.update(status='ORIGINAL_READONLY_FOUR_GATES_PASS',
            semantic_program=pin(reader_raw),original_gate_sources={
                'execution.py':EXECUTION,'controls.py':CONTROLS,'qualify.py':QUALIFICATION,'verify_readonly.py':GUARD},
            processes=receipts+[final_receipt],qualification=pin(driver.original_read(qualification/'QUALIFICATION.json')),
            final_readonly_output=pin(final_raw),actual_original_mutations=16,
            actual_readonly_guard_probes=[11,11,11],all_complete_original_gate_functions_preserved=True)
    except BaseException:
        result['failure']=traceback.format_exc();raise
    finally:
        failures=[]
        if complete is not None:
            try:
                complete.recheck();result['originals_after']=live_origins(complete)
                require(result.get('originals_before')==result['originals_after'],'complete original domain changed')
            except BaseException as exc:failures.append(exc)
        if driver is not None:
            try:driver.close()
            except BaseException as exc:failures.append(exc)
        for name,(raw,identity) in source_files.items():
            try:require(regular(name)==(raw,identity),'actual executed source changed: '+name)
            except BaseException as exc:failures.append(exc)
        if failures:
            result['status']='INCOMPLETE';result['final_readback_failures']=[repr(x) for x in failures]
        result['elapsed_seconds']=time.monotonic()-began
        report=encoded(result)
        with (out/'RESULT.json').open('xb') as stream:stream.write(report)
        print(json.dumps({'status':result['status'],'elapsed_seconds':result['elapsed_seconds'],
                          'report':pin(report)}),flush=True)
        if failures:raise BaseExceptionGroup('complete original readonly epilogue failed',failures)
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('capture','output','semantic-reader'):p.add_argument('--'+name,type=Path,required=True)
    for name in ('source-sha256','semantic-reader-sha256'):p.add_argument('--'+name,required=True)
    args=p.parse_args()
    require(sys.flags.isolated==1 and sys.dont_write_bytecode and not sys.flags.optimize,
            'isolated unoptimized captured orchestration required')
    os.umask(0o022)
    run(args)

if __name__=='__main__':main()
