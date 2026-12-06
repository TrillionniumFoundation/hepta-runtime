#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original std Once contention versus one shared native process anchor."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import time
import traceback
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
BASE='b5106add5a491d32addc8daa2fb45ba5e81d88f5636e891cc87bab7585d6356d'
BASE_TRANSPORT='4a4ec25a071beb91fb3a013f84e82fe8b5ae57b52a42b2d4aaddc235930a12e9'
NATIVE_REPORT='372a0416353710d59d3d3b64fc93e18360f65f8fea978f359cc34320a15ebd38'
BASE_REPORT='f90966b6dbdd0c537d1bb0c73053aec6be4cc8ec20cad8737d0381d8c0eb94ab'
NATIVE_C='37fd4f450ac526f9624d3ae9fe5753a519ec4e02e5ac2b0726ed5eefd3fe9e9b'
FIXTURE='146a077d6425e8369105b2806d9ad1d037c55fb362afe8441010b8ce3fd6bbf4'
ORIGINAL='6ec529445272b3139b63091c3bb993cd12d2a7127b45a99a1a21a985336f3d5f'


def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def corpus():
    tuples=[(2,0,0,False),(4,0,0,False),(16,0,0,False),(32,0,0,False),
        (4,1,0,False),(8,2,0,False),(4,0,1,False),(8,1,3,False),
        (16,2,1,False),(4,0,0,True),(4,1,1,True),(8,2,3,True)]
    return [dict(name='threads-%d-poison-%d-signals-%d-fd0-%d'%row,
        workers=row[0],failures=row[1],signals=row[2],close_stdin=row[3]) for row in tuples]


def wire(case):
    return b'HPRSEC01'+struct.pack('<7Q',case['workers'],case['failures'],
        case['signals'],int(case['close_stdin']),0,0,0)


def canonical(rows):
    # Defined before execution: initialization winner identity is scheduling
    # dependent. Every per-thread result remains independently checked below.
    return sorted([{k:r[k] for k in ('panic','hash','panic_payload')} for r in rows],
        key=lambda r:(r['panic'],r['hash'],r['panic_payload']))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source','base-source','build','original','math-build','math-qualified',
                 'qualified','support','runtime','hepta','cold','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    for name,value in vars(a).items():setattr(a,name,value.absolute() if name=='output' else value.resolve(strict=True))
    a.output.mkdir(mode=0o700);os.umask(0o022)
    raw=a.support.read_bytes();assert pin(raw)['sha256']==SUPPORT
    support=ModuleType('std_entropy_concurrency_custody');support.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec',dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard);began=time.monotonic();images={}
    result=dict(schema='hepta.runtime.std-entropy-concurrency.v1',status='FAIL',cases=[],
        actual_registered_owned_threads=True,read_only_self_task_kernel_wait_observation=True,
        fixture_controls_only_explicit_libc_dependencies=True,
        original_std_functions_edited=False,production_source_edited=False,
        original_random_state_hashes_compared_to_qualified_math=True,
        native_panic_descriptor_only=True,native_panic_formatting_or_unwinding_qualified=False,
        nondeterministic_initialization_winners_compared_as_predeclared_multiset=True,
        full_cross_run_thread_schedule_equivalence_qualified=False,
        secure_fill_bytes_qualified=False,thread_RNG_COUNTER_owner_qualified=False,
        whole_scheduler_qualified=False,public_pool_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(a.support);guard.capture(Path(__file__));guard.tree(a.source)
        guard.capture(Path(sys.executable).resolve(strict=True))
        path=a.base_source/'qualify_pool_std_entropy.py';raw=guard.capture(path);assert pin(raw)['sha256']==BASE
        base=support.module('unchanged_std_entropy_reference_gate',path,raw)
        path=a.base_source/'std_entropy_native_transport.py';raw=guard.capture(path);assert pin(raw)['sha256']==BASE_TRANSPORT
        old_transport=support.module('unchanged_owned_entropy_transport',path,raw)
        path=a.source/'std_entropy_concurrency_transport.py'
        transport=support.module('actual_entropy_thread_transport',path,guard.capture(path))
        reports={}
        required=(('native',a.build/'RESULT.json',NATIVE_REPORT),
            ('original',a.original/'RESULT.json',None),('math',a.math_build/'RESULT.json',base.MATH_BUILD),
            ('math-qualified',a.math_qualified,base.MATH_QUALIFICATION),('base-qualified',a.qualified,BASE_REPORT))
        for name,path,wanted in required:
            raw=guard.capture(path)
            if wanted:assert pin(raw)['sha256']==wanted
            report=json.loads(raw);assert report['status']=='PASS' and report['all_inputs_terminal_reread'] is True
            for input_,row in report['inputs'].items():
                target=Path(input_);guard.capture(target,{k:row[k] for k in ('bytes','sha256')});assert guard.files[target]==row
            reports[name]=report
        base_report=reports['base-qualified']
        assert base_report['case_count']==60 and base_report['comparison_count']==75 and base_report['private_control_count']==116
        assert len(base_report['retirement_controls'])==3 and base_report['concurrent_Once_contention_qualified'] is False
        result['predecessors']={name:dict(path=str(path),**pin(guard.capture(path))) for name,path,_ in required}
        original=reports['original']
        for filename,digest in (('pool_std_entropy_native_bridge.c',NATIVE_C),('std_entropy_fixture.c',FIXTURE),('std_entropy_original.rs',ORIGINAL)):
            selected=[row for path,row in original['inputs'].items() if Path(path).name==filename]
            assert len(selected)==1 and selected[0]['sha256']==digest,(filename,selected)
        assert original['original_std_functions_edited'] is False and original['libc_call_fixture_explicit'] is True
        assert any(Path(row['resolved']).name=='rust-lld' for row in original['actual_target_linker_tool_closure'])
        math_report=reports['math-qualified']
        assert math_report['pure_math_comparisons']==5632 and math_report['private_boundary_controls']==37
        path=a.runtime/'scripts/public_hia_service_compiler.py';raw=guard.capture(path);assert pin(raw)['sha256']==base.COMPILER
        cm=support.module('std_entropy_concurrency_cold',path,raw)
        compiler=cm.CurrentServiceCompiler(a.runtime,a.hepta,a.cold,a.output)
        for root in (a.build,a.math_build):
            admission=json.loads(guard.capture(root/'COMPILER_ADMISSION.json'))
            for key in ('source_identity','compiler','profile'):assert admission[key]==compiler.authority[key]
        path=a.runtime/'tests/hia_native/public_process_observation/preflight_native_support.py'
        raw=guard.capture(path);assert pin(raw)['sha256']==base.PREFLIGHT
        preflight=support.module('std_entropy_concurrency_loader',path,raw);scope,selections=preflight.loader(a.runtime,guard)
        for name,root in (('entropy',a.build),('math',a.math_build)):
            loaded=scope['load_images'](a.runtime,root);assert set(loaded)=={name};images.update(loaded)
            expected=reports['native' if name=='entropy' else 'math']['components'][name]['image_identity']
            assert pin(ctypes.string_at(images[name]._address,images[name]._size))==expected
        result['loader_selections']=selections
        links=reports['native']['production_links'];assert len(links)==2 and links[0]['symbols']==links[1]['symbols']
        text=guard.capture(Path(links[0]['text']['path']),{k:links[0]['text'][k] for k in ('bytes','sha256')})
        assert guard.capture(Path(links[1]['text']['path']))==text
        result['unchanged_dual_base_production_text']=pin(text)
        binary=Path(original['binary']['path']);library_path=Path(original['observed_library']['path'])
        for key,path in (('binary',binary),('observed_library',library_path)):
            guard.capture(path,{k:original[key][k] for k in ('bytes','sha256')})
        ldd=Path(shutil.which('ldd')).resolve(strict=True);guard.capture(ldd)
        for label,path in (('original',binary),('observed',library_path)):
            output=commands.run('libraries-'+label,[ldd,path],timeout=30).decode()
            for lib in re.findall(r'/[^\s()]+',output):guard.capture(Path(lib).resolve(strict=True))
        library=ctypes.CDLL(str(library_path),mode=os.RTLD_LOCAL|os.RTLD_NOW);transport.configure(library)
        result['loaded_mappings_before']=base.capture_mapped_files(guard,images)
        with scope['Guarded'](64) as out,scope['Guarded'](64) as work:
            key=bytes(range(160,176));k0,k1=struct.unpack('<2Q',key)
            request=struct.pack('<8Q',base.MATH_REQUEST,7,k0,k1,0x12345678,0,0,0)
            ctypes.memset(work.address,0,64);assert scope['native_call'](images['math'],request,out,work)==64
            words=list(struct.unpack('<8Q',out.read(64)))
            assert words[:2]==[base.MATH_RESPONSE,7] and words[2:4]==[0,0] and words[5:]==[0,0,0]
            expected_hash=words[4];result['math_call']=dict(request_hex=request.hex(),response_hex=out.read(64).hex())
        cases=corpus();support.write(a.output/'CORPUS.json',cases);guard.capture(a.output/'CORPUS.json')
        for index,case in enumerate(cases):
            old_raw=commands.run('original-case-%02d'%index,[binary],body=wire(case),timeout=5)
            reference=transport.parse_original(old_raw);old_check=transport.validate(case,reference)
            process,native_wire=old_transport.owned_fork(
                lambda:transport.native_case(library,images['entropy'],case,old_transport.descriptor),timeout=5)
            path=a.output/('case-%02d.native-process.json'%index);support.write(path,process);guard.capture(path)
            path=a.output/('case-%02d.native-wire.json'%index);path.write_bytes(native_wire);guard.capture(path)
            assert process['status']=='PASS' and process['returncode']==0,process
            native=process['result'];new_check=transport.validate(case,native);new_rows=[]
            failed_old=set(old_check['failed_thread_indices']);failed_new=set(new_check['failed_thread_indices'])
            for row in reference['rows']:
                failed=row['index'] in failed_old
                assert row['panic'] is failed
                assert row['hash']==(0 if failed else expected_hash)
                assert row['panic_payload']==('failed to generate random data: '+reference['error_debug'] if failed else '')
            for row in native['rows']:
                value=row['descriptor'];failed=row['index'] in failed_new
                assert value['status']==int(failed) and value['kind']==(2 if failed else 0)
                assert value['errno']==(13 if failed else 0) and value['filled']==(0 if failed else 16)
                assert value['aux']==0 and value['bytes_hex']==(bytes(16) if failed else key).hex()
                new_rows.append(dict(index=row['index'],panic=bool(value['status']),
                    hash=0 if failed else expected_hash,
                    panic_payload=base.panic_transport(value,{13:reference['error_debug']})))
            left=canonical(reference['rows']);right=canonical(new_rows)
            comparisons=[dict(original=x,native=y,strict_equal=base.strict(x,y)) for x,y in zip(left,right)]
            assert len(comparisons)==case['workers'] and all(row['strict_equal'] for row in comparisons)
            event_keys=('kind','arg','requested','value','errno','extent','ordinal','bytes_hex')
            normalized=lambda rows:sorted([{k:e[k] for k in event_keys} for e in rows],key=lambda r:json.dumps(r,sort_keys=True))
            assert base.strict(normalized(reference['events']),normalized(native['events']))
            anchor=bytes.fromhex(native['anchor_hex']);assert len(anchor)==64
            assert struct.unpack_from('<IIIi',anchor,16)==(0,1,0,native['fd_token']-1)
            evidence=dict(case=case,original=reference,native=native,process=process,
                original_validation=old_check,native_validation=new_check,comparisons=comparisons,
                predeclared_result_multiset_strict_equal=True,normalized_dependency_multiset_strict_equal=True,
                exact_per_thread_events_and_wait_proofs_preserved=True)
            path=a.output/('case-%02d.json'%index);support.write(path,evidence);guard.capture(path)
            result['cases'].append(dict(name=case['name'],passed=True,workers=case['workers'],
                comparisons=len(comparisons),original_kernel_wait_rows=old_check['real_kernel_wait_rows'],
                native_kernel_wait_rows=new_check['real_kernel_wait_rows'],signals_each=old_check['signals_observed'],
                close_stdin=case['close_stdin'],evidence=dict(path=str(path),**pin(guard.capture(path)))))
        for name,image in images.items():
            expected=reports['native' if name=='entropy' else 'math']['components'][name]['image_identity']
            assert pin(ctypes.string_at(image._address,image._size))==expected
        result['loaded_mappings_after']=base.capture_mapped_files(guard,images)
        compiler._recheck();support.write(a.output/'COMMANDS.json',commands.rows);guard.capture(a.output/'COMMANDS.json')
        for module in tuple(sys.modules.values()):
            path=getattr(module,'__file__',None)
            if path and Path(path).is_file():guard.capture(Path(path).resolve(strict=True))
        for image in images.values():image.close()
        images={};guard.recheck()
        result.update(status='PASS',case_count=len(result['cases']),
            comparison_count=sum(x['comparisons'] for x in result['cases']),
            actual_kernel_wait_proofs=sum(x['original_kernel_wait_rows']+x['native_kernel_wait_rows'] for x in result['cases']),
            actual_signal_deliveries=sum(x['signals_each']*2 for x in result['cases']),
            actual_concurrent_Once_contention_qualified=True,
            inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:result['traceback']=traceback.format_exc();raise
    finally:
        for image in images.values():image.close()
        result['elapsed_seconds']=time.monotonic()-began
        if not (a.output/'COMMANDS.json').exists():support.write(a.output/'COMMANDS.json',commands.rows)
        support.write(a.output/'RESULT.json',result)
        print(json.dumps(dict(status=result['status'],cases=len(result['cases']),
            comparisons=sum(x['comparisons'] for x in result['cases']),elapsed_seconds=result['elapsed_seconds'])),flush=True)


if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
