#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute HIA filesystem policy with real kernel calls and the original owner."""
if not __debug__:
    raise SystemExit('optimized Python disables qualification checks; run without -O/-OO')
import argparse
import ctypes
import errno
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from native_observer import NAMES, PIN, require, traced_call, wire
from fixture_owner import Fixture, original_call, traced_original

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, 'isolated -I -B required')
    args.build = args.build.resolve(strict=True)
    args.output.mkdir(parents=True, exist_ok=False)
    args.output = args.output.resolve(strict=True)
    captured = {}
    def read(path):
        path = Path(path).resolve(strict=True)
        raw = path.read_bytes()
        require(path not in captured or captured[path] == raw, 'qualification input changed')
        captured[path] = raw
        return raw
    for name in ('qualify_job_entry.py', 'native_observer.py', 'fixture_owner.py'):
        read(HERE / name)
    build_raw = read(args.build / 'BUILD.json')
    build = json.loads(build_raw)
    require(build['schema'] == 'hepta.runtime.retirement-job-entry.native-build.v1'
            and build['status'] == 'PASS' and build['production_qualified'] is False,
            'native build domain differs')
    for path, pin in build['captured_inputs'].items():
        require(PIN(read(path)) == pin, 'build source has changed: ' + path)
    owner_path = Path(build['owner_path'])
    require(PIN(read(owner_path)) == build['owner'], 'native owner differs')
    composition = json.loads(read(args.build / 'generated/composition.json'))
    functions = read(args.build / 'authoring/reference_functions.py')
    require(PIN(functions) == composition['selected_original_functions'], 'original functions differ')
    library = ctypes.CDLL(str(owner_path))
    owner = library.retirement_job_entry_owner
    owner.argtypes = [ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t,
                      ctypes.c_void_p,ctypes.c_size_t]
    owner.restype = ctypes.c_uint32
    records = []
    def retain(record):
        records.append(record)
        with (args.output / 'cases.jsonl').open('a') as stream:
            stream.write(json.dumps(record,sort_keys=True)+'\n')
            stream.flush()
    def native_checks(result, fixture):
        events = result['events']
        if result['code'] != 5:
            words = result['words']
            require(words[0] == 0 and words[1] == result['code'] and words[6:] == [9,0],
                    'terminal wire differs')
            require(words[3] == len(events), 'HIA issued-call count differs from kernel trace')
        for event in events:
            number, arguments = event['number'], event['args']
            if number == 5:
                require(arguments[0] == fixture.request_job, 'fstat used another job fd')
            elif number == 262:
                require(arguments[0] == fixture.request_parent and arguments[3] == 256,
                        'directory entry lookup changed nofollow/parent semantics')
            elif number == 74:
                require(arguments[0] == fixture.request_parent, 'fsync used another parent fd')
    real_cases = [
        ('validate-existing','valid',0,'Job_1',None),
        ('sync-existing','valid',1,'Job_1',None),
        ('one-byte-name','valid',1,'a',None),
        ('128-byte-name','valid',1,'A'*128,None),
    ]
    for kind in ('mode-755','mode-000','mode-1700','mode-2700','mode-4700',
                 'replacement','symlink','dangling-symlink','regular','missing',
                 'invalid-parent','invalid-job','opath-parent'):
        real_cases.append((kind,kind,1,'Job_1',None))
    for mutation in ('replacement','symlink','regular','missing','mode-755'):
        real_cases.append(('after-fsync-'+mutation,'valid',1,'Job_1',mutation))
    qualify_real(owner,args.output,real_cases,functions,native_checks,retain)
    qualify_original_interruptions(owner,args.output,functions,native_checks,retain)
    qualify_boundaries(owner,args.output,native_checks,retain)
    finish_report(args,read,captured,build_raw,build,composition,functions,records,real_cases)

def qualify_real(owner,root,cases,functions,native_checks,retain):
    for label,kind,mode,name,mutation in cases:
        native_fixture = Fixture(root / (label+'-native'), name, kind)
        reference_fixture = Fixture(root / (label+'-reference'), name, kind)
        try:
            hook = (lambda: native_fixture.mutate(mutation)) if mutation is not None else None
            actual = traced_call(owner,wire(native_fixture.request_parent,native_fixture.request_job,name,mode),
                                 after_sync=hook)
            expected = original_call(functions,reference_fixture,mode,
                        (lambda:reference_fixture.mutate(mutation)) if mutation is not None else None)
            native_checks(actual,native_fixture)
            require(actual['code'] == expected['code'] and actual['words'][2] == expected['errno'],
                    ('original outcome differs',label,actual,expected))
            require([event['name'] for event in actual['events']] == expected['events'],
                    ('original effect order differs',label,actual,expected))
            if actual['code'] == 0:
                require(actual['words'][4:6] == ([1,2] if mode else [0,1]),
                        'success missing parent sync or identity validation')
            if mutation is not None:
                require(actual['code'] in (3,4) and actual['words'][4:6] == [1,1]
                        and actual['after_successful_fsync_mutation'],
                        'actual post-fsync replacement was not refused')
        finally:
            native_rollback = native_fixture.restore()
            reference_rollback = reference_fixture.restore()
        retain({'case':label,'kind':'original-comparison','native':actual,'original':expected,
                'native_rollback':native_rollback,'original_rollback':reference_rollback})

def qualify_original_interruptions(owner,root,functions,native_checks,retain):
    for role,number in (('fstat',5),('newfstatat',262),('fsync',74)):
        native_fixture=Fixture(root / ('eintr-'+role+'-native'))
        reference_fixture=Fixture(root / ('eintr-'+role+'-reference'))
        try:
            baseline=traced_original(functions,reference_fixture)
            observed=[e for e in baseline['events'] if e.get('role')==role]
            require(observed and baseline['code']==0,'original kernel operation missing')
            original_number=observed[0]['number']
            expected=traced_original(functions,reference_fixture,
                                    inject=(original_number,errno.EINTR),inject_role=role)
            actual=traced_call(owner,wire(native_fixture.parent_fd,native_fixture.job_fd,native_fixture.name),
                               inject=(number,errno.EINTR),inject_role=role)
            native_checks(actual,native_fixture)
            require(actual['code']==expected['code'] and actual['words'][2]==expected['words'][2],
                    ('original EINTR outcome differs',role,actual,expected))
            actual_order=[(e['role'],e['result']) for e in actual['events']]
            original_order=[(e['role'],e['result']) for e in expected['events']]
            require(actual_order==original_order,('original EINTR effect order differs',role,actual_order,original_order))
        finally:
            native_rollback=native_fixture.restore()
            original_rollback=reference_fixture.restore()
        retain({'case':'original-kernel-eintr-'+role,'kind':'original-kernel-interruption-comparison',
                'native':actual,'original':expected,'original_baseline':baseline,
                'native_rollback':native_rollback,'original_rollback':original_rollback,
                'logical_role':role,'original_syscall_number':original_number,
                'python_version':sys.version,'python_signal_callback_raised':False})

def qualify_boundaries(owner,root,native_checks,retain):
    fixture = Fixture(root / 'boundary-fixture')
    try:
        request = wire(fixture.parent_fd,fixture.job_fd,fixture.name)
        malformed = [('magic',b'INVALID!'+request[8:])]
        for name,offset,value in [('version',8,2),('mode',16,2),('parent-fd',24,2**31),
                                  ('job-fd',32,2**31),('zero-name',40,0),('long-name',40,129),
                                  ('reserved48',48,1),('reserved56',56,1)]:
            changed = bytearray(request)
            struct.pack_into('<Q',changed,offset,value)
            malformed.append((name,bytes(changed)))
        for name,offset,value in [('dot',64,46),('slash',64,47),('space',64,32),
                                  ('nul',64,0),('non-ascii',64,128),('tail',223,1)]:
            changed = bytearray(request)
            changed[offset] = value
            malformed.append((name,bytes(changed)))
        for label,changed in malformed:
            actual = traced_call(owner,changed)
            native_checks(actual,fixture)
            require(actual['code'] == 2 and actual['events'] == [] and actual['words'][2:6] == [0,0,0,0],
                    ('invalid private frame reached kernel',label,actual))
            retain({'case':'frame-'+label,'kind':'private-frame-refusal','native':actual})
        capacities = [('source-short',request[:-1],64,768),('source-long',request+b'\0',64,768),
                      ('output-short',request,63,768),('output-long',request,65,768),
                      ('workspace-short',request,64,767),('workspace-long',request,64,769)]
        for label,changed,output_size,workspace_size in capacities:
            actual = traced_call(owner,changed,output_size=output_size,workspace_size=workspace_size)
            require(actual['code'] == 5 and actual['events'] == [],('capacity reached kernel',label,actual))
            require(actual['output'] == PIN(bytes([0xa5])*output_size)
                    and actual['workspace'] == PIN(bytes([0x5a])*workspace_size),
                    'capacity refusal changed borrowed buffers')
            retain({'case':label,'kind':'capacity-refusal','native':actual})
        for number in NAMES:
            for error in (errno.EINTR,errno.EIO,errno.EBADF):
                actual = traced_call(owner,request,inject=(number,error))
                native_checks(actual,fixture)
                if error == errno.EINTR and number in (5,74):
                    require(actual['code'] == 0 and actual['words'][4:6] == [1,2],
                            ('original retry semantics not preserved',number,actual))
                    injected = [i for i,e in enumerate(actual['events']) if e.get('injected_errno') == error]
                    require(len(injected) == 1 and actual['events'][injected[0]+1]['number'] == number,
                            'EINTR did not retry the same operation')
                else:
                    require(actual['code'] == 3 and actual['words'][2] == error and actual['words'][4] == 0,
                            ('kernel errno was not preserved',number,error,actual))
                    require(actual['events'][-1]['number'] == number
                            and actual['events'][-1]['result'] == -error,
                            'kernel refusal was followed by another syscall')
                retain({'case':'fault-'+NAMES[number]+'-'+str(error),
                        'kind':'explicit-syscall-result-injection','native':actual})
        actual = traced_call(owner,request,corrupt_source=True)
        native_checks(actual,fixture)
        require(actual['code'] == 8 and actual['words'][2:6] == [0,1,0,0]
                and [event['name'] for event in actual['events']] == ['fstat']
                and actual['source_mutated_by_test'], 'mutated request was reused by kernel effects')
        retain({'case':'source-changed-after-fstat','kind':'source-custody-refusal','native':actual})
        actual = traced_call(owner,request,corrupt_source='after-fsync')
        native_checks(actual,fixture)
        require(actual['code'] == 8 and actual['words'][2:6] == [0,4,1,1]
                and [event['name'] for event in actual['events']] == ['fstat','newfstatat','geteuid','fsync']
                and actual['source_mutated_by_test'], 'source refusal hid an already successful fsync')
        retain({'case':'source-changed-after-fsync','kind':'source-custody-refusal-after-effect','native':actual})
    finally:
        rollback = fixture.restore()
    (root / 'boundary-rollback.json').write_text(json.dumps(rollback,sort_keys=True,indent=2)+'\n')

def finish_report(args,read,captured,build_raw,build,composition,functions,records,real_cases):
    for path, raw in captured.items():
        require(path.read_bytes() == raw, 'terminal qualification input changed: ' + str(path))
    successful_fsyncs = sum(event['number'] == 74 and event['result'] == 0
                           for record in records for event in record['native']['events'])
    report = {
        'schema':'hepta.runtime.retirement-job-entry.qualification.v1','status':'PASS',
        'source':build['source'],'policy':build['policy'],'owner':build['owner'],
        'build':PIN(build_raw),'reference':composition['reference'],
        'original_functions':PIN(functions),'cases':len(records),
        'original_comparisons':len(real_cases),'actual_successful_parent_fsyncs':successful_fsyncs,
        'original_kernel_interruption_comparisons':3,
        'actual_post_fsync_mutation_refusals':sum(row[4] is not None for row in real_cases),
        'observations':PIN((args.output / 'cases.jsonl').read_bytes()),
        'captured_inputs':{str(path):PIN(raw) for path,raw in captured.items()},
        'native_observation_timeout_seconds':20,'original_compiler_budgets':build['compiler_budgets'],
        'all_fixture_original_directories_restored':True,'terminal_inputs_rechecked':True,
        'identity_policy_in_hia':True,'actual_parent_fsync_identity_qualified':True,
        'semantic_python_fallback':False,'flock_qualified':False,'fence_publication_qualified':False,
        'python_signal_callback_bridge_qualified':False,
        'whole_retirement_owner_qualified':False,'public_route_registered':False,
        'production_qualified':False,'old_stack_removal_allowed':False,
    }
    (args.output / 'QUALIFICATION.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({key:report[key] for key in ('status','cases','original_comparisons',
                     'actual_successful_parent_fsyncs','actual_post_fsync_mutation_refusals')},sort_keys=True),flush=True)

if __name__ == '__main__':
    main()
