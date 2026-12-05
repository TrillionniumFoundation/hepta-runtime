#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Validate global typed state before host selection using actual HIA images.

The complete existing typed validator and unchanged native JSON parser remain
in the path. The installed owner's response is a framing fixture here; actual
owner custody, controller locks and public gateway integration are separate.
"""
from __future__ import annotations
import argparse
import copy
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import time
import traceback
import types

PACK=lambda *v:struct.pack('<'+'Q'*len(v),*v)
WORD=lambda b,at:struct.unpack_from('<Q',b,at)[0]

def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

def encode(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False)+'\n').encode()

def module(name,path,raw):
    result=types.ModuleType(name);result.__file__=str(path)
    exec(compile(raw,str(path),'exec'),result.__dict__);return result

def wire(arena):
    snapshot=b'HRCFGI01'+PACK(3,len(arena))+arena
    response=b'HRCFGM01'+PACK(0,0,len(snapshot))+snapshot
    return b'HPJCGQ01'+PACK(0,len(response),0)+response

def decode(raw,arena):
    assert raw[:8]==b'HRCFGM01' and WORD(raw,8)==WORD(raw,16)==0
    assert WORD(raw,24)==len(raw)-32 and raw[32:40]==b'HPJCGI01' and WORD(raw,40)==1
    assert WORD(raw,48)==len(arena) and raw[128:]==arena and len(raw)==128+len(arena)
    assert raw[96:128]==bytes(32)
    fields=WORD(arena,WORD(arena,16)+16)
    assert WORD(raw,56)==fields and WORD(raw,80)==WORD(arena,fields+144)
    assert WORD(raw,88)==WORD(arena,fields+152)
    at,size=WORD(raw,64),WORD(raw,72)
    assert at<=len(arena) and size<=len(arena)-at
    return {'state_dir':arena[at:at+size].decode(),'host_count':WORD(raw,88)}

def fixtures(prior):
    rows=[{'name':'original-default-state-empty-host-map','config':{}},
          {'name':'explicit-default-state-empty-host-map','config':{'state_dir':'/state','hosts':{}}}]
    for state in ('/','/state/','/state///','/with space/主机','relative/./state','nul\0kept',''):
        rows.append({'name':'state-value-'+str(len(rows)),'config':{'state_dir':state,'hosts':{}}})
    prior_rows=prior.fixtures()
    for name in ('operator-linux-True','isolated-linux-True','schema-defaults',
                 'all-unprojected-policy-fields-retained','exact-key-not-same-ssh-target'):
        row=next(r for r in prior_rows if r['name']==name)
        rows.append({'name':name+'-global-before-requested-host','config':row['config']})
    base=copy.deepcopy(next(r['config'] for r in prior_rows if r['name']=='operator-linux-True'))
    host=next(iter(base['hosts'].values()))
    for key in ('','target','request-does-not-name-this','é','主机','a\0b','x'*65536):
        rows.append({'name':'host-name-not-selected-'+str(len(rows)),
                     'config':{**base,'hosts':{key:copy.deepcopy(host)}}})
    rows.append({'name':'controller-workspace-roots-retained',
                 'config':{**base,'controller_workspace_roots':['/a','/with space/é']}})
    return rows

def main(args):
    root=args.runtime.resolve(strict=True);out=args.output.absolute();out.mkdir(mode=0o700,parents=True,exist_ok=False)
    report={'schema':'hepta.runtime.process-config-global.qualification.v1','passed':False,
        'scope':'whole typed snapshot validation and state_dir view without host lookup',
        'whole_public_routes_qualified':False,'installed_config_owner_custody_qualified':False,
        'whole_startup_qualified':False,'registry_directory_custody_qualified':False,
        'new_cold_started':False,'native_capture_closed_before_original':False,
        'comparisons':[],'controls':[]}
    save=lambda:(out/'RESULT.json').write_bytes(encode(report));save()
    frozen={};modules={};recorder=None;started=time.monotonic_ns()
    def capture(path,expected=None):
        path=path.resolve(strict=True);raw=path.read_bytes()
        if path in frozen:assert frozen[path]==raw
        if expected is not None:assert pin(raw)==expected,(str(path),pin(raw),expected)
        frozen[path]=raw;return raw
    try:
        capture(Path(__file__))
        prior_path=root/'authoring/public_process_durable_v1/qualify_process_config_projection.py'
        prior=module('complete_previous_current_admission',prior_path,capture(prior_path,
            {'bytes':25254,'sha256':'f23d93c2eef1e5cfb8a1b0fcc4785adcfb89a513c67af5571300ed95297216f2'}))
        helper_path=root/'tests/hia_native/config_native_jobs.py'
        helper=module('complete_original_config_native_session',helper_path,capture(helper_path,
            {'bytes':22731,'sha256':'360d28d1144b8501a7fb5d6cc4e34da3998dc43f23d8f35f62b1ab8d3cedfc61'}))
        flat_path=root/'tests/hia_native/host_processes_native.py'
        flat=module('complete_original_rx_mapping_helper',flat_path,capture(flat_path,prior.HELPER))
        source=capture(args.source);composition=json.loads(capture(args.composition))
        assert composition['source']==pin(source)
        assert composition['whole_previous_program_inverse_exact'] and composition['whole_original_arena_validator_preserved_exact']
        assert composition['original_check_ref_order']==['load_record','record_host_binding','requested_host_comparison']
        for name,wanted in composition['input_files'].items():capture(root/name,wanted)
        actual_build=json.loads(capture(args.current/'RESULT.json'))
        admission_raw=capture(args.current/'current/COMPILER_ADMISSION.json');admission=json.loads(admission_raw)
        profile_raw=capture(args.compiler_profile);profile=json.loads(profile_raw)
        prior.admit_current(admission,profile,actual_build,pin(admission_raw),pin(profile_raw))
        compiler=args.compiler.resolve(strict=True)
        def source_readback():
            for name,wanted in admission['source_inputs'].items():
                assert not Path(name).is_absolute() and '..' not in Path(name).parts
                path=compiler/name;before=path.lstat();raw=path.read_bytes();after=path.lstat()
                assert path.resolve(strict=True)==path and stat.S_ISREG(before.st_mode) and before.st_nlink==1
                assert all(getattr(before,n)==getattr(after,n) for n in
                    ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns'))
                assert pin(raw)=={k:wanted[k] for k in ('bytes','sha256')}
                assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==wanted['git_blob']
                assert bool(before.st_mode&0o111)==(wanted['mode']=='100755')
        source_readback()
        global_manifest=args.current/'current/modules-build/process-config-global-v1/manifest.json'
        for role,path in [('global',global_manifest),('json',args.json_manifest)]:
            metadata=json.loads(capture(path))
            if role=='json':assert pin(frozen[path.resolve()])=={'bytes':788,'sha256':'3968f70384350e7e1668269740c2e62e024cd295d40ff1a0a25a787637bf66ba'}
            native_source=capture(path.parent/metadata['source']);image=capture(path.parent/metadata['image'])
            expected=source if role=='global' else capture(root/'native/config_json_span_native_jobs.hepta')
            assert native_source==expected
            build=json.loads(capture(path.parent/'build.json'))
            row={'source':pin(native_source),'image':pin(image),
                 **{k:metadata[k] for k in ('compiler_commit','compiler_sha256','qualification')}}
            prior.admit_module('projection' if role=='global' else 'json',metadata,native_source,image,
                               build,row,profile,admission,actual_build)
            if role=='global':
                assert actual_build['source']==pin(native_source) and actual_build['image']==pin(image)
            modules[role]=prior.CapturedNative(flat,image,metadata)
        reference=args.reference.resolve(strict=True);refroot=reference.parents[2]
        original=json.loads(capture(refroot/'BUILD.json'))
        assert original['all_reference_dependencies_match_original_lock'] and original['build']['returncode']==0
        capture(reference,original['binary']);reference_source=capture(refroot/'src/main.rs',original['reference_source'])
        capture(refroot/'Cargo.lock',original['cargo_lock'])
        config=capture(root/'src/mcp/runtime/config.rs')
        for name,wanted in original['complete_unmodified_fragments'].items():
            fragment=capture(refroot/(name+'.original.rs'),wanted)
            assert config.count(fragment)==reference_source.count(fragment)==1
        rows=fixtures(prior);(out/'cases.jsonl').write_bytes(b''.join(encode(row) for row in rows))
        recorder=helper.Recorder(out,modules);arenas=[];observations=[]
        for row in rows:
            arena=recorder.arena(encode(row['config']).rstrip(b'\n'),row['name']+'/native-json')
            arenas.append(arena);code,value=recorder.invoke('global',wire(arena),row['name']+'/global',output=32,workspace=0)
            assert code==len(value);observations.append(decode(value,arena))
        sample=next(i for i,row in enumerate(rows) if row['name']=='operator-linux-True-global-before-requested-host')
        arena=arenas[sample];request=wire(arena)
        def reject(name,raw,expected=0xffffffff,capacity=1<<20,workspace=32768):
            session=helper.Session(recorder,'global',raw,output=capacity,workspace=workspace)
            before=session.output.bytes();code,value=session.call(name)
            assert code==expected,(name,code,expected)
            if code in (0xffffffff,0xfffffffe):assert session.output.bytes()==before
            report['controls'].append({'name':name,'code':code,'input':pin(raw)})
        for at in (0,8,16,24,32,48,56,64,72,80,88,96,104,112):
            raw=bytearray(request);raw[at]^=0x55;reject('envelope-or-complete-arena-'+str(at),bytes(raw))
        reject('truncated-header',request[:31]);reject('trailing-byte',request+b'x')
        reject('short-output',request,0xfffffffe,31)
        reject('workspace-growth',request,0xffffffd0,1<<20,32767)
        reject('output-growth',request,0xffffffd0,32,32768)
        fields=WORD(arena,WORD(arena,16)+16);host_node=WORD(arena,fields+144)
        host_fields=WORD(arena,host_node+16);native=host_fields+1216;roles=WORD(arena,native+16)
        assert WORD(arena,native)==109 and roles>0
        for at,value in ((fields+32,len(arena)+1),(fields+40,(1<<64)-1),
                         (fields+128,301),(host_fields+384+24,2),(native,108),
                         (roles+16,(1<<64)-8)):
            changed=bytearray(arena);struct.pack_into('<Q',changed,at,value)
            reject('unselected-host-and-global-integrity-'+str(at),wire(bytes(changed)))
        error='configuration owner unavailable: 保留原错误'.encode()
        response=b'HRCFGM01'+PACK(1,0,len(error))+error
        error_input=b'HPJCGQ01'+PACK(0,len(response),0)+response
        code,value=recorder.invoke('global',error_input,'original-config-owner-error',output=32,workspace=0)
        assert (code,value)==(len(response),response)
        report['controls'].append({'name':'original-config-owner-error-byte-exact','code':code,'input':pin(error_input)})
        recorder.close();recorder=None
        capture_raw=gzip.decompress((out/'native-calls.jsonl.gz').read_bytes())
        calls=[json.loads(line) for line in capture_raw.splitlines()]
        assert [row['sequence'] for row in calls]==list(range(1,len(calls)+1))
        (out/'native-observations.json').write_bytes(encode(observations))
        assert json.loads((out/'native-observations.json').read_bytes())==observations
        report.update(native_capture_closed_before_original=True,native_capture=pin(capture_raw),
                      actual_native_calls=len(calls),semantic_cases=len(rows),boundary_controls=len(report['controls']))
        save()
        for index,(row,actual) in enumerate(zip(rows,observations,strict=True)):
            result=subprocess.run([str(reference)],input=encode(row['config']),capture_output=True,timeout=10,
                                  env=dict(os.environ,HEPTA_RUNTIME_STATE_DIR='/state'))
            (out/f'{index:03d}.reference.stdout').write_bytes(result.stdout)
            (out/f'{index:03d}.reference.stderr').write_bytes(result.stderr)
            assert result.returncode==0,(row['name'],result.returncode,result.stderr)
            expected=json.loads(result.stdout);assert expected==actual,(row['name'],expected,actual)
            report['comparisons'].append({'name':row['name'],'equal':True,'original':pin(result.stdout)})
        source_readback()
        for path,raw in frozen.items():assert path.read_bytes()==raw
        report.update(passed=True,original_reference_calls=len(rows),
            compiler_source_files_physically_rechecked=len(admission['source_inputs']),
            compiler_mode_check='Git executable-bit identity; original POSIX mode is retained and checked stable during each read',
            original_cold_admission_origin='unchanged constructor on ROG with all 60 physical archives and journals',
            original_check_ref_order_preserved_by_separate_global_view=True,
            inputs={str(p):pin(b) for p,b in frozen.items()},all_input_files_terminal_stable=True)
    except BaseException:
        report['failure']=traceback.format_exc();raise
    finally:
        if recorder is not None:recorder.close()
        for value in modules.values():value.close()
        report['elapsed_ns']=time.monotonic_ns()-started;save()
    print(json.dumps({k:report[k] for k in ('passed','semantic_cases','boundary_controls','actual_native_calls',
        'original_reference_calls','whole_public_routes_qualified')},sort_keys=True))

if __name__=='__main__':
    sys.dont_write_bytecode=True
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','source','composition','current','json-manifest','compiler','compiler-profile','reference','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    main(parser.parse_args())
