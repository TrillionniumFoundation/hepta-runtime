#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify full typed config projection with native JSON and original host types.

Every semantic arena comes from the unchanged native JSON parser. The complete
arena is admitted again by the preserved original validator and copied intact.
Native capture closes and reads back before any original reference execution.
The config-owner response is a framing fixture: installed owner custody and
full startup validation remain separate integration gates.
"""
from __future__ import annotations
import argparse
import copy
import fcntl
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import time
import traceback

ROLES=('entry','submit','observation','cancel','launcher')
NAMES=('hia-job-entry','hia-job-submit','hia-job-observation','hia-job-cancel','hia-job-launch')
FLAGS=('allow_execute','allow_pty','allow_write','allow_job_network','allow_detached_fallback')
PACK=lambda *values:struct.pack('<'+'Q'*len(values),*values)
WORD=lambda raw,offset:struct.unpack_from('<Q',raw,offset)[0]
CURRENT='2c5b3f5dce7a574dfe31ee892c8f4cf87fb205b7'
CURRENT_TREE='8f854cd421a2159e9a73a0b6938bbedeaa67712c'
LEGACY='d3e2c90173cf733e42b299d0c4274df4b593a12f'
LEGACY_IMAGE='bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
HELPER={'bytes':23538,'sha256':'d2dd1428e27683766196fa7d02f81fafe2f11025745835ad8baeaeb5c5e92381'}
COLD={'cleanup_wall_limit_seconds':3,'node_count':479882,'phase_count':60,
      'qualification_wall_limit_seconds':180,'source_count':1899}


def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False)+'\n').encode()


def admit_current(admission,profile,actual_build,admission_pin,profile_pin):
    assert admission['schema']=='hepta.runtime.current-service-compiler-admission.v1'
    assert admission['original_complete_admission_executed'] is True
    assert admission['source_identity']=={'commit':CURRENT,'tree':CURRENT_TREE,'tracked_status':''}
    assert profile['schema']=='hepta.runtime.public-hia-service-compiler.v1'
    assert profile['compile_entry']=='tools.qualify_hia_selfhost.compile_stage'
    assert (profile['source_commit'],profile['source_tree'])==(CURRENT,CURRENT_TREE)
    assert [profile[k] for k in ('source_capacity','output_capacity','workspace_capacity')]==[1<<20]*3
    assert profile['native_cold']==admission['cold_limits']==COLD
    assert admission['compiler']==profile['compiler']=={'bytes':641344,
        'sha256':'acb6478d1a466d17210611c5fcbbd5aeec3109b0813e917f0bb5c8419f3c33a9'}
    assert admission['profile']==profile_pin
    assert actual_build['compiler_dependency']=={'admission':admission_pin,
        'commit':CURRENT,'tree':CURRENT_TREE,'native_cold_source_count':1899}
    assert actual_build['passed'] is True and actual_build['original_complete_cold_admission_executed'] is True
    assert actual_build['new_cold_started'] is False and actual_build['native_behavior_qualified'] is False
    phases=admission['original_physical_phase_readback']
    assert len(phases)==len({row['id'] for row in phases})==60
    for row in phases:
        for key in ('archive','journal'):
            assert row[key]['bytes']>0 and re.fullmatch('[0-9a-f]{64}',row[key]['sha256'])
    for name,wanted in admission['loaded_compiler_sources'].items():
        assert admission['source_inputs'][name]==wanted
    assert admission['whole_public_runtime_qualified'] is False


def admit_module(role,meta,source,image,build,transport_row,profile,admission,actual_build):
    assert meta['schema']=='hepta.runtime.native-module.v1'
    assert meta['abi']=='hepta.runtime.borrowed-bytes.linux-x86_64.v1' and meta['target']=='linux-x86_64'
    assert meta['buffer_profile']=='history.v1' and meta['standalone'] is None
    assert [meta[k] for k in ('input_capacity','output_capacity','workspace_capacity')]==[128<<20,128<<20,256<<20]
    assert all(re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',meta[k]) for k in ('image','source'))
    assert 0<len(source)<=1<<20 and 0<len(image)<=1<<20
    assert pin(source)==transport_row['source'] and pin(image)==transport_row['image']
    assert pin(source)['sha256']==meta['source_sha256'] and pin(image)['sha256']==meta['image_sha256']
    assert all(meta[k]==transport_row[k] for k in ('compiler_commit','compiler_sha256','qualification'))
    result=build['compile_receipt'];dependency=build['compiler_dependency']
    assert build['whole_runtime_replaced'] is False
    assert result['status']=='returned' and result['abi_status']==0 and result['source_unchanged'] is True
    assert result['forbidden_compiler_modules_loaded']==[] and result['format']=='flat-x86-64'
    assert result['result_u64']==result['core_u32']==result['produced_bytes']==len(image)
    assert result['produced_sha256']==meta['image_sha256']
    assert result['source_sha256']==result['input_sha256']==meta['source_sha256']
    assert result['input_bytes']==len(source)
    assert result['image_sha256']==result['artifact_sha256']==meta['compiler_sha256']
    assert result['limits']=={'address_bytes':256<<20,'core_dumpable':False,'cpu_seconds':10,
        'output_capacity':1<<20,'stack_bytes':8<<20,'workspace_bytes':1<<20}
    if role=='projection':
        assert meta['compiler_commit']==CURRENT and meta['qualification']=='original_native_cold_admission'
        assert meta['compiler_sha256']==profile['compiler']['sha256']
        assert dependency==actual_build['compiler_dependency']
        assert result['runner_sha256']==admission['source_inputs']['tools/hia_selfhost_child.py']['sha256']
    else:
        assert role=='json' and meta['compiler_commit']==LEGACY and meta['compiler_sha256']==LEGACY_IMAGE
        assert meta['qualification']=='development_fixed_point'
        assert dependency['commit']==LEGACY and dependency['tree']=='8d8b0fb8d015fb7edab302498bb9ed4c74ab6f49'
        assert result['runner_sha256']==dependency['files']['tools/hia_selfhost_child.py']


class CapturedNative:
    """Original qualification RX mapper over exact sealed, already-admitted bytes.

    This is a test transport only. The original helper and Session are unchanged;
    no manifest is relabelled and the retained production loader stays fixed.
    """
    def __init__(self,helper,raw,metadata):
        self.metadata=metadata
        fd=os.memfd_create('hia-process-config-projection-qualification',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
        try:
            at=0
            while at<len(raw):
                written=os.write(fd,raw[at:]);assert written>0;at+=written
            fcntl.fcntl(fd,getattr(fcntl,'F_ADD_SEALS',1033),15)
            assert fcntl.fcntl(fd,getattr(fcntl,'F_GET_SEALS',1034))&15==15
            path=Path('/proc/self/fd')/str(fd)
            assert path.read_bytes()==raw
            self.native=helper.Native(path,pin(raw)['sha256'])
        finally:os.close(fd)

    def entry(self,source,size,output,capacity,workspace,worksize):
        assert all(type(v) is int and 0<=v<=self.metadata[k] for v,k in
            ((size,'input_capacity'),(capacity,'output_capacity'),(worksize,'workspace_capacity')))
        return self.native.entry(source,size,output,capacity,workspace,worksize)

    def close(self):
        self.native.close()


def fixtures():
    rows=[]
    def base(native=True):
        value={'execution_mode':'operator','ssh_target':'target','remote_state_dir':'/remote',
               'platform':'linux','allow_execute':False}
        if native:value['native_jobs']={role:{'executable':'/opt/hepta/bin/'+name,
            'sha256':hashlib.sha256(('role:'+role).encode()).hexdigest()} for role,name in zip(ROLES,NAMES)}
        return value
    def add(name,host=None,key='test',query=None,state='/state',others=None):
        hosts=dict(others or {});hosts[key]=base() if host is None else host
        rows.append({'name':name,'host':key if query is None else query,
            'config':{'state_dir':state,'controller_workspace_roots':[], 'hosts':hosts}})
    for mode in ('isolated','operator'):
        for platform in ('linux','macos'):
            for native in (False,True):
                if native and platform=='macos':continue
                value=base(native);value.update(execution_mode=mode,platform=platform)
                add(mode+'-'+platform+'-'+str(native),value)
    for mode in ('isolated','operator'):
        for flags in range(32):
            value=base();value['execution_mode']=mode
            value.update({name:bool(flags&(1<<i)) for i,name in enumerate(FLAGS)})
            add('independent-flags-'+mode+'-'+str(flags),value)
    add('schema-defaults',{'ssh_target':'target','remote_state_dir':'/remote'})
    value=base(False);value['native_jobs']=None;add('explicit-native-none',value)
    for key in ('','target','test-long','TEST','é','主机','a\0b','x'*65536):
        add('exact-host-'+str(len(rows)),key=key)
    for query in ('','target','TEST','test\0',' test','主机','x'*65536):
        add('unknown-exact-host-'+str(len(rows)),query=query)
    for state in ('/','/state/','/state///','/state path/é','relative/./state','x\0state'):
        add('preserved-state-'+str(len(rows)),state=state)
    for role in ROLES:
        value=base();value['native_jobs'][role]={'executable':'/独立/space /'+NAMES[ROLES.index(role)],
            'sha256':str(ROLES.index(role))*64};add('distinct-native-role-'+role,value)
    value=base();value.update(checkpoint_binary='/bin/checkpoint',checkpoint_binary_sha256='b'*64,
        allowed_cwd_prefixes=['/work','/extra'],allowed_read_path_prefixes=['/read'],
        allowed_write_path_prefixes=['/write'],protected_path_prefixes=['/etc'],
        protected_argument_substrings=['danger'],denied_executables=['rm'],
        allowed_dangerous_executables=['/owned/tool'],privileged_actions={'owned':{
            'executable':'/owned/bin','fixed_args':['a','b'],'allow_extra_args':True,
            'extra_arg_patterns':['.*'],'timeout_seconds':99}})
    add('all-unprojected-policy-fields-retained',value,others={'before':base(False),'zz':base()})
    add('exact-key-not-same-ssh-target',base(),key='zz',others={'aa':base(False),'test':base()})
    return rows


def wire(name,arena):
    key=name.encode();snapshot=b'HRCFGI01'+PACK(3,len(arena))+arena
    response=b'HRCFGM01'+PACK(0,0,len(snapshot))+snapshot
    return b'HPJCFQ01'+PACK(len(key),len(response),0)+key+response


def decode(value,arena):
    assert value[:8]==b'HRCFGM01' and WORD(value,16)==0 and WORD(value,24)==len(value)-32
    if WORD(value,8)==1:return {'ok':False,'error':value[32:].decode()}
    assert WORD(value,8)==0 and value[32:40]==b'HPJCFI01' and WORD(value,40)==1
    assert len(value)==352+len(arena) and value[352:]==arena and WORD(value,80)==len(arena)
    assert WORD(value,120)==0 and value[176:192]==bytes(16)
    def text(at):
        start,size=WORD(value,at),WORD(value,at+8)
        assert start<=len(arena) and size<=len(arena)-start
        return arena[start:start+size].decode()
    mode,platform,flags,present=(WORD(value,n) for n in (48,56,64,72))
    assert mode<2 and platform<2 and flags<32 and present<2
    result={'ok':True,'host_key':text(104),'state_dir':text(128),
        'ssh_target':text(144),'remote_state_dir':text(160),
        'execution_mode':('isolated','operator')[mode],'platform':('linux','macos')[platform],
        'native_jobs_present':bool(present),'roles':[]}
    result.update({name:bool(flags&(1<<i)) for i,name in enumerate(FLAGS)})
    if present:
        for i,name in enumerate(NAMES):result['roles'].append({'role':name,
            'executable':text(192+i*32),'sha256':text(208+i*32)})
    else:assert value[192:352]==bytes(160)
    return result


def main(args):
    root=args.runtime.resolve(strict=True);out=args.output.absolute()
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    frozen={}
    def capture(path):
        path=Path(path).resolve(strict=True);raw=path.read_bytes()
        assert path not in frozen or frozen[path]==raw
        frozen[path]=raw;return raw
    module_root=args.modules.resolve(strict=True)
    transport=json.loads(capture(module_root/'transport.json'))
    for name,wanted in transport['files'].items():assert pin(capture(module_root/name))==wanted
    source=capture(args.source);composition=json.loads(capture(args.composition))
    assert pin(source)==composition['source']
    assert composition['whole_original_arena_validator_preserved_exact']
    for name,wanted in composition['input_files'].items():assert pin(capture(root/name))==wanted
    actual_build=json.loads(capture(module_root/'projection/RESULT.json'))
    assert actual_build['passed'] and actual_build['original_complete_cold_admission_executed']
    assert not actual_build['new_cold_started']
    admission=json.loads(capture(module_root/'projection/COMPILER_ADMISSION.json'))
    assert admission['original_complete_admission_executed']
    assert len(admission['original_physical_phase_readback'])==60
    assert admission['cold_limits']['source_count']==1899
    assert pin(frozen[module_root/'projection/COMPILER_ADMISSION.json'])==actual_build['compiler_dependency']['admission']
    profile_raw=capture(args.compiler_profile);profile=json.loads(profile_raw)
    admission_pin=pin(frozen[module_root/'projection/COMPILER_ADMISSION.json'])
    admit_current(admission,profile,actual_build,admission_pin,pin(profile_raw))
    compiler=args.compiler.resolve(strict=True)
    def check_compiler_sources():
        for name,wanted in admission['source_inputs'].items():
            assert not Path(name).is_absolute() and '..' not in Path(name).parts
            path=compiler/name;before=path.lstat();raw=path.read_bytes();after=path.lstat()
            assert path.resolve(strict=True)==path and stat.S_ISREG(before.st_mode) and before.st_nlink==1
            assert all(getattr(before,k)==getattr(after,k) for k in
                ('st_dev','st_ino','st_mode','st_size','st_nlink','st_mtime_ns','st_ctime_ns'))
            assert pin(raw)=={k:wanted[k] for k in ('bytes','sha256')},name
            assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==wanted['git_blob'],name
            assert bool(before.st_mode&0o111)==(wanted['mode']=='100755'),name
    check_compiler_sources()
    helper_path=root/'tests/hia_native/config_native_jobs.py'
    helper_raw=capture(helper_path)
    spec=importlib.util.spec_from_file_location('_original_config_native_sessions',helper_path)
    helper=importlib.util.module_from_spec(spec)
    exec(compile(helper_raw,str(helper_path),'exec'),helper.__dict__)
    capture(root/'scripts/hia_native_loader.py');capture(Path(__file__))
    flat_raw=capture(args.helper_test);assert pin(flat_raw)==HELPER
    spec=importlib.util.spec_from_file_location('_original_host_processes_flat_native',args.helper_test)
    flat=importlib.util.module_from_spec(spec)
    exec(compile(flat_raw,str(args.helper_test),'exec'),flat.__dict__)
    modules={};admitted={}
    for role in ('json','projection'):
        folder=module_root/role;manifest=folder/'manifest.json';raw=capture(manifest);meta=json.loads(raw)
        assert pin(raw)==transport['roles'][role]['manifest']
        image=capture(folder/meta['image'])
        assert pin(image)['sha256']==meta['image_sha256']
        expected=source if role=='projection' else capture(root/'native/config_json_span_native_jobs.hepta')
        assert capture(folder/meta['source'])==expected
        if role=='projection':
            assert meta['compiler_commit']=='2c5b3f5dce7a574dfe31ee892c8f4cf87fb205b7'
            assert meta['qualification']=='original_native_cold_admission'
        else:
            assert meta['compiler_commit']=='d3e2c90173cf733e42b299d0c4274df4b593a12f'
            assert meta['qualification']=='development_fixed_point'
        build=json.loads(capture(folder/'build.json'))
        admit_module(role,meta,expected,image,build,transport['roles'][role],profile,admission,actual_build)
        admitted[role]=(meta,expected,image,build)
        modules[role]=CapturedNative(flat,image,meta)
    reference=args.reference.resolve(strict=True);original_root=reference.parents[2]
    original=json.loads(capture(original_root/'BUILD.json'))
    assert original['build']['returncode']==0 and original['all_reference_dependencies_match_original_lock']
    assert pin(capture(reference))==original['binary']
    assert pin(capture(original_root/'src/main.rs'))==original['reference_source']
    assert pin(capture(original_root/'Cargo.lock'))==original['cargo_lock']
    config=capture(root/'src/mcp/runtime/config.rs')
    assert pin(config)==original['original_files']['config.rs']
    assert pin(capture(root/'Cargo.lock'))==original['original_files']['Cargo.lock']
    for name,wanted in original['complete_unmodified_fragments'].items():
        fragment=capture(original_root/(name+'.original.rs'));assert pin(fragment)==wanted and config.count(fragment)==1
        assert frozen[original_root/'src/main.rs'].count(fragment)==1
    report={'schema':'hepta.runtime.process-config-projection.qualification.v1','passed':False,
        'scope':'complete typed snapshot validation and configured-host/five-role projection',
        'whole_public_routes_qualified':False,'installed_config_owner_custody_qualified':False,
        'controller_artifact_admission_qualified':False,'whole_startup_qualified':False,
        'native_capture_closed_before_original':False,'comparisons':[],
        'qualification_transport':'original unchanged host_processes_native.Native over exact sealed image bytes',
        'original_helper':pin(flat_raw),'compiler_source_files_physically_rechecked':len(admission['source_inputs']),
        'current_compiler_admission':admission_pin,'local_original_physical_cold_reexecuted':False,
        'compiler_admission_origin':'original complete cold reader and 60 physical archive/journal reads during ROG construction',
        'admission_controls':[],
        'new_cold_started':False,'input_files':{str(p):pin(b) for p,b in frozen.items()}}
    save=lambda:(out/'RESULT.json').write_bytes(encode(report))
    save();started=time.monotonic_ns();recorder=None
    try:
        for target,field,value in (
            ('meta','compiler_commit',LEGACY),('meta','qualification','development_fixed_point'),
            ('meta','compiler_sha256',LEGACY_IMAGE),('compile','produced_sha256','0'*64),
            ('compile','input_sha256','0'*64),('compile','result_u64',0),
            ('cold','source_count',1898),('cold','cleanup_wall_limit_seconds',4),
            ('cold','phase_count',59)):
            meta,expected,image,build=copy.deepcopy(admitted['projection']);authority=copy.deepcopy(admission)
            {'meta':meta,'compile':build['compile_receipt'],'cold':authority['cold_limits']}[target][field]=value
            try:
                admit_current(authority,profile,actual_build,admission_pin,pin(profile_raw))
                admit_module('projection',meta,expected,image,build,transport['roles']['projection'],
                    profile,authority,actual_build)
            except AssertionError:
                report['admission_controls'].append({'target':target,'field':field,'refused_before_native_mapping':True})
            else:raise AssertionError(('mutated compiler admission accepted',target,field))
        rows=fixtures();(out/'cases.jsonl').write_bytes(b''.join(encode(row) for row in rows))
        recorder=helper.Recorder(out,modules);observations=[];arenas=[];controls=[]
        for row in rows:
            arena=recorder.arena(encode(row['config']).rstrip(b'\n'),row['name']+'/actual-json')
            arenas.append(arena);request=wire(row['host'],arena)
            code,result=recorder.invoke('projection',request,row['name']+'/projection',output=32,workspace=0)
            assert code==len(result)
            observations.append(decode(result,arena))
        sample=next(i for i,row in enumerate(rows)
            if row['config']['hosts'][row['host']].get('native_jobs'))
        sample_host=rows[sample]['host'];arena=arenas[sample]
        request=wire(sample_host,arena);arena_start=32+len(sample_host.encode())+56
        def control(label,raw,expected=0xffffffff,capacity=1<<20,workspace=32768):
            session=helper.Session(recorder,'projection',raw,output=capacity,workspace=workspace)
            before=session.output.bytes();code,value=session.call(label)
            assert code==expected,(label,hex(code),hex(expected))
            if code in (0xffffffff,0xfffffffe):assert session.output.bytes()==before,(label,'partial output')
            controls.append({'name':label,'code':code,'input':pin(raw)})
        for at in (0,24,32+4,arena_start,arena_start+8,arena_start+16,arena_start+24):
            raw=bytearray(request);raw[at]^=0x55;control('corrupt-envelope-or-arena-'+str(at),bytes(raw))
        control('short-request',request[:31]);control('trailing-byte',request+b'x')
        control('short-output',request,0xfffffffe,31)
        for capacity,workspace,label in ((32,32768,'output-growth'),(1<<20,32767,'workspace-growth')):
            control(label,request,0xffffffd0,capacity,workspace)
        fields=WORD(arena,WORD(arena,16)+16);host_node=WORD(arena,fields+144)
        selected=WORD(arena,host_node+16);native=selected+1216;roles=WORD(arena,native+16)
        assert WORD(arena,native)==109 and roles>0
        mutations=[(fields+128,301),(selected+128+24,99),(selected+384+24,2),
            (native,108),(roles+16,(1<<64)-8)]
        for i in range(5):
            fields_pin=WORD(arena,roles+i*64+16)
            mutations.extend(((roles+i*64,109),(fields_pin+32,len(arena)+1),
                              (fields_pin+64+40,(1<<64)-1)))
        for at,value in mutations:
            raw=bytearray(arena);struct.pack_into('<Q',raw,at,value)
            control('malformed-full-arena-'+str(at)+'-'+str(value),wire(sample_host,bytes(raw)))
        error='configuration owner unavailable: 原始错误'.encode()
        response=b'HRCFGM01'+PACK(1,0,len(error))+error
        failure=b'HPJCFQ01'+PACK(4,len(response),0)+b'test'+response
        code,value=recorder.invoke('projection',failure,'original-owner-error',output=32,workspace=0)
        assert (code,value)==(len(response),response)
        controls.append({'name':'original-owner-error-byte-exact','code':code,'input':pin(failure)})
        recorder.close();recorder=None
        captured=gzip.decompress((out/'native-calls.jsonl.gz').read_bytes())
        native_rows=[json.loads(line) for line in captured.splitlines()]
        assert [row['sequence'] for row in native_rows]==list(range(1,len(native_rows)+1))
        (out/'native-observations.json').write_bytes(encode(observations))
        (out/'controls.json').write_bytes(encode(controls))
        report.update(native_capture_closed_before_original=True,native_call_count=len(native_rows),
            semantic_cases=len(rows),boundary_controls=len(controls),native_capture=pin(captured))
        save()
        for row,native in zip(rows,observations,strict=True):
            result=subprocess.run([str(reference)],input=encode({'config':row['config'],'host':row['host']}),
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
            (out/(str(len(report['comparisons']))+'.reference.stdout')).write_bytes(result.stdout)
            (out/(str(len(report['comparisons']))+'.reference.stderr')).write_bytes(result.stderr)
            assert result.returncode==0,(row['name'],result.returncode,result.stderr)
            expected=json.loads(result.stdout);assert expected==native,(row['name'],expected,native)
            report['comparisons'].append({'name':row['name'],'passed':True,'original':pin(result.stdout)})
        assert all(path.read_bytes()==raw for path,raw in frozen.items())
        check_compiler_sources()
        report.update(passed=True,original_reference_calls=len(rows),all_input_files_terminal_stable=True)
    except BaseException:
        report['error']=traceback.format_exc();raise
    finally:
        if recorder is not None:recorder.close()
        for module in modules.values():module.close()
        report['elapsed_ns']=time.monotonic_ns()-started;save()
        print(json.dumps({key:report[key] for key in ('passed','semantic_cases','boundary_controls','native_call_count','original_reference_calls') if key in report},sort_keys=True),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','source','composition','modules','reference','output','compiler','compiler-profile','helper-test'):
        parser.add_argument('--'+name,type=Path,required=True)
    sys.dont_write_bytecode=True
    args=parser.parse_args()
    try:main(args)
    except BaseException:
        if args.output.is_dir():
            path=args.output/'FAILURE.json'
            with path.open('xb') as stream:stream.write(encode({'passed':False,'error':traceback.format_exc()}))
        raise
