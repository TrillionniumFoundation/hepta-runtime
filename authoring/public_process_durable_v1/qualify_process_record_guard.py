#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare native post-read record guards against complete original functions.

Actual unchanged HIA JobRecord decoding produces every semantic input arena.
All native calls are captured and read back before the original reference is
executed. This qualifies pure decisions on admitted values, not registry IO,
configuration admission, public dispatch or the separate unknown reader suite.
"""
from __future__ import annotations
import argparse
import copy
import gzip
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
import traceback


def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()


def cases():
    rows=[]
    def add(name,operation=3,record=None,config=None,host=None,requested='test',omit=()):
        value={'execution_mode':'operator','system_jobctl':False,'id':'fixture',
            'host':'test','ssh_target':'target','unit':'unit','remote_job_dir':'/state/jobs/fixture',
            'executable':'/bin/true','args':[],'cwd':None,'env_keys':[],
            'created_unix_ms':1,'idempotency_key':'owned-key','request_fingerprint':2,
            'request_digest':'a'*64,'launch_state':'launched','launch_error':None}
        if record:value.update(record)
        for key in omit:value.pop(key)
        selected={'name':'test','host':{'ssh_target':'target','remote_state_dir':'/state',
                                      'execution_mode':'operator'}}
        if config:selected.update(config)
        if host:selected['host'].update(host)
        rows.append({'case_id':len(rows)+1,'name':name,'operation':operation,
                     'record':value,'config':selected,'requested_host':requested})
    for operation in (1,2,3):
        for mode in ('isolated','operator'):
            add('ordinary-'+str(operation)+'-'+mode,operation,{'execution_mode':mode},host={'execution_mode':mode})
    for value in ('','launched','pending','launch_failed','launch_unknown','failed','running',
                  'succeeded','cancelled','launched ',' launched','launched\0',
                  'pending\0','launch_failed\0','LAUNCHED','launch_faileD','启动','é'*300):
        add('launch-state-'+str(len(rows)),1,{'launch_state':value})
    add('schema-default-launched',1,omit=('launch_state',))
    add('launched-legacy-digest-still-observable',1,{'request_digest':None})
    for state in ('','/','///','/state/','/state////','/state/../chosen','relative',
                  'répertoire/東京///','x\0y/','space / '):
        for operation in (2,3):
            add('exact-state-binding-'+str(len(rows)),operation,
                {'remote_job_dir':state.rstrip('/')+'/jobs/fixture'},host={'remote_state_dir':state})
    for field in ('ssh_target','remote_job_dir'):
        for value in ('','other','/state/jobs/other','/state//jobs/fixture','/state/jobs/fixture/',
                      '/state/jobs/fixture\0','/state/jobs/fixturE'):
            for operation in (2,3):add(field+'-changed-'+str(len(rows)),operation,{field:value})
    for value in ('','other','TEST','test\0','主机'):
        add('requested-host-'+str(len(rows)),requested=value)
        add('configured-host-'+str(len(rows)),config={'name':value})
    for mode in ('isolated','operator'):
        add('mode-changed-'+mode,record={'execution_mode':mode},host={'execution_mode':('operator' if mode=='isolated' else 'isolated')})
    add('unknown-host-before-other-refusals',record={'ssh_target':'changed'},
        config={'name':'other'},host={'execution_mode':'isolated'},requested='other')
    add('transport-binding-before-mode',record={'ssh_target':'changed'},
        host={'execution_mode':'isolated'},requested='other')
    add('mode-before-requested-host',host={'execution_mode':'isolated'},requested='other')
    for value in ('','x','é','𐀀','a\0b','\n\t ','x'*255,'x'*65536):
        add('equal-target-'+str(len(rows)),record={'ssh_target':value},host={'ssh_target':value})
        add('equal-host-'+str(len(rows)),record={'host':value},config={'name':value},requested=value)
    for identity in ('.','..','@._-','a'*128):
        add('identity-tail-'+str(len(rows)),record={'id':identity,'remote_job_dir':'/state/jobs/'+identity})
    unaffected=[('system_jobctl',True),('unit','unused\0unit'),('executable','unused'),
        ('args',['','a'*1000,'é']),('cwd','unknown\0cwd'),('env_keys',['A','B']),
        ('created_unix_ms',(1<<128)-1),('idempotency_key',None),
        ('request_fingerprint',(1<<64)-1),('request_digest',None),
        ('launch_error','retained failure context')]
    for key,value in unaffected:add('unrelated-full-record-field-'+key,record={key:value})
    return rows


def frame(row,arena):
    host=row['config']['host']
    fields=[host['ssh_target'].encode(),host['remote_state_dir'].encode(),
            row['config']['name'].encode(),row['requested_host'].encode()]
    mode={'isolated':0,'operator':1}[host['execution_mode']]
    return struct.pack('<8s9Q',b'HPRUGQ01',row['operation'],len(arena),
        *map(len,fields),mode,0,0)+arena+b''.join(fields)


def main(args):
    root=args.runtime.resolve(strict=True);out=args.output.absolute()
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    frozen={}
    def capture(path):
        path=Path(path).resolve(strict=True);raw=path.read_bytes()
        if path in frozen:assert frozen[path]==raw
        frozen[path]=raw;return raw
    source=capture(args.source);composition=json.loads(capture(args.composition))
    assert pin(source)==composition['source']
    for name,value in composition['input_files'].items():assert pin(capture(root/name))==value
    for path in (Path(__file__),root/'scripts/hia_native_loader.py',
                 root/'authoring/public_process_durable_v1/build_original_process_record_guard.py'):
        capture(path)
    reference=args.reference.resolve(strict=True);original_root=reference.parents[2]
    original=json.loads(capture(original_root/'BUILD.json'))
    assert original['build']['returncode']==0 and original['all_reference_dependencies_match_original_lock']
    assert pin(capture(reference))==original['binary']
    assert pin(capture(original_root/'src/main.rs'))==original['reference_source']
    assert pin(capture(original_root/'Cargo.lock'))==original['cargo_lock']
    jobs=capture(root/'src/mcp/runtime/jobs.rs')
    assert pin(jobs)==original['original_files']['jobs.rs']
    assert pin(capture(root/'src/mcp/runtime/config.rs'))==original['original_files']['config.rs']
    assert pin(capture(root/'Cargo.lock'))==original['original_files']['Cargo.lock']
    assert pin(capture(original_root/'schema.original.rs'))==original['original_files']['schema.rs']
    for name,wanted in original['complete_unmodified_fragments'].items():
        fragment=capture(original_root/(name+'.original.rs'))
        assert pin(fragment)==wanted and jobs.count(fragment)==1
        assert frozen[original_root/'src/main.rs'].count(fragment)==1
    sys.path.insert(0,str(root/'scripts'))
    from hia_native_loader import NativeModule
    modules={}
    for role,path in [('record',args.record_manifest),('guard',args.native_manifest)]:
        raw=capture(path);metadata=json.loads(raw);folder=path.parent
        current={name:capture(folder/name) for name in (metadata['source'],metadata['image'],'build.json')}
        build=json.loads(current['build.json']);dependency=build['compiler_dependency']
        assert metadata['compiler_commit']=='d3e2c90173cf733e42b299d0c4274df4b593a12f'
        assert metadata['compiler_sha256']=='bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
        assert metadata['qualification']=='development_fixed_point' and metadata['buffer_profile']=='history.v1'
        assert dependency['commit']==metadata['compiler_commit'] and dependency['tree']=='8d8b0fb8d015fb7edab302498bb9ed4c74ab6f49'
        assert build['compile_receipt']['produced_sha256']==metadata['image_sha256']
        assert pin(current[metadata['image']])['sha256']==metadata['image_sha256']
        expected=source if role=='guard' else capture(root/'native/process_record.hepta')
        assert current[metadata['source']]==expected
        if role=='record':assert pin(expected)=={'bytes':269394,'sha256':'b5e3b417efafb5fd1f8fc539e22559f589f5ba7ece8af759fb92a4f3ae9cc55b'}
        modules[role]=NativeModule(path,manifest_sha256=pin(raw)['sha256'])
    report={'schema':'hepta.runtime.process-record-guard.qualification.v1','passed':False,
        'scope':'original observation admission and host/reference binding on native decoded records',
        'public_routes_qualified':False,'registry_io_qualified':False,'config_admission_qualified':False,
        'baseline_reader_344_qualified':False,'baseline_reader_job':'1a242f9e0fc-e37d-b5bb',
        'new_cold_started':False,'matching_source_cold_qualified':False,
        'native_capture_closed_before_original':False,'comparisons':[],
        'input_files':{str(path):pin(raw) for path,raw in frozen.items()}}
    save=lambda:(out/'RESULT.json').write_bytes(encode(report))
    save();started=time.monotonic_ns();index=[];observations=[];controls=[];capture_stream=None
    try:
        rows=cases();(out/'cases.jsonl').write_bytes(b''.join(encode(row) for row in rows))
        capture_stream=gzip.open(out/'native-calls.bin.gz','wb',compresslevel=1)
        def call(role,label,wire,capacity,workspace,fill):
            code,raw,after=modules[role].invoke_raw(wire,output_capacity=capacity,
                workspace_capacity=workspace,output_fill=165,workspace_fill=fill)
            if role=='guard':assert after==bytes([fill])*workspace,('guard changed workspace',label)
            packet=struct.pack('<7Q',len(index)+1,1 if role=='record' else 2,code,
                               len(wire),len(raw),len(after),fill)+wire+raw+after
            capture_stream.write(packet)
            index.append({'ordinal':len(index)+1,'role':role,'label':label,'record':pin(packet),
                          'input':pin(wire),'output':pin(raw),'workspace':pin(after),'code':code})
            return code,raw
        arenas=[]
        for row in rows:
            raw=encode(row['record']).rstrip(b'\n')
            request=struct.pack('<8s4Q',b'HPRJRQ01',2,111,0,len(raw))+raw
            cap=max(32768,len(raw)*64);workspace=max(1<<20,32768+len(raw)*64)
            code,result=call('record',row['name'],request,cap,workspace,0)
            assert 1280<=code<=cap and result[:8]==b'HPRJRA01',('complete original decoder refused fixture',row['name'],code)
            assert result[code:]==b'\xa5'*(cap-code)
            arena=result[:code];arenas.append(arena)
            wire=frame(row,arena)
            code,result=call('guard',row['name'],wire,79,257,123)
            assert code==48 and result[:8]==b'HPRUGR01' and result[48:]==b'\xa5'*31,('guard frame',row['name'],code)
            op,decision,*reserved=struct.unpack_from('<5Q',result,8)
            assert op==row['operation'] and reserved==[0,0,0]
            observations.append({'case_id':row['case_id'],'name':row['name'],'code':decision})
        base=frame(rows[0],arenas[0]);malformed=[b'',base[:79],base[:-1],base+b'x']
        for at,value in ((0,0),(8,0),(8,4),(16,0),(16,(1<<64)-1),(24,(1<<64)-1),
                         (56,2),(64,1),(72,1),(80,0),(88,1),(96,0),(104,0),
                         (112,1),(208,0),(224,0),(224,193),(232,16)):
            changed=bytearray(base);struct.pack_into('<Q',changed,at,value);malformed.append(bytes(changed))
        nodes=80+struct.unpack_from('<Q',base,224)[0]
        for offset,value in ((nodes,0),(nodes+24,2),(nodes+2*64,0),
                             (nodes+2*64+32,0),(nodes+2*64+40,(1<<64)-1)):
            changed=bytearray(base);struct.pack_into('<Q',changed,offset,value);malformed.append(bytes(changed))
        for invalid in (b'\x80',b'\xc0\x80',b'\xed\xa0\x80',b'\xf4\x90\x80\x80',b'\xe2\x80'):
            changed=bytearray(base);at=80+len(arenas[0]);old=struct.unpack_from('<Q',changed,24)[0]
            struct.pack_into('<Q',changed,24,len(invalid));changed[at:at+old]=invalid;malformed.append(bytes(changed))
        for number,wire in enumerate(malformed):
            code,result=call('guard','malformed-'+str(number),wire,79,257,123)
            assert code==0xffffffff and result==b'\xa5'*79,('malformed private frame',number,code)
            controls.append({'kind':'malformed-frame','number':number})
        for capacity in (0,1,47):
            code,result=call('guard','short-output-'+str(capacity),base,capacity,257,123)
            assert code==0xfffffffe and result==b'\xa5'*capacity
            controls.append({'kind':'short-output','capacity':capacity})
        for workspace in (0,1,257):
            code,result=call('guard','workspace-independent-'+str(workspace),base,48,workspace,123)
            assert code==48 and result==struct.pack('<8s5Q',b'HPRUGR01',1,0,0,0,0)
            controls.append({'kind':'workspace-independent','bytes':workspace})
        capture_stream.close();capture_stream=None
        (out/'native-call-index.jsonl').write_bytes(b''.join(encode(row) for row in index))
        (out/'native-observations.jsonl').write_bytes(b''.join(encode(row) for row in observations))
        with gzip.open(out/'native-calls.bin.gz','rb') as stream:
            for row in index:assert pin(stream.read(row['record']['bytes']))==row['record']
            assert stream.read(1)==b''
        report['native_capture_closed_before_original']=True;save()
        original_out=out/'reference';original_out.mkdir(mode=0o700)
        for row,actual in zip(rows,observations,strict=True):
            response=subprocess.run([str(reference)],input=encode(row),capture_output=True,timeout=10)
            stem=original_out/f'{row["case_id"]:04d}'
            stem.with_suffix('.stdout').write_bytes(response.stdout);stem.with_suffix('.stderr').write_bytes(response.stderr)
            assert response.returncode==0 and response.stderr==b'',('original reference failure',row['name'])
            expected=json.loads(response.stdout)
            equal=expected['code']==actual['code']
            report['comparisons'].append({'name':row['name'],'equal':equal,'code':actual['code'],
                'original_error':expected.get('error'),'original_stdout':pin(response.stdout)})
            assert equal,('original binding differs',row['name'],actual,expected)
        for path,raw in frozen.items():assert path.read_bytes()==raw,('input changed',str(path))
        report.update(passed=True,cases=len(rows),controls=controls,actual_native_calls=len(index),
            actual_original_processes=len(rows),original_source_and_images_terminal_stable=True)
    except BaseException:
        report['failure']=traceback.format_exc();raise
    finally:
        if capture_stream is not None:capture_stream.close()
        for module in modules.values():module.close()
        report['elapsed_ns']=time.monotonic_ns()-started;save()
    print(json.dumps({key:report[key] for key in ('passed','cases','actual_native_calls',
        'actual_original_processes','public_routes_qualified','registry_io_qualified')},sort_keys=True))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','source','composition','reference','record-manifest','native-manifest','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    main(parser.parse_args())
