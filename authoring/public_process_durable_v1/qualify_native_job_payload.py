#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare actual HIA payloads with unchanged original Rust pure functions.

The original reference results are opened only after every native observation
is durably captured. This qualifies private payload semantics and boundaries;
it does not qualify installed profile admission, job registry or public effects.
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

FLAGS = ('hia_status_snapshot','hia_status_terminal_facts','hia_status_terminal_witness',
         'hia_status_native_receipt','hia_status_lifecycle_facts','hia_status_lifecycle_owner')
BINDINGS = ('job_dir','job_id','unit','request_digest')
MAXIMUM = (1 << 64)-1


def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()


def fixture(size, byte):
    raw=bytes([byte])*size
    return {'pin':hashlib.sha256(raw).hexdigest(),'hex':raw.hex()}


def make_cases():
    rows=[]
    def add(label,kind,request=None,artifacts=None):
        base={'job_dir':'/state/jobs/jób/東京','job_id':'job-42','unit':'unit.service',
              'request_digest':'a'*64,'stdout_offset':0,'stderr_offset':0,'limit':65536,
              'wait_seconds':0,'grace_seconds':2,**{flag:True for flag in FLAGS}}
        if request:base.update(request)
        helpers={'hia-worker-prepare':fixture(64,37),'hia-job-receipt':fixture(64,93)}
        if artifacts:helpers.update(artifacts)
        rows.append({'case_id':len(rows)+1,'name':label,'kind':kind,'request':base,'artifacts':helpers})
    for kind in (1,2,3):
        add('ordinary-'+str(kind),kind)
    for field in ('stdout_offset','stderr_offset','limit'):
        for value in (0,1,2**32,2**63,MAXIMUM):
            add(field+'-'+str(value),1,{field:value})
    add('status-no-facts',2,{flag:False for flag in FLAGS})
    for flag in FLAGS:
        add('status-missing-'+flag,2,{flag:False})
    for wait in (1,30,MAXIMUM):add('status-does-not-wait-'+str(wait),2,{'wait_seconds':wait})
    for field in BINDINGS:
        for label,value in (('empty',''),('nul','x\0y'),('control','\x01'),
                            ('unicode','𐀀\U0010ffff\uffffé'),('spaces',' \t\n ')):
            add(field+'-'+label,1,{field:value})
    for total in (65455,65456,65457):
        add('binding-total-'+str(total),1,dict(zip(BINDINGS,('x'*(total-3),'j','u','d'))))
    for grace in (0,1,18446744073,18446744074,MAXIMUM):
        add('cancel-grace-'+str(grace),3,{'grace_seconds':grace})
    for role in ('hia-worker-prepare','hia-job-receipt'):
        for size in (63,64,65,1048576,1048577):
            add(role+'-size-'+str(size),3,artifacts={role:fixture(size,71)})
        for label,digest in (('uppercase','AF'*32),('not-hex','g'*64),('nul','a'*63+'\0')):
            image=fixture(64,71);image['pin']=digest
            add(role+'-pin-'+label,3,artifacts={role:image})
    for total in (65391,65392,65393):
        add('cancel-exact-payload-'+str(total),3,dict(zip(BINDINGS,('x'*(total-3),'j','u','d'))),
            {'hia-worker-prepare':fixture(1048576,37),'hia-job-receipt':fixture(1048576,93)})
    return rows


def frame(case, binding_bytes=None):
    kind=case['kind'];request=case['request']
    fields=[request[key].encode() for key in BINDINGS] if binding_bytes is None else binding_bytes
    packet=bytearray(224);packet[:8]=b'HPNJFQ01'
    put=lambda at,value:struct.pack_into('<Q',packet,at,value)
    put(8,kind)
    for index,raw in enumerate(fields):put(16+8*index,len(raw))
    helpers=b''
    if kind==1:
        for at,key in ((48,'stdout_offset'),(56,'stderr_offset'),(64,'limit')):put(at,request[key])
    elif kind==2:
        put(48,request['wait_seconds']);put(56,sum(int(request.get(flag) is True)<<index for index,flag in enumerate(FLAGS)))
    else:
        put(48,request['grace_seconds'])
        for index,role in enumerate(('hia-worker-prepare','hia-job-receipt')):
            item=case['artifacts'][role];image=bytes.fromhex(item['hex']);digest=item['pin'].encode()
            if len(digest)!=64:raise ValueError('private ABI digest must have exactly64 bytes')
            put(72+index*8,len(image));packet[96+index*64:160+index*64]=digest
            helpers+=image
    return bytes(packet)+b''.join(fields)+helpers


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','source','composition','original-reference','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    for name in ('hepta','compiler','cold-report','native-manifest'):
        parser.add_argument('--'+name,type=Path)
    a=parser.parse_args();root=a.runtime.resolve(strict=True)
    if a.native_manifest is None and any(value is None for value in (a.hepta,a.compiler,a.cold_report)):
        parser.error('the selfhost observer needs its exact Hepta/compiler/cold report')
    if a.native_manifest is not None and any(value is not None for value in (a.hepta,a.compiler,a.cold_report)):
        parser.error('original Runtime manifest and selfhost cold qualifications are separate transports')
    q=a.output.absolute();q.mkdir(mode=0o700,parents=True,exist_ok=False)
    frozen_paths=[a.source,a.composition,a.original_reference,
        root/'src/mcp/runtime/native_jobs.rs',Path(__file__).resolve(),
        root/'authoring/public_process_durable_v1/build_original_transport_reference.py',
        root/'authoring/public_process_durable_v1/native_job_payload.pseudo',
        root/'authoring/public_process_durable_v1/author_native_job_payload.py']
    if a.native_manifest is None:
        frozen_paths += [a.compiler,a.cold_report]
    else:
        frozen_paths += [a.native_manifest,root/'scripts/hia_native_loader.py',
                         root/'scripts/hia_native_build.py']
    reference_root=a.original_reference.parents[2]
    reference_files=[reference_root/name for name in ('BUILD.json','original-native_jobs.rs',
        'helper.rs','pure_payload_functions.rs','src/main.rs','Cargo.lock')]
    frozen={path:path.read_bytes() for path in frozen_paths+reference_files}
    reference_build=json.loads(frozen[reference_root/'BUILD.json'])
    original=frozen[root/'src/mcp/runtime/native_jobs.rs']
    if (reference_build.get('binary')!=pin(frozen[a.original_reference])
            or reference_build.get('original')!=pin(original)
            or frozen[reference_root/'original-native_jobs.rs']!=original
            or reference_build.get('reference_source')!=pin(frozen[reference_root/'src/main.rs'])
            or reference_build.get('cargo_lock')!=pin(frozen[reference_root/'Cargo.lock'])
            or reference_build.get('original_function_bytes_unmodified') is not True):
        raise ValueError('original reference binary/source binding differs')
    for name in ('helper.rs','pure_payload_functions.rs'):
        fragment=frozen[reference_root/name]
        if (reference_build['original_functions'].get(name)!=pin(fragment)
                or original.count(fragment)!=1
                or frozen[reference_root/'src/main.rs'].count(fragment)!=1):
            raise ValueError('original complete function bytes differ')
    admitted=None;module=None
    if a.native_manifest is None:
        hepta=a.hepta.resolve(strict=True)
        sys.path.insert(0,str(hepta))
        from tools.build_hia_json_preflight import admit_cold_build,current_sources
        from tools.qualify_hia_selfhost import compile_stage,invoke
        admitted=admit_cold_build(frozen[a.compiler],frozen[a.cold_report])
        if len(admitted)!=1899 or current_sources()!=admitted:raise ValueError('original D cold source binding differs')
    else:
        metadata=json.loads(frozen[a.native_manifest])
        manifest_folder=a.native_manifest.parent
        for name in (metadata['source'],metadata['image'],'build.json'):
            path=manifest_folder/name;frozen[path]=path.read_bytes()
        built=json.loads(frozen[manifest_folder/'build.json'])
        dependency=built['compiler_dependency']
        if (metadata['compiler_commit']!='d3e2c90173cf733e42b299d0c4274df4b593a12f'
                or metadata['compiler_sha256']!='bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
                or metadata.get('qualification')!='development_fixed_point'
                or dependency['commit']!=metadata['compiler_commit']
                or dependency['tree']!='8d8b0fb8d015fb7edab302498bb9ed4c74ab6f49'
                or frozen[manifest_folder/metadata['source']]!=frozen[a.source]
                or built['compile_receipt']['produced_sha256']!=metadata['image_sha256']):
            raise ValueError('real original Runtime compilation/source binding differs')
        sys.path.insert(0,str(root/'scripts'))
        from hia_native_loader import NativeModule
        module=NativeModule(a.native_manifest,manifest_sha256=pin(frozen[a.native_manifest])['sha256'])
    composition=json.loads(frozen[a.composition])
    if pin(frozen[a.source])!=composition['source']:raise ValueError('candidate source binding differs')
    report={'schema':'hepta.runtime.process-native-job-payload.qualification.v1','passed':False,
            'public_effects_qualified':False,'installed_profile_admission_qualified':False,
            'job_registry_qualified':False,'new_cold_started':False,
            'cold_source_count':len(admitted) if admitted is not None else None,
            'transport':'original-selfhost-1MiB' if module is None else 'original-Runtime-NativeModule-standard',
            'matching_source_cold_qualified':False if module is not None else True}
    start=time.monotonic_ns();capture=None;index=[];observations=[];controls=[]
    def save():
        (q/'RESULT.json').write_bytes(encode(report))
    save()
    try:
        rows=make_cases()
        (q/'cases.jsonl').write_bytes(b''.join(encode(row) for row in rows))
        with (q/'cases.jsonl').open('rb') as stdin,(q/'original-results.jsonl').open('xb') as stdout,(q/'original.stderr').open('xb') as stderr:
            result=subprocess.run([str(a.original_reference)],stdin=stdin,stdout=stdout,stderr=stderr,timeout=120)
        if result.returncode:raise RuntimeError('original frozen reference failed')
        if module is None:
            build=q/'build';build.mkdir(mode=0o700)
            binary,compiled=compile_stage(build,'payload',a.compiler,frozen[a.source])
            report['compile']=compiled;report['native_image']=pin(binary.read_bytes())
        else:
            report.update(native_manifest=pin(frozen[a.native_manifest]),native_metadata=metadata,
                native_build=pin(frozen[manifest_folder/'build.json']),
                native_image=pin(frozen[manifest_folder/metadata['image']]))
        calls=q/'native';calls.mkdir(mode=0o700)
        capture=gzip.open(q/'native-calls.bin.gz','wb',compresslevel=1)
        def call(label,wire,capacity):
            ordinal=len(index)+1
            if module is None:
                result,raw=invoke(calls,str(ordinal).zfill(4)+'-'+label,binary,wire,
                    capacity=capacity,workspace_size=257,workspace_fill=123,output_initial=b'\xa5'*capacity)
                if result.get('status')!='returned' or result.get('abi_status')!=0:
                    raise AssertionError((label,result))
            else:
                before=time.monotonic_ns()
                code,raw,workspace=module.invoke_raw(wire,output_capacity=capacity,
                    workspace_capacity=257,output_fill=165,workspace_fill=123)
                if not 0<=code<=0xffffffff or workspace!=bytes([123])*257:
                    raise AssertionError(('borrowed ABI/workspace changed',label,code))
                result={'status':'returned','abi_status':0,'core_u32':code,
                        'native_elapsed_ns':time.monotonic_ns()-before,
                        'transport':'unchanged-original-Runtime-NativeModule-standard',
                        'complete_workspace_unchanged':True,'borrowed_buffer_guards_checked':True}
            header=struct.pack('<4Q',ordinal,result['core_u32'],len(wire),len(raw))
            record=header+wire+raw;capture.write(record)
            index.append({'ordinal':ordinal,'label':label,'record':pin(record),
                          'input':pin(wire),'output':pin(raw),'observation':result})
            return result['core_u32'],raw
        for row in rows:
            wire=frame(row)
            code,raw=call('case-'+str(row['case_id'])+'-growth',wire,48)
            if code==0xffffffff:
                if raw!=b'\xa5'*48:raise AssertionError('invalid payload changed output')
                observations.append({'case_id':row['case_id'],'ok':False})
                continue
            if code!=48 or raw[:8]!=b'HPNJFR01' or struct.unpack_from('<Q',raw,8)[0]!=3:
                raise AssertionError(('growth',row['case_id'],code,raw.hex()))
            needed=struct.unpack_from('<Q',raw,24)[0]
            if not 48+84<=needed<=48+2162688 or raw[16:24]!=bytes(8) or raw[32:]!=bytes(16):
                raise AssertionError(('growth extent',row['case_id'],needed))
            code,raw=call('case-'+str(row['case_id'])+'-complete',wire,needed+31)
            if code!=48 or raw[:8]!=b'HPNJFR01' or struct.unpack_from('<Q',raw,8)[0]!=0:
                raise AssertionError(('complete',row['case_id'],code))
            size=struct.unpack_from('<Q',raw,16)[0]
            if size!=needed-48 or raw[24:48]!=bytes(24) or raw[needed:]!=b'\xa5'*31:
                raise AssertionError(('extent/canary',row['case_id']))
            observations.append({'case_id':row['case_id'],'ok':True,'payload_hex':raw[48:needed].hex()})
        base=frame(rows[0])
        malformed=[b'',base[:7],base[:223],base[:-1],base+b'x']
        for at,value in ((0,0),(8,0),(8,4),(8,MAXIMUM),(16,MAXIMUM),(72,64),(80,64),(88,1),(96,1),(160,1)):
            changed=bytearray(base);struct.pack_into('<Q',changed,at,value);malformed.append(bytes(changed))
        for bad in (b'\x80',b'\xc0\x80',b'\xed\xa0\x80',b'\xf4\x90\x80\x80',b'\xf5\x80\x80\x80',b'\xe2\x80'):
            fields=[bad,b'j',b'u',b'd'];malformed.append(frame(rows[0],fields))
        for number,wire in enumerate(malformed):
            code,raw=call('malformed-'+str(number),wire,79)
            if code!=0xffffffff or raw!=b'\xa5'*79:raise AssertionError(('malformed',number,code))
            controls.append({'kind':'malformed-private-frame','number':number})
        for row in rows[:3]:
            for capacity in (0,1,47):
                code,raw=call('short-'+str(row['kind'])+'-'+str(capacity),frame(row),capacity)
                if code!=0xfffffffe or raw!=b'\xa5'*capacity:raise AssertionError(('short-output',row['kind'],capacity,code))
                controls.append({'kind':'short-output','operation':row['kind'],'capacity':capacity})
        capture.close();capture=None
        (q/'native-observations.jsonl').write_bytes(b''.join(encode(row) for row in observations))
        (q/'native-call-index.jsonl').write_bytes(b''.join(encode(row) for row in index))
        with gzip.open(q/'native-calls.bin.gz','rb') as stream:
            for row in index:
                raw=stream.read(row['record']['bytes'])
                if pin(raw)!=row['record']:raise ValueError('full actual native record readback differs')
            if stream.read(1):raise ValueError('unexpected native capture suffix')
        # First opening of original results occurs after complete native capture
        # and every captured binary record have closed and read back.
        expected=[json.loads(line) for line in (q/'original-results.jsonl').read_bytes().splitlines()]
        if len(expected)!=len(observations):raise ValueError('original result count differs')
        differences=[]
        for actual,original in zip(observations,expected,strict=True):
            if actual['case_id']!=original['case_id'] or actual['ok']!=original['ok'] or (actual['ok'] and actual['payload_hex']!=original['payload_hex']):
                differences.append({'case_id':actual['case_id'],'actual':actual,'original':original})
        (q/'differences.json').write_bytes(encode(differences))
        if differences:raise AssertionError('original/native payload differences: '+str([r['case_id'] for r in differences]))
        if ((admitted is not None and current_sources()!=admitted)
                or any(path.read_bytes()!=raw for path,raw in frozen.items())):
            raise ValueError('qualification or cold source input changed')
        report.update(passed=True,original_function_cases=len(rows),boundary_controls=len(controls),
            actual_native_calls=len(index),accepted_cases=sum(row['ok'] for row in observations),
            original_reference=pin(frozen[a.original_reference]),source=pin(frozen[a.source]),
            original_results_first_read_after_native_capture_closed=True,
            every_native_binary_record_readback=True,source_terminal_stable=True,
            qualification_inputs_terminal_stable=True,output_canaries=True)
        print(json.dumps({k:report[k] for k in ('passed','original_function_cases','boundary_controls','actual_native_calls','accepted_cases','public_effects_qualified')},sort_keys=True),flush=True)
    except BaseException:
        report['failure']=traceback.format_exc()
        raise
    finally:
        if capture is not None:capture.close()
        if module is not None:module.close()
        report['elapsed_ns']=time.monotonic_ns()-start
        save()


if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
