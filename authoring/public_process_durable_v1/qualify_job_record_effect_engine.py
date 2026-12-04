#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify a new borrowed-directory effect engine with unchanged HIA owners.

This is a distinct component integration. It neither reruns nor replaces the
original 344-case standalone task whose launch remains unconfirmed. All native
captures are closed and read back before the independent original Rust reader.
The Python code only supplies private buffers, descriptors and observations.
"""
from __future__ import annotations
import argparse
import ctypes
import fcntl
import hashlib
import importlib.util
import json
import mmap
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import time
import traceback
import types

OWNER_MANIFEST='ee504856584971b58b0fe60e1c686145845ba586d594831cfaab45d0e65da303'
RECORD_MANIFEST='1b5a2f27d895b2f842ab58d2450bb9ee2942eafda9c0a6206b2d9bd1b66906c1'
ORIGINAL_QUALIFIER={'bytes':14165,'sha256':'477c26bcda63cde7b132b1cdac971ace4ddd81c9525591df3468a9a404f32dd9'}
ORIGINAL_CASES={'bytes':255985,'sha256':'eee6206a0266094de209b2a2a2bc9c14b8a8ad0fd484b56842dea3e5c12f0aff'}
REF_BUILD={'bytes':1943,'sha256':'70af04cb4ac63aff6c6ff9ddfd72f4300b7a2c0bda3207e0784d9236b76c729c'}
PENDING=0xfffffff0
OUTPUT=134217728
WORK=268435456

def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

def encode(value):
    return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()

def load_module(name,path,raw):
    module=types.ModuleType(name);module.__file__=str(path)
    exec(compile(raw,str(path),'exec'),module.__dict__)
    return module

class Buffer:
    def __init__(self,capacity,guard):
        self.capacity=capacity;self.guard=bytes([guard])*16
        self.mapping=mmap.mmap(-1,capacity+16,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,
                               prot=mmap.PROT_READ|mmap.PROT_WRITE)
        self.address=ctypes.addressof(ctypes.c_char.from_buffer(self.mapping))
        ctypes.memmove(self.address+capacity,self.guard,16)
    def check(self):
        assert ctypes.string_at(self.address+self.capacity,16)==self.guard
    def read(self,at,size):
        assert 0<=at<=self.capacity and 0<=size<=self.capacity-at
        return ctypes.string_at(self.address+at,size)
    def write(self,at,raw):
        assert 0<=at<=self.capacity and len(raw)<=self.capacity-at
        ctypes.memmove(self.address+at,raw,len(raw))
    def word(self,at):
        return struct.unpack('<Q',self.read(at,8))[0]
    def close(self):
        self.check();self.mapping.close()

class Engine:
    def __init__(self,raw,exports):
        self.libc=ctypes.CDLL(None,use_errno=True)
        self.libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long]
        self.libc.mmap.restype=ctypes.c_void_p
        self.libc.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t]
        self.libc.munmap.restype=ctypes.c_int
        descriptor=os.memfd_create('job-record-effect-qualification',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
        try:
            at=0
            while at<len(raw):
                n=os.write(descriptor,raw[at:]);assert n>0;at+=n
            fcntl.fcntl(descriptor,1033,15)
            assert fcntl.fcntl(descriptor,1034)&15==15
            assert os.pread(descriptor,len(raw)+1,0)==raw
            address=self.libc.mmap(None,len(raw),mmap.PROT_READ|mmap.PROT_EXEC,mmap.MAP_PRIVATE,descriptor,0)
            assert address is not None and address!=ctypes.c_void_p(-1).value
            self.address=address;self.size=len(raw)
        finally:os.close(descriptor)
        types_by_name={'create':[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_int64],
                       'step':[ctypes.c_void_p],'child_ack':[ctypes.c_void_p,ctypes.c_uint64],
                       'destroy':[ctypes.c_void_p]}
        for name,args in types_by_name.items():
            setattr(self,name,ctypes.CFUNCTYPE(ctypes.c_int64,*args)(address+exports['process_job_record_effect_'+name]))
    def close(self):
        assert self.libc.munmap(self.address,self.size)==0

class Session:
    def __init__(self,engine,owner,record,descriptor,identity):
        self.engine=engine;self.owner=owner;self.record=record;self.descriptor=descriptor
        self.request=struct.pack('<8s3Q',b'HPJRRQ01',len(identity.encode()),0,0)+identity.encode()
        self.source=ctypes.create_string_buffer(self.request,len(self.request))
        self.output=Buffer(OUTPUT,0xa5);self.work=Buffer(WORK,0x5a);self.child_work=Buffer(WORK,0x6b)
        self.context=engine.create(self.work.address,WORK,descriptor)
        assert self.context>0
        self.native_calls=0;self.effects=[];self.controls=[];self.closed=False
    def call_owner(self):
        result=self.owner._entry(self.source,len(self.request),self.output.address,OUTPUT,self.work.address,WORK)
        self.native_calls+=1
        assert self.source.raw==self.request
        self.output.check();self.work.check();self.child_work.check()
        return result
    def pending_control(self,name,operation,expected):
        before=ctypes.string_at(self.context,4096)
        action=self.work.read(256,96)
        actual=operation()
        assert actual==expected,(name,actual,expected)
        assert ctypes.string_at(self.context,4096)==before and self.work.read(256,96)==action
        self.controls.append({'name':name,'returncode':actual,'context_and_action_unchanged':True})
    def tick(self,*,controls=False):
        result=self.call_owner()
        if result!=PENDING:
            count=result if result<=OUTPUT else 0
            raw=self.output.read(0,count)
            number=self.work.word(48)
            assert self.work.word(56)==0 and ctypes.c_int64.from_address(self.context+32).value==-1
            return result,number,raw
        action=self.work.read(256,96)
        magic,sequence,kind,offset,count,arg,*tail=struct.unpack('<12Q',action)
        assert magic==int.from_bytes(b'HPJRAC01','little') and tail==[0]*6
        if controls and len(self.effects)==0:
            self.private_action_controls()
        actual=self.engine.step(self.context)
        if kind==7:
            assert actual==1
            if controls:
                self.pending_control('step-while-fixed-child-pending',lambda:self.engine.step(self.context),-16)
                self.pending_control('destroy-while-fixed-child-pending',lambda:self.engine.destroy(self.context),-16)
                self.pending_control('child-result-outside-u32',lambda:self.engine.child_ack(self.context,1<<32),-22)
                self.work.write(296,struct.pack('<Q',arg+8))
                self.pending_control('changed-child-request-refused',lambda:self.engine.child_ack(self.context,0),-22)
                self.work.write(296,struct.pack('<Q',arg))
            child_input=self.work.read(offset,count)
            child_guard=b'\x7c'*16
            self.work.write(arg+OUTPUT,child_guard)
            child_result=self.record._entry(self.work.address+offset,count,self.work.address+arg,OUTPUT,
                                           self.child_work.address,WORK)
            self.native_calls+=1
            assert self.work.read(offset,count)==child_input
            assert self.work.read(arg+OUTPUT,16)==child_guard
            self.work.check();self.child_work.check()
            assert self.engine.child_ack(self.context,child_result)==0
        else:
            assert actual==0,(kind,actual)
        if controls:
            self.pending_control('same-action-cannot-execute-twice-'+str(sequence),lambda:self.engine.step(self.context),-22)
        acknowledged=self.work.read(256,96)
        assert acknowledged[:48]==action[:48]
        assert self.work.word(304)==sequence
        self.effects.append({'sequence':sequence,'kind':kind,'action':pin(action),'acknowledged':pin(acknowledged),
            'result':self.work.word(312),'owned_file_live':ctypes.c_int64.from_address(self.context+32).value>=0})
        return None
    def private_action_controls(self):
        assert self.work.word(0)==1
        original=self.work.read(0,4096)
        mutations=[('owner-state',96,0),('owner-pending',80,0),('issued-shadow',128,0),
                   ('action-magic',256,0),('action-sequence',264,2),('action-kind',272,9),
                   ('stat-offset',280,2049),('stat-capacity',288,143),('stat-flags',296,1),
                   ('unearned-ack',304,1),('unearned-result',312,1),('unearned-euid',320,1),
                   ('reserved72',328,1),('reserved80',336,1),('reserved88',344,1),
                   ('retained-id-count',1032,0)]
        for name,offset,value in mutations:
            self.work.write(offset,struct.pack('<Q',value))
            self.pending_control(name,lambda:self.engine.step(self.context),-22)
            self.work.write(0,original)
        self.work.write(512,b'/')
        self.pending_control('path-byte-changed',lambda:self.engine.step(self.context),-22)
        self.work.write(0,original)
        self.work.write(512,b'x' if original[512]!=ord('x') else b'y')
        self.pending_control('different-allowed-name-byte',lambda:self.engine.step(self.context),-22)
        self.work.write(0,original)
    def finish(self,*,controls=False):
        for _ in range(10000):
            terminal=self.tick(controls=controls)
            if terminal is not None:return terminal
        raise AssertionError('owner did not terminate within the fixture action bound')
    def close(self):
        if self.closed:return
        before=os.fstat(self.descriptor)
        assert self.engine.destroy(self.context)==0
        assert os.fstat(self.descriptor)==before
        self.output.close();self.work.close();self.child_work.close();self.closed=True

def main(args):
    root=args.runtime.resolve(strict=True);out=args.output.absolute()
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    report={'schema':'hepta.runtime.job-record-effect-engine.qualification.v1','passed':False,
        'scope':'new borrowed-directory capability engine with complete unchanged HIA read owner and record decoder',
        'baseline344_job':'1a242f9e0fc-e37d-b5bb','baseline344_state':'launch_unknown_hold',
        'baseline344_rerun':False,'baseline344_qualified':False,'whole_public_routes_qualified':False,
        'registry_custody_qualified':False,'directory_authority_supplied_by_qualification':True,
        'new_cold_started':False,'native_capture_closed_before_reference':False,
        'native_results':[],'comparisons':[],'controls':[]}
    save=lambda:(out/'RESULT.json').write_bytes(encode(report))
    save();frozen={};start=time.monotonic_ns();engine=None;owner=None;record=None
    def capture(path,expected=None):
        path=path.resolve(strict=True);raw=path.read_bytes()
        if path in frozen:assert frozen[path]==raw
        if expected is not None:assert pin(raw)==expected,(str(path),pin(raw),expected)
        frozen[path]=raw;return raw
    try:
        here=Path(__file__).resolve().parent
        capture(Path(__file__))
        legacy_path=root/'authoring/public_process_durable_v1/qualify_job_record_reader.py'
        helper=load_module('original_reader_observation_helpers_only',legacy_path,capture(legacy_path,ORIGINAL_QUALIFIER))
        code=json.loads(capture(here/'job_record_effect_engine_code.json'))
        capture(here/'job_record_effect_engine.S',code['source'])
        flat=bytes.fromhex(code['flat_hex']);assert pin(flat)==code['flat']
        assembly=json.loads(capture(args.engine_build/'BUILD.json'))
        assert assembly['assembly_complete'] and not assembly['native_owner_effects_qualified']
        assert pin(capture(args.engine_build/'engine.bin'))==code['flat']==assembly['flat']
        assert pin(capture(args.engine_build/'engine.packet'))==code['packet']==assembly['packet']
        assert capture(args.engine_build/'job_record_effect_engine_code.json')==capture(here/'job_record_effect_engine_code.json')
        loader_path=root/'scripts/hia_native_loader.py'
        loader=load_module('pinned_legacy_reader_loader',loader_path,capture(loader_path,
            {'bytes':12849,'sha256':'367d600d808eaf95fe4e76d8d999b29ba46f1a3969e79fe20b70e23f79a48e96'}))
        manifest_paths=[args.modules/'process-job-record-reader-v1/manifest.json',
                        args.modules/'process-record-for-reader-v1/manifest.json']
        modules=[]
        for path,digest in zip(manifest_paths,[OWNER_MANIFEST,RECORD_MANIFEST],strict=True):
            metadata=json.loads(capture(path,{'bytes':784,'sha256':digest}))
            assert metadata['qualification']=='development_fixed_point'
            assert metadata['compiler_commit']=='d3e2c90173cf733e42b299d0c4274df4b593a12f'
            assert metadata['compiler_sha256']=='bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
            assert [metadata[k] for k in ('input_capacity','output_capacity','workspace_capacity')]==[OUTPUT,OUTPUT,WORK]
            for field in ('source','image'):
                raw=capture(path.parent/metadata[field]);assert pin(raw)['sha256']==metadata[field+'_sha256']
            modules.append(loader.NativeModule(path,manifest_sha256=digest))
        owner,record=modules
        reference=args.reference.resolve(strict=True);refdir=reference.parents[2]
        reference_build=json.loads(capture(refdir/'BUILD.json',REF_BUILD))
        assert reference_build['all_reference_dependencies_match_original_lock']
        capture(reference,reference_build['binary'])
        for name,expected in reference_build['complete_unmodified_fragments'].items():
            capture(refdir/(name+'.original.rs'),expected)
        capture(refdir/'src/main.rs',reference_build['reference_source'])
        capture(refdir/'Cargo.lock',reference_build['cargo_lock'])
        original=capture(args.original_cases,ORIGINAL_CASES)
        rows=[json.loads(x) for x in original.splitlines()];assert len(rows)==321
        base=json.loads(bytes.fromhex(next(x for x in rows if x['name']=='full')['raw_hex']))
        base['id']='owned-context'
        raw=json.dumps(base,separators=(',',':'),ensure_ascii=False).encode()
        cases=[{'name':'borrowed-root-full','identity':base['id'],'raw':raw},
               {'name':'borrowed-root-rename-does-not-retarget','identity':base['id'],'raw':raw,'rename_root':True}]
        for kind in ('missing','directory','symlink','dangling','hardlink'):
            cases.append({'name':'borrowed-root-'+kind,'identity':base['id'],'raw':raw,'kind':kind})
        for mode in (0o400,0o444):
            cases.append({'name':f'original-readable-mode-{mode:o}','identity':base['id'],'raw':raw,'mode':mode})
        for name,changes in [('pending-record-remains-readable',{'launch_state':'pending'}),
                             ('unknown-record-remains-readable',{'launch_state':'unknown','launch_error':'publication uncertain'}),
                             ('wide-u128-timestamp',{'created_unix_ms':(1<<128)-1}),
                             ('unicode-fields',{'host':'桌面','args':['α','line\nfeed',''],'env_keys':['A','EMPTY']})]:
            cases.append({'name':name,'identity':base['id'],'raw':json.dumps({**base,**changes},separators=(',',':'),ensure_ascii=False).encode()})
        cases.extend([{'name':'malformed-json','identity':base['id'],'raw':b'{'},
                      {'name':'different-record-identity','identity':'different','raw':raw},
                      {'name':'negative-u128-refused','identity':base['id'],'raw':json.dumps({**base,'created_unix_ms':-1}).encode()}])
        for identity in ('.','..','@._-','x'*128):
            cases.append({'name':'retained-name-'+str(len(cases)),'identity':identity,
                          'raw':json.dumps({**base,'id':identity},separators=(',',':')).encode()})
        for count in (4194304,4194305):
            prefix=raw[:-1]+b',"unknown_padding":"'
            sized=prefix+b'x'*(count-len(prefix)-2)+b'"}'
            assert len(sized)==count
            cases.append({'name':'unchanged-four-mib-limit-'+str(count),'identity':base['id'],'raw':sized})
        report['cases']=len(cases);report['engine']=code['flat'];report['native_hia_images']=[m.metadata['image_sha256'] for m in modules]
        engine=Engine(flat,code['exports']);captures=[]
        (out/'native').mkdir(mode=0o700);(out/'reference').mkdir(mode=0o700)
        for index,case in enumerate(cases):
            folder=out/'native'/f'{index:03d}';folder.mkdir(mode=0o700)
            directory=folder/'records';keep=helper.prepare(directory,case)
            descriptor=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW)
            replacement_before=None
            if case.get('rename_root'):
                held=folder/'held-records';directory.rename(held)
                replacement={**case,'raw':json.dumps({**base,'host':'unrelated-replacement'}).encode()}
                helper.prepare(directory,replacement);replacement_before=helper.snapshot(directory)
                directory=held
            before=helper.snapshot(directory)
            session=Session(engine,owner,record,descriptor,case['identity'])
            try:
                if index==0:
                    for name,address,capacity,fd in [('null-work',0,WORK,descriptor),
                        ('short-work',session.work.address,142606335,descriptor),
                        ('large-work',session.work.address,WORK+1,descriptor),
                        ('negative-descriptor',session.work.address,WORK,-1),
                        ('wide-descriptor',session.work.address,WORK,1<<31),
                        ('address-wrap',0xfffffffffffff000,WORK,descriptor)]:
                        actual=engine.create(address,capacity,fd);assert actual==-22,(name,actual)
                        report['controls'].append({'name':name,'returncode':actual,'refused_before_allocation':True})
                code_result,number,arena=session.finish(controls=index==0)
                normalized=helper.normalize_native(struct.pack('<3Q',code_result,number,len(arena))+arena)
                capture_raw=struct.pack('<3Q',code_result,number,len(arena))+arena
                (folder/'capture.bin').write_bytes(capture_raw)
                trace={'effects':session.effects,'native_hia_calls':session.native_calls,'controls':session.controls}
                (folder/'effects.json').write_bytes(encode(trace))
                assert before==helper.snapshot(directory)
                if replacement_before is not None:assert replacement_before==helper.snapshot(folder/'records')
                session.close()
                assert stat.S_ISDIR(os.fstat(descriptor).st_mode)
                row={'name':case['name'],'input':pin(case['raw']),'capture':pin(capture_raw),
                    'trace':pin(encode(trace)),'accepted':normalized['ok'],'result':code_result,'errno':number,
                    'borrowed_directory_remains_open':True,'fixture_unchanged':True,
                    'native_hia_calls':session.native_calls,'effect_kinds':[x['kind'] for x in session.effects]}
                captures.append(normalized);report['native_results'].append(row)
                report['controls']+=session.controls
            finally:
                if not session.closed:
                    # A real failure retains evidence; process exit owns final cleanup.
                    report['incomplete_session']=index
                os.close(descriptor)
                for item in keep:item.close()
            save()
        for index,row in enumerate(report['native_results']):
            assert pin((out/'native'/f'{index:03d}'/'capture.bin').read_bytes())==row['capture']
            assert pin((out/'native'/f'{index:03d}'/'effects.json').read_bytes())==row['trace']
        report['native_capture_closed_before_reference']=True;save()
        for index,(case,actual) in enumerate(zip(cases,captures,strict=True)):
            folder=out/'reference'/f'{index:03d}';folder.mkdir(mode=0o700)
            directory=folder/'records';keep=helper.prepare(directory,case)
            before=helper.snapshot(directory)
            raw_result,execution=helper.run([str(reference),str(directory),case['identity']],folder)
            expected=json.loads(raw_result)
            assert before==helper.snapshot(directory)
            equal=actual['ok']==expected['ok']
            if equal and actual['ok']:
                equal=actual['value']==json.loads(bytes.fromhex(expected['compact_hex']))
            if not equal:(folder/'difference.json').write_bytes(encode({'native':actual,'reference':expected}))
            report['comparisons'].append({'name':case['name'],'equal':equal,'accepted':actual['ok'],
                'execution':execution,'reference_error':expected.get('error'),'reference_errno':expected.get('errno')})
            for item in keep:item.close()
            assert equal,case['name']
        for path,data in frozen.items():assert path.read_bytes()==data,('input changed',str(path))
        report.update(passed=True,comparisons_equal=len(cases),actual_reference_calls=len(cases),
            actual_native_hia_calls=sum(x['native_hia_calls'] for x in report['native_results']),
            accepted=sum(x['ok'] for x in captures),boundary_controls=len(report['controls']),
            all_original_sources_and_images_terminal_stable=True,
            inputs={str(p):pin(b) for p,b in frozen.items()})
    except BaseException:
        report['failure']=traceback.format_exc();raise
    finally:
        if engine is not None:engine.close()
        if owner is not None:owner.close()
        if record is not None:record.close()
        report['elapsed_ns']=time.monotonic_ns()-start;save()
    print(json.dumps({k:report[k] for k in ('passed','cases','comparisons_equal','actual_reference_calls',
        'actual_native_hia_calls','boundary_controls','baseline344_state','whole_public_routes_qualified')},sort_keys=True))

if __name__=='__main__':
    sys.dont_write_bytecode=True
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','engine-build','modules','reference','original-cases','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    main(parser.parse_args())
