#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Fresh native stdio metadata annotation and complete original Value comparison.

The independent comparison applies the frozen Rust owner's visible stdio field
transformation to a Value normalized by the complete original HIA canonicalizer.
It is not an execution of the original Rust crate, a root route qualification,
or a replacement for complete cold / installed admission.
"""
from __future__ import annotations
import argparse
import ast
import ctypes
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
import traceback
import types

HERE='authoring/public_request_audit_v1/'
COMPILER='6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'
COMPILER_SOURCE='0970f0d5fecf96f0e8fd206ff269202705760fcd8a484cde2776527b19435df2'
OBSERVER='830b80e8b1acf852cb7cb103abe453cfdd800b34d6f992e5396769cb6c7f8e30'
LOADER='authoring/public_process_wait_v1/diagnose_native.py'
LOADER_PIN={'bytes':28217,'sha256':'c9fdb41614b566f3b99fd832da61ec28c9e87fdb5673223ee9921a7fed14b56f'}
OLD_COMPILER='cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03'
NOT_OBJECT=4294967279
WIRE_OVERFLOW=4294967278
FIRST_ERROR=4294967000

def need(value,reason):
    if not value:raise ValueError(reason)

def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

def encoded(value):
    return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()

def load_module(path,raw):
    value=types.ModuleType('stdio_scope_'+path.stem)
    value.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True),value.__dict__)
    return value

def envelope(text):
    return {'content':[{'type':'text','text':text}],'isError':False,'resultType':'complete'}

def wire_size(text):
    return len(json.dumps(envelope(text),ensure_ascii=False,separators=(',',':')).encode())

def stdio_transform(value):
    value=dict(value)
    value['ownership_scope']='native_mcp_session_only'
    value['authenticated_chatgpt_caller_isolation']=False
    value['credential_metadata_resume']=False
    value['session_scope']='native_mcp_session_only'
    value['cross_session_resume']=False
    if isinstance(value.get('retention'),dict) and 'per_session' in value['retention']:
        retained=dict(value['retention'])
        retained['per_owner']=retained.pop('per_session')
        value['retention']=retained
    return value

def source_cases():
    cases=[
      ('empty',b'{}'),('original-flags',b'{"ownership_scope":"forged","session_scope":"forged","cross_session_resume":true,"credential_metadata_resume":true,"authenticated_chatgpt_caller_isolation":true}'),
      ('last-root-wins',b'{"ownership_scope":false,"ownership_scope":{"forged":true},"retention":{"per_session":1},"retention":{"per_session":128,"per_owner":22}}'),
      ('empty-key',b'{"":false,"retention":{"":1,"per_owner":22,"per_session":128}}'),
      ('retention-null',b'{"retention":null}'),
      ('retention-array',b'{"retention":[{"per_session":128}]}'),
      ('retention-nested-value',b'{"retention":{"per_session":{"a":[null,false,true,"value"]},"per_owner":"overwritten","global":512}}'),
      ('retention-nested-name',b'{"x":{"retention":{"per_session":8}},"retention":{"z":3,"per_owner":16}}'),
      ('retention-duplicate-keys',b'{"retention":{"per_session":1,"per_owner":2,"per_session":3,"per_owner":4}}'),
      ('retention-null-moves',b'{"retention":{"per_owner":1,"per_session":null}}'),
      ('retention-false-moves',b'{"retention":{"per_owner":true,"per_session":false}}'),
      ('retention-zero-moves',b'{"retention":{"per_owner":true,"per_session":0}}'),
      ('escaped-key-collisions',rb'{"reten\u0074ion":{"per_\u0073ession":2,"per_session":3},"session_\u0073cope":null}'),
      ('unicode',json.dumps({'\U0001f600':'值\u0000\n\\"','retention':{'per_session':['\u2028','\u2029']},'é':{'key':'\u007f'}},ensure_ascii=False).encode()),
      ('finite-numbers',b'{"numbers":[-0,-0.0,1e-5,1e-6,1e15,1e16,1e30,0.5e-300,5e-324,1e-1000,18446744073709551615,18446744073709551616,-9223372036854775809]}'),
      ('float-last-wins',b'{"x":1e16,"x":-0.0,"retention":{"per_session":1e-6}}'),
      ('deep-array',b'{"x":'+b'['*60+b'0'+b']'*60+b'}'),
    ]
    return cases

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','compiler','observer','generation-directory','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
         'isolated Python -I -B without optimization required')
    for name in ('runtime','hepta','compiler','observer','generation_directory'):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute()
    args.output.mkdir(parents=True,exist_ok=False)
    (args.output/'calls').mkdir()
    captures={}
    def read(path):
        path=Path(path).absolute()
        before=path.lstat()
        need(path.resolve(strict=True)==path and path.is_file() and before.st_nlink==1,
             'canonical single-link source required: '+str(path))
        raw=path.read_bytes()
        after=path.lstat()
        need(all(getattr(before,k)==getattr(after,k) for k in
                 ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')),
             'source changed: '+str(path))
        need(path not in captures or captures[path]==raw,'captured source changed')
        captures[path]=raw
        return raw
    started=time.monotonic_ns()
    report={'schema':'hepta.runtime.public-request-audit-stdio-scope-native.v1','status':'RUNNING',
      'cases':[],'controls':[],'native_calls':[],'original_rust_differential_executed':False,
      'root_audit_lifecycle_integrated':False,'scope_annotation_integrated':False,
      'public_route_registered':False,'public_route_qualified':False,
      'complete_cold_qualified':False,'installed_qualified':False,
      'historical_live_report_used_as_frozen_input_only':True,
      'live_daemon_executed_by_this_gate':False}
    images={}
    def save():
        (args.output/'REPORT.json').write_bytes(encoded(report))
    try:
        read(Path(__file__))
        compiler,observer=read(args.compiler),read(args.observer)
        need(pin(compiler)=={'bytes':646696,'sha256':COMPILER} and pin(observer)=={'bytes':1107,'sha256':OBSERVER},
             'development compiler or observer differs')
        generations=[]
        for label in ('B1','B2','B3'):
            directory=args.generation_directory
            receipt_path=directory/(label+'.receipt.json')
            receipt=json.loads(read(receipt_path))
            produced=read(directory/(label+'.image.bin'))
            source=read(directory/(label+'.input.bin'))
            output=read(directory/(label+'.output.bin'))
            need(pin(source)=={'bytes':475486,'sha256':COMPILER_SOURCE}
                 and produced==compiler and receipt['status']=='returned'
                 and receipt['abi_status']==0 and receipt['source_unchanged'] is True
                 and receipt['forbidden_compiler_modules_loaded']==[]
                 and receipt['input_sha256']==COMPILER_SOURCE
                 and receipt['produced_sha256']==COMPILER
                 and receipt['core_u32']==receipt['produced_bytes']==len(compiler)
                 and len(output)==1<<20 and output[:len(compiler)]==compiler
                 and hashlib.sha256(output).hexdigest()==receipt['output_sha256']
                 and receipt['limits']['output_capacity']==receipt['limits']['workspace_bytes']==1<<20,
                 'original actual generation bytes or guards differ: '+label)
            if label!='B1':
                need(receipt['artifact_sha256']==COMPILER,'generation predecessor differs')
            generations.append({'label':label,'receipt':receipt,'receipt_pin':pin(read(receipt_path)),
                                'source':pin(source),'image':pin(produced),'output':pin(output)})
        report['compiler']={'source':{'bytes':475486,'sha256':COMPILER_SOURCE},
                            'image':pin(compiler),'generations':generations,
                            'three_generations_byte_identical':True,
                            'qualification_transferred':False}
        author_path=args.runtime/HERE/'author_scope.py'
        author=load_module(author_path,read(author_path))
        outputs=author.derive(args.runtime,args.hepta)
        for name,raw in outputs.items():
            need(read(args.runtime/HERE/'scope-generated'/name)==raw,'whole scope author replay differs')
        historical_path=args.runtime/HERE/'DEVELOPMENT_LIVE_NATIVE_REPORT.json'
        historical_raw=read(historical_path)
        need(pin(historical_raw)=={'bytes':324595,'sha256':'9b7f0200a4592ace3e5a06471a2b21d9ebc0d91b5903ef2f4518fcc85c99f931'},
             'frozen complete live query fixture differs')
        historical=json.loads(historical_raw)
        need(historical['status']=='PASS' and historical['live_query_count']==36,
             'frozen live fixture record differs')
        original=read(args.runtime/LOADER)
        need(pin(original)==LOADER_PIN,'complete original native observer loader differs')
        old=("COMPILER_SHA = '"+OLD_COMPILER+"'").encode()
        new=("COMPILER_SHA = '"+COMPILER+"'").encode()
        need(original.count(old)==1,'one current compiler selection required')
        derived=original.replace(old,new,1)
        guards=lambda raw:[ast.dump(n,include_attributes=False) for n in ast.walk(ast.parse(raw))
                            if isinstance(n,(ast.Assert,ast.Raise))]
        need(derived.replace(new,old,1)==original and guards(derived)==guards(original),
             'whole loader inverse or original guards differ')
        loader_path=args.output/'current_development_loader.py'
        loader_path.write_bytes(derived)
        loader=load_module(loader_path,read(loader_path))
        report['loader']={'original':LOADER_PIN,'derived':pin(derived),
                          'whole_inverse_exact':True,'all_original_guards_retained':True,
                          'production_loader_modified':False}
        sys.path.insert(0,str(args.hepta))
        from tools.qualify_hia_selfhost import compile_stage
        rows={}
        for role,name in [('scope','public_request_audit_stdio_scope_v1.hepta'),
                          ('reference','bounded_original_canonical_reference.hepta')]:
            folder=args.output/role
            folder.mkdir()
            path=args.runtime/HERE/'scope-generated'/name
            raw=read(path)
            image,receipt=compile_stage(folder,'native',args.compiler,raw,flat_observer=observer)
            rows[role]={'source':str(path),'source_sha256':pin(raw)['sha256'],
                        'image':str(image),'image_sha256':receipt['produced_sha256'],
                        'compile_receipt':str(folder/'native.receipt.json')}
        (args.output/'IMAGES.json').write_bytes(encoded(rows))
        inputs=loader.Inputs()
        images={role:loader.Image(row,inputs) for role,row in rows.items()}
        report['images']=rows
        def call(role,raw,label,*,outcap=None,workcap=None,fill=0xa5):
            capacity=outcap if outcap is not None else (524288 if role=='scope' else 8388608)
            workspace=workcap if workcap is not None else (2097152 if role=='scope' else 10240064)
            out,work=loader.Buffer(capacity),loader.Buffer(workspace)
            try:
                ctypes.memset(out.address,0xa5,out.size)
                ctypes.memset(work.address,fill,work.size)
                code=images[role].call(raw,out,work)
                need(code>=FIRST_ERROR or code<=out.size,'component result extent exceeds output')
                result=b'' if code>=FIRST_ERROR else out.read(code)
                full=out.read()
                key=f'{len(report["native_calls"]):04d}-{role}-{label}'
                (args.output/'calls'/(key+'.input.bin')).write_bytes(raw)
                (args.output/'calls'/(key+'.result.bin')).write_bytes(result)
                row={'case':label,'role':role,'return_word':code,'input':pin(raw),'result':pin(result),
                     'output_scratch':pin(full),'output_capacity':capacity,'workspace_bytes':workspace,
                     'workspace_initial_fill':fill,'source_unchanged':True}
                if outcap is not None or workcap is not None:
                    row['output_unchanged']=full==b'\xa5'*out.size
                report['native_calls'].append(row)
                return code,result,row
            finally:
                out.close();work.close()
        def compare(label,raw,*,fill=0xa5):
            ref_code,normal,_=call('reference',raw,label+'-value')
            need(ref_code<FIRST_ERROR,'comparison input must be a valid original Value: '+label)
            value=json.loads(normal)
            need(isinstance(value,dict),'comparison input must be an object')
            transformed=stdio_transform(value)
            unnormalized=json.dumps(transformed,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
            expected_code,expected,_=call('reference',unnormalized,label+'-expected')
            need(expected_code<FIRST_ERROR,'independent transformed Value refused: '+label)
            expected_wire=wire_size(expected.decode())
            code,actual,_=call('scope',raw,label,fill=fill)
            if expected_wire<=65536:
                need(code==len(expected) and actual==expected,'entire annotation differs: '+label)
                need(json.loads(actual)==transformed,'annotation value differs: '+label)
            else:
                need(code==WIRE_OVERFLOW,'complete MCP wire bound differs: '+label)
            report['cases'].append({'label':label,'input':pin(raw),'expected_body':pin(expected),
              'expected_complete_wire_bytes':expected_wire,'actual_return':code,
              'full_annotation_byte_equal':expected_wire<=65536,'wire_overflow_refused':expected_wire>65536})
            save()
        for label,raw in source_cases():
            compare(label,raw)
        fixture_count=0
        for row in historical['cases']:
            response=row['response']
            if response['status']==0:
                compare('frozen-live-'+row['label'],response['text'].encode())
                fixture_count+=1
        report['frozen_live_successes_reexecuted']=fixture_count
        # Full escaped MCP wire size, including resultType, decides the boundary.
        empty=json.dumps(stdio_transform({'pad':''}),ensure_ascii=False,separators=(',',':')).encode()
        rc,normalized,_=call('reference',empty,'wire-boundary-overhead')
        need(rc<FIRST_ERROR,'wire boundary reference failed')
        remaining=65536-wire_size(normalized.decode())
        for delta in (-1,0,1):
            compare('wire-ascii-'+str(delta),json.dumps({'pad':'a'*(remaining+delta)},separators=(',',':')).encode())
        for size in (remaining//4-1,remaining//4,remaining//4+1):
            compare('wire-quotes-'+str(size),json.dumps({'pad':'"'*size},separators=(',',':')).encode())
        compare('input-maximum-whitespace',b'{}'+b' '*(65536-2))
        compare('dense-values',b'{"values":['+b'0,'*10000+b'0]}')
        compare('large-overwritten-value',b'{"pad":"'+b'x'*60000+b'","pad":null}')
        compare('workspace-zero-control',b'{"retention":{"per_owner":false,"per_session":null}}',fill=0)
        bad=[
            ('array',b'[]',NOT_OBJECT),('null',b'null',NOT_OBJECT),('boolean',b'false',NOT_OBJECT),
            ('scalar',b'0',NOT_OBJECT),('string',b'"value"',NOT_OBJECT),
            ('malformed',b'{"x":}',None),('invalid-utf8',b'{"x":"\xff"}',None),
            ('nonfinite',b'{"x":1e400}',4294967280),
            ('overwritten-nonfinite',b'{"x":1e400,"x":0}',4294967280),
            ('depth-overflow',b'{"x":'+b'['*130+b'0'+b']'*130+b'}',None),
            ('input-overflow',b'{}'+b' '*(65537-2),0xffffffff),
        ]
        for label,raw,expected in bad:
            code,_,_=call('scope',raw,label)
            need(code>=FIRST_ERROR and (expected is None or code==expected),'original refusal differs: '+label)
            if label not in ('input-overflow','array','null','boolean','scalar','string'):
                ref_code,_,_=call('reference',raw,label+'-reference')
                need(code==ref_code,'original Value error changed: '+label)
            report['controls'].append({'label':label,'return_word':code,'passed':True})
        for name,outcap,workcap in [('short-output',524287,2097152),
                                   ('large-output',524289,2097152),
                                   ('short-workspace',524288,2097151),
                                   ('large-workspace',524288,2097153),
                                   ('zero-output',0,2097152),('zero-workspace',524288,0)]:
            code,_,row=call('scope',b'{}',name,outcap=outcap,workcap=workcap)
            need(code==0xfffffffe and row['output_unchanged'],'capacity refusal wrote output: '+name)
            report['controls'].append({'label':name,'return_word':code,'passed':True,'output_unchanged':True})
        for module in tuple(sys.modules.values()):
            file=getattr(module,'__file__',None)
            if file:
                path=Path(file).resolve()
                if path.is_relative_to(args.hepta) and path.suffix=='.py':
                    read(path)
        inputs.recheck()
        for path,raw in tuple(captures.items()):
            need(read(path)==raw,'terminal capture differs')
        report.update(status='PASS',native_call_count=len(report['native_calls']),
          case_count=len(report['cases']),boundary_control_count=len(report['controls']),
          elapsed_ns=time.monotonic_ns()-started,
          source_inputs={str(p):pin(r) for p,r in captures.items()})
        save()
        print(json.dumps({k:report[k] for k in ('status','native_call_count','case_count','boundary_control_count','frozen_live_successes_reexecuted','complete_cold_qualified')},sort_keys=True),flush=True)
    except BaseException as error:
        report.update(status='FAILED',error=repr(error),traceback=traceback.format_exc(),
                      elapsed_ns=time.monotonic_ns()-started)
        save()
        raise
    finally:
        for image in images.values():image.close()

if __name__=='__main__':
    main()
