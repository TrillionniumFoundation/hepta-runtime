# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay every original ELF call through actual native HIA streaming JSON.

This is a qualification observer. It frames child bytes and acknowledgements;
all parsing, budgets, decoding, hashes and JSON decisions execute in HIA.
A missing native child remains explicitly pending in the full case ledger.
The original direct ruzstd dependency gate and public lifecycle are separate.
"""
from pathlib import Path
from contextlib import ExitStack
import argparse,collections,ctypes,gzip,hashlib,json,os,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'scripts'))
from hia_native_loader import NativeModule
sys.path.insert(0,str(Path(__file__).resolve().parent))
import qualify_rea_elf_parser as baseline
SHA=lambda b:hashlib.sha256(b).hexdigest()

class PendingNativeChild(Exception):
    pass

def snapshot(folder,label,raw):
    name=label+'.bin.gz'
    compressed=gzip.compress(raw,compresslevel=1,mtime=0)
    (folder/name).write_bytes(compressed)
    return {'file':name,'logical_bytes':len(raw),'logical_sha256':SHA(raw),
            'compressed_bytes':len(compressed),'compressed_sha256':SHA(compressed)}

def execute(modules,wire,folder,original):
    trace=[];states={};workspace_bytes=1<<20;output_bytes=1<<20
    with modules['parser'].session(output_capacity=128,workspace_capacity=workspace_bytes)as session:
        try:
            while True:
                result=session.invoke(wire)
                trace.append({'module':'parser','output_hex':result.hex()})
                assert len(result)==128
                if result[:8]==b'HREELFR1':break
                assert result[:8]==b'HREELFP1'
                words=struct.unpack('<16Q',result)
                _,sequence,op,at,n,arg,limit,dest,capacity,diagnostic,diagnostic_capacity,*reserved=words
                assert not any(reserved)and at<=len(wire)and n<=len(wire)-at
                assert dest<=workspace_bytes and capacity<=workspace_bytes-dest
                assert(diagnostic,diagnostic_capacity)==(2048,512)
                status=0;failure=b'';child_result=b''
                if op==1:
                    assert(arg,limit,dest,capacity)==(0,32,512,32)
                    child_result=baseline.native_hash(modules['codec'],wire[at:at+n],trace)
                    assert len(child_result)==32
                else:
                    assert op==2 and arg in(1,2)and limit==capacity and limit>=1
                    if arg==2 and 'zstd' not in modules:
                        raise PendingNativeChild('native Zstandard child is not yet implemented')
                    child_wire=b'HREDECO1'+struct.pack('<5Q',arg,limit,n,0,0)+wire[at:at+n]
                    child_folder=folder/('child-'+str(sequence));child_folder.mkdir(mode=0o700)
                    (child_folder/'input.bin').write_bytes(child_wire)
                    decoder_name='zlib'if arg==1 else'zstd'
                    decoder_workspace=200704 if arg==1 else(8<<20)
                    with modules[decoder_name].session(output_capacity=32+max(limit,128),workspace_capacity=decoder_workspace)as child:
                        try:reply=child.invoke(child_wire)
                        finally:states[decoder_name+'-'+str(sequence)]=snapshot(folder,decoder_name+'-'+str(sequence)+'-workspace',bytes(child._workspace.raw[:decoder_workspace]))
                    (child_folder/'output.bin').write_bytes(reply)
                    assert len(reply)>=32 and reply[:8]==b'HREDECR1'
                    status,actual,error=struct.unpack_from('<3Q',reply,8)
                    assert actual==len(reply)-32 and status in(0,1)
                    if status==0:
                        assert error==0 and actual<=capacity
                        child_result=reply[32:]
                    else:
                        assert error!=0 and 1<=actual<=512 and all(32<=v<=126 for v in reply[32:])
                        failure=reply[32:]
                    trace.append({'module':decoder_name,'input_bytes':len(child_wire),'input_sha256':SHA(child_wire),
                        'output_bytes':len(reply),'output_sha256':SHA(reply),'status':status,'error_code':error})
                if child_result:ctypes.memmove(ctypes.addressof(session._workspace)+dest,child_result,len(child_result))
                if failure:ctypes.memmove(ctypes.addressof(session._workspace)+diagnostic,failure,len(failure))
                ack=b'HREELFA1'+struct.pack('<8Q',sequence,op,status,len(child_result),len(failure),0,0,0)
                ctypes.memmove(ctypes.addressof(session._workspace)+1024,ack,len(ack))
                trace.append({'module':'mechanical-ack','hex':ack.hex()})
                assert len(trace)<10000
            states['parser']=snapshot(folder,'parser-workspace',bytes(session._workspace.raw[:workspace_bytes]))
            arena=struct.unpack_from('<Q',session._workspace.raw,304)[0]
            immutable=lambda:bytes(session._workspace.raw[:600])+bytes(session._workspace.raw[816:3072])+bytes(session._workspace.raw[3112:arena])
            frozen_ir=immutable();stream_rows=[]
            def deliver(label,mode,capacity=65568,limit=3288334336):
                ctypes.memset(ctypes.addressof(session._workspace)+640,0,8)
                ctypes.memmove(ctypes.addressof(session._workspace)+752,struct.pack('<2Q',mode,limit),16)
                output=ctypes.create_string_buffer(capacity+16);parts=[];frames=[];t=time.monotonic()
                try:
                    while True:
                        result=modules['renderer']._invoke_buffers(wire,output,session._workspace,capacity,workspace_bytes)
                        assert len(result)>=32 and result[:8]==b'HRESTRR1'
                        done,n,total=struct.unpack_from('<3Q',result,8)
                        assert done in(0,1)and n==len(result)-32 and total==sum(map(len,parts))+n
                        assert n or done
                        frames.append(struct.pack('<Q',len(result))+result);parts.append(result[32:])
                        trace.append({'module':'stream','label':label,'chunk':len(parts),'status':done,'payload_bytes':n,'total':total,'response_sha256':SHA(result)})
                        assert immutable()==frozen_ir,'streamer changed immutable parser records'
                        if done:break
                    encoded=b''.join(parts)
                    stream_rows.append({'label':label,'mode':mode,'capacity':capacity,'limit':limit,'chunks':len(parts),'bytes':len(encoded),'sha256':SHA(encoded),'seconds':time.monotonic()-t,'status':'EXACT'})
                    return encoded
                except BaseException as e:
                    (folder/(label+'-rejected-output-buffer.bin')).write_bytes(output.raw)
                    stream_rows.append({'label':label,'mode':mode,'capacity':capacity,'limit':limit,'chunks':len(parts),'delivered_bytes':sum(map(len,parts)),'error':repr(e),'rejection_code':getattr(e,'code',None),'seconds':time.monotonic()-t,'status':'REJECTED'})
                    raise
                finally:
                    (folder/(label+'-complete-response-frames.bin')).write_bytes(b''.join(frames))
                    states[label]=snapshot(folder,label+'-workspace',bytes(session._workspace.raw[:workspace_bytes]))
                    (folder/'stream-controls.json').write_text(json.dumps(stream_rows,sort_keys=True,indent=2)+'\n')
            encoded=deliver('private',0)
            if struct.unpack_from('<Q',wire,8)[0]==1:
                source=json.loads(original)
                expected={'report':source['ok']}if 'ok'in source else{'failure':dict(source['error'],message=source['display'])}
                actual=deliver('worker',1);(folder/'worker.json').write_bytes(actual)
                assert actual.endswith(b'\n')and json.loads(actual)==expected
                (folder/'worker-original-expected.json').write_text(json.dumps(expected,sort_keys=True)+'\n')
            if folder.name.startswith('control-'):
                for capacity in(38,39,64,256,4096):
                    assert deliver('small-'+str(capacity),0,capacity)==encoded
                assert deliver('exact-reply-bound',0,65568,len(encoded))==encoded
                try:deliver('one-byte-under-reply-bound',0,65568,len(encoded)-1)
                except Exception as e:assert getattr(e,'code',None)==4294967293
                else:raise AssertionError('stream reply bound accepted an over-limit result')
                for label,mode,limit,capacity,expected in[
                    ('small-output',0,3288334336,37,4294967294),
                    ('invalid-envelope',2,3288334336,64,4294967295),
                    ('zero-limit',0,0,64,4294967295),
                    ('over-public-limit',0,3288334337,64,4294967295)]:
                    ctypes.memset(ctypes.addressof(session._workspace)+640,0,8)
                    ctypes.memmove(ctypes.addressof(session._workspace)+752,struct.pack('<2Q',mode,limit),16)
                    before=bytes(session._workspace.raw[:workspace_bytes]);output=ctypes.create_string_buffer(capacity+16)
                    code,raw,state=modules['renderer']._invoke_buffers(wire,output,session._workspace,capacity,workspace_bytes,raw=True)
                    (folder/(label+'-output-buffer.bin')).write_bytes(raw);states[label]=snapshot(folder,label+'-workspace',state)
                    assert code==expected and state==before
                    stream_rows.append({'label':label,'status':'EXPECTED_REJECTION','code':code})
                (folder/'stream-controls.json').write_text(json.dumps(stream_rows,sort_keys=True,indent=2)+'\n')
            return encoded,len(trace)
        finally:
            states['final']=snapshot(folder,'final-workspace',bytes(session._workspace.raw[:workspace_bytes]))
            (folder/'trace.json').write_text(json.dumps(trace,sort_keys=True,indent=2)+'\n')
            (folder/'workspace-identities.json').write_text(json.dumps({'buffers':states,
                'scope':'Every complete owned parser, renderer and invoked decoder workspace; lossless gzip.'},sort_keys=True,indent=2)+'\n')

def module_identity(path):
    path=path.resolve(strict=True);raw=path.read_bytes();meta=json.loads(raw)
    source=(path.parent/meta['source']).read_bytes();image=(path.parent/meta['image']).read_bytes()
    assert SHA(source)==meta['source_sha256']and SHA(image)==meta['image_sha256']
    return {'manifest':str(path),'manifest_sha256':SHA(raw),'source_sha256':SHA(source),
        'image_sha256':SHA(image),'compiler_sha256':meta['compiler_sha256']}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for key in('parser','renderer','codec','zlib','zstd','corpus','oracle','output'):ap.add_argument('--'+key,type=Path,required=True)
    ap.add_argument('--case-start',type=int,default=0)
    ap.add_argument('--case-stop',type=int,default=2165)
    args=ap.parse_args();assert 0<=args.case_start<args.case_stop<=2165;args.output.mkdir(mode=0o700,exist_ok=False);(args.output/'driver.py').write_bytes(Path(__file__).read_bytes())
    start=time.monotonic();rows=[];report={};catalog_raw=(args.corpus/'index.jsonl').read_bytes()
    catalog=[json.loads(v)for v in catalog_raw.splitlines()];assert len(catalog)==2165
    assert [r['index']for r in catalog]==list(range(2165))
    (args.output/'original-catalog.jsonl').write_bytes(catalog_raw)
    assert SHA((ROOT/'tests/hia_native/qualify_rea_elf_parser.py').read_bytes())=='894631fa666cb68c091b833dfb28c2551545771aa96b90f60bdf05223faf25a9'
    pins={name:module_identity(getattr(args,name))for name in('parser','renderer','codec','zlib','zstd')}
    original=args.oracle.read_bytes();assert SHA(original)=='eb21895135140b6b5d3765da4874e269635a4b26dec27b69c2883c506888fe78'
    (args.output/'identities.json').write_text(json.dumps({'modules':pins,'original_oracle_sha256':SHA(original),
        'corpus_index_sha256':SHA(catalog_raw),'corpus_calls':2165,'original_test_methods_captured':33,
        'unchanged_control_driver_sha256':'894631fa666cb68c091b833dfb28c2551545771aa96b90f60bdf05223faf25a9'},sort_keys=True,indent=2)+'\n')
    try:
        controls=baseline.fixtures();batch=b''.join(struct.pack('<Q',len(wire))+wire for _,wire in controls)
        (args.output/'control-original-requests.bin').write_bytes(batch)
        old=subprocess.run([str(args.oracle)],input=batch,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
        (args.output/'control-original.stdout').write_bytes(old.stdout);(args.output/'control-original.stderr').write_bytes(old.stderr)
        assert old.returncode==0 and not old.stderr
        expected=baseline.read_frames(old.stdout);assert len(expected)==20
        cases=[]
        selected=catalog[args.case_start:args.case_stop]
        for record in selected:
            wire=(args.corpus/record['request']).read_bytes();gold=(args.corpus/record['response']).read_bytes()
            assert len(wire)==record['request_bytes']and SHA(wire)==record['request_sha256']
            assert len(gold)==record['response_bytes']and SHA(gold)==record['response_sha256']
            cases.append(('captured-'+str(record['index']).zfill(6),record['method'],wire,gold))
        cases.extend(('control-'+str(n).zfill(3)+'-'+label,'existing-20-controls',wire,gold)
                     for n,((label,wire),gold)in enumerate(zip(controls,expected)))
        with ExitStack()as stack:
            modules={name:stack.enter_context(NativeModule(getattr(args,name),manifest_sha256=pin['manifest_sha256']))for name,pin in pins.items()}
            with(args.output/'results.jsonl').open('x')as ledger:
                for index,(label,method,wire,gold)in enumerate(cases):
                    folder=args.output/label;folder.mkdir(mode=0o700);(folder/'request.bin').write_bytes(wire);(folder/'original.json').write_bytes(gold)
                    t=time.monotonic();row={'label':label,'method':method,'original_sha256':SHA(gold),'request_sha256':SHA(wire)}
                    try:
                        actual,calls=execute(modules,wire,folder,gold);(folder/'native.json').write_bytes(actual)
                        same=json.loads(actual)==json.loads(gold)
                        row.update({'status':'EXACT'if same else'DIFFERENT','native_sha256':SHA(actual),
                                    'native_calls_and_ack_records':calls})
                        if not same:row['difference']={'original':json.loads(gold),'native':json.loads(actual)}
                    except PendingNativeChild as e:
                        row.update({'status':'PENDING_NATIVE_ZSTANDARD','reason':str(e)})
                    except Exception as e:
                        row.update({'status':'FAILED','error':repr(e),'traceback':traceback.format_exc()})
                    row['seconds']=time.monotonic()-t;rows.append(row);ledger.write(json.dumps(row,sort_keys=True)+'\n');ledger.flush()
                    if index%256==0:print(json.dumps({'completed_catalog_rows':len(rows),'counts':dict(collections.Counter(r['status']for r in rows))}),flush=True)
        for name,pin in pins.items():assert module_identity(getattr(args,name))==pin
        assert args.oracle.read_bytes()==original and(args.corpus/'index.jsonl').read_bytes()==catalog_raw
        counts=dict(collections.Counter(r['status']for r in rows));assert sum(counts.values())==len(selected)+20
        bad=[r for r in rows if r['status']in('DIFFERENT','FAILED')]
        report={'status':'FAILED_CAPTURE_COMPARISON'if bad else'PARTIAL_CAPTURE_COMPARISON_ZSTANDARD_OPEN'if counts.get('PENDING_NATIVE_ZSTANDARD')else'ALL_CAPTURED_NATIVE_STREAMS_AND_EXISTING_CONTROLS_EXACT'if len(selected)==2165 else'SELECTED_CAPTURED_CALLS_AND_EXISTING_CONTROLS_EXACT',
            'captured_calls':len(selected),'total_original_catalog_calls':2165,'omitted_captured_calls':2165-len(selected),'case_range':[args.case_start,args.case_stop],'existing_controls':20,'rows':len(rows),'counts':counts,'differences':bad,'seconds':time.monotonic()-start,
            'complete_original_34_method_gate_qualified':False,'original_direct_ruzstd_bound_gate_qualified':False,
            'public_worker_qualified':False,'whole_runtime_qualified':False}
        stream_controls=[row for path in args.output.glob('*/stream-controls.json')for row in json.loads(path.read_bytes())]
        report.update({'stream_results':dict(collections.Counter(row['label']for row in stream_controls)),
            'stream_observations':len(stream_controls),'private_stream_cases':sum(row['label']=='private'for row in stream_controls),
            'worker_envelope_cases':sum(row['label']=='worker'for row in stream_controls),
            'small_chunk_controls':sum(row['label'].startswith('small-')and row.get('mode')==0 for row in stream_controls),
            'worker_envelope_only':True,'public_worker_qualified':False})
        if bad:raise AssertionError('captured native comparison has '+str(len(bad))+' actual failures')
    except BaseException as e:
        if not report:report={'status':'FAILED_DRIVER','error':repr(e),'traceback':traceback.format_exc(),'rows':len(rows),'seconds':time.monotonic()-start,'public_worker_qualified':False}
        raise
    finally:
        (args.output/'terminal.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        print(json.dumps({k:v for k,v in report.items()if k!='differences'}),flush=True)
if __name__=='__main__':main()
