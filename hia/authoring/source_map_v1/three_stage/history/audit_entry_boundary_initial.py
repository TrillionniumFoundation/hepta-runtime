#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Record the frozen entry's 16 MiB HSRQ gap; no guards or images are changed."""
import argparse,hashlib,importlib.util,json,struct,subprocess,sys
from pathlib import Path
PIN=lambda b:{'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
U=lambda b,n:struct.unpack_from('<Q',b,n)[0]
def need(v,m):
    if not v:raise AssertionError(m)
def main():
    need(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,'run -I -B')
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    here=Path(__file__).resolve().parent;components=json.loads((here/'COMPONENTS.json').read_bytes());captured={}
    def read(path):
        path=Path(path).resolve(strict=True);raw=path.read_bytes();pin=PIN(raw)
        need(path not in captured or captured[path]==pin,'input drift');captured[path]=pin;return raw
    for c in components:
        need(PIN(read(c['source_path']))==c['source'] and PIN(read(c['image_path']))==c['image'],'fixed components')
        need(PIN(read(c['probe_path']))['sha256']==c['probe_sha256'],'fixed observer')
    verifier=Path('/home/qq/hia-source-map-cf09-indexed/publication/verify_indexed_oracle.py')
    need(PIN(read(verifier))['sha256']=='4b3f17d20688c0c7bc5d4a139f3d55a40cfd407eb88857a53c46578879f4ea44','verifier')
    spec=importlib.util.spec_from_file_location('original_contract',verifier);v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
    oracle,inputs,provenance=v.verify(Path('/home/qq/hia-source-map-cf09-indexed/oracle-v2/build/BUILD.json'),Path('/home/qq/hia-source-map-cf09-oracle/publication'))
    captured.update({path:PIN(raw) for path,raw in inputs.items()});del inputs
    text='{"version":3,"mappings":""}';boundary=16<<20;rows=[];native=0;refusals=0
    cases=[('expected-exact-hsrq-16mib',text,'a'*(boundary-128-len(text)),256,20),
           ('expected-over-hsrq-16mib',text,'a'*(boundary-127-len(text)),256,20),
           ('text-over-16mib','x'*(boundary+1),None,256,16),
           ('pagination-before-large-expected',text,'a'*(boundary-127-len(text)),0,17)]
    def observe(c,data,capacity,workspace,d,probe=None,refuse=False):
        nonlocal native,refusals
        d.mkdir();(d/'input.bin').write_bytes(data)
        request={'format':c['format'],'source':str(d/'input.bin'),'source_sha256':PIN(data)['sha256'],
                 'image':c['image_path'],'image_sha256':c['image']['sha256'],'capacity':capacity,'workspace_size':workspace,
                 'output':str(d/'output.bin'),'workspace':str(d/'workspace.bin')}
        (d/'request.json').write_text(json.dumps(request,sort_keys=True,indent=2)+'\n')
        runner=probe or c['probe_path'];r=subprocess.run([sys.executable,'-I','-B',runner,str(d/'request.json')],capture_output=True,timeout=45)
        (d/'stdout.log').write_bytes(r.stdout);(d/'stderr.log').write_bytes(r.stderr)
        if refuse:
            need(r.returncode!=0 and not r.stdout and b'assert len(source) <= 16 << 20' in r.stderr,'expected 16MiB observer refusal')
            need(not (d/'output.bin').exists() and not (d/'workspace.bin').exists(),'refused observer executed image')
            refusals+=1;return {'observer_refused_before_entry':True,'returncode':r.returncode,'stderr':PIN(r.stderr)},None,None
        need(r.returncode==0 and not r.stderr,'native observer failed')
        receipt=json.loads(r.stdout);o=(d/'output.bin').read_bytes();w=(d/'workspace.bin').read_bytes()
        need(receipt['abi_status']==0 and receipt['source_unchanged'] and receipt['readonly_source'],'native read-only input')
        need(receipt['artifact_sha256']==c['image']['sha256'] and receipt['input_sha256']==PIN(data)['sha256']
             and receipt['output_sha256']==PIN(o)['sha256'] and receipt['workspace_sha256']==PIN(w)['sha256'],'receipt identity')
        need(receipt['runner_sha256']==PIN(read(runner))['sha256'] and not receipt['production_loader_admitted']
             and not receipt['compiler_qualification_granted'],'observer identity and scope')
        native+=1;return receipt,o,w
    for i,(label,body,expected,limit,code) in enumerate(cases):
        d=out/('%02d-'%i+label);d.mkdir()
        request={'text':body,'expected_analysis_sha256':expected,'collection':'summary','offset':0,'limit':limit,'generated_position':None}
        raw=json.dumps(request,ensure_ascii=False,separators=(',',':')).encode();need(len(raw)<=64<<20,'framer input profile')
        original=(json.dumps({'op':'report','request':request},ensure_ascii=False,separators=(',',':'))+'\n').encode()
        (d/'worker-request.json').write_bytes(raw);(d/'oracle.stdin').write_bytes(original)
        rust=subprocess.run([str(oracle)],input=original,capture_output=True,timeout=120)
        (d/'oracle.stdout').write_bytes(rust.stdout);(d/'oracle.stderr').write_bytes(rust.stderr)
        need(rust.returncode==0 and not rust.stderr,'Rust oracle');r=json.loads(rust.stdout)
        need(r.get('ok') is False and isinstance(r.get('error'),str),'expected actual semantic refusal')
        total=128+len(body.encode())+(0 if expected is None else len(expected.encode()))
        f,frame,w=observe(components[0],raw,total+16,512+len(raw)+16,d/'framer')
        need(f['core_u32']==0 and frame[:8]==b'HSRQ0001' and 128+U(frame,24)+U(frame,64)==total,'framer accepts typed request')
        need(frame[total:]==b'\xa5'*16,'framer output tail');frame=frame[:total]
        sr,so,sw=observe(components[1],frame,4096,256,d/'stage1-standard',refuse=total>boundary)
        diagnostic=None
        if total>boundary:
            diagnostic,so,sw=observe(components[1],frame,4096,256,d/'stage1-existing-64mib-observer',components[2]['probe_path'])
            need(diagnostic['core_u32']==917506 and sw[:8]==b'HSPERR01' and U(sw,8)==14 and U(sw,16)==2,'unchanged stage1 private size refusal')
        else:
            need(sr['core_u32']==(1<<16)|code and sw[:8]==b'HSPERR01' and U(sw,8)==1 and U(sw,16)==code,'semantic refusal at inclusive bound')
        need(so==b'\xa5'*4096,'refusal changed caller output')
        rows.append({'label':label,'raw_worker_request':PIN(raw),'actual_hsrq':PIN(frame),'original_request':PIN(original),
            'original_response':PIN(rust.stdout),'original_error':r['error'],'original_request_code':code,
            'framer_accepted':True,'standard_stage1_observer_refused':total>boundary,
            'stage1_under_existing_64mib_observer':None if diagnostic is None else {'code':diagnostic['core_u32'],'phase':U(sw,8),'detail_code':U(sw,16)},
            'original_semantic_refusal_preserved':total<=boundary,'images_or_guards_changed':False})
        print(json.dumps({'completed':i+1,'label':label,'hsrq_bytes':total,'original_error':r['error'],'preserved':total<=boundary}),flush=True)
        del frame,so,sw,raw,original,request
    for path,pin in captured.items():need(PIN(path.read_bytes())==pin,'terminal input drift')
    result={'schema':'hepta.runtime.source-map-entry-boundary-audit.v1','status':'OBSERVED_COVERAGE_GAP','case_count':len(rows),
            'actual_native_calls':native,'standard_observer_refusals_before_native_entry':refusals,'actual_original_rust_calls':len(rows),
            'native_vm_calls':0,'rows':rows,'original_oracle':provenance,'captured_inputs':{str(k):v for k,v in captured.items()},
            'raw_json_framer_limit_bytes':64<<20,'owned_stage1_input_limit_bytes':16<<20,'separate_64mib_observer_used_for_diagnosis_only':True,
            'images_or_guards_changed':False,'all_domain_worker_request_replacement_qualified':False,'public_route_registered':False}
    (out/'RESULT.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({k:result[k] for k in ('status','case_count','actual_native_calls','standard_observer_refusals_before_native_entry','actual_original_rust_calls')}),flush=True)
if __name__=='__main__':main()
