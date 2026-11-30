#!/usr/bin/env python3
"""Observe the composed frontend through the original public HIA VM boundary."""
from __future__ import annotations
import argparse, hashlib, json, pathlib, struct, sys, time
sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from combined_file_gateway_vm_observer import Buffer, BufferVM
SHA = lambda b: hashlib.sha256(b).hexdigest()
PIN = lambda b: {'bytes': len(b), 'sha256': SHA(b)}
ENC = lambda j: (json.dumps(j, indent=2, sort_keys=True) + '\n').encode()
CALL, INVALID, CANCELLED = 0xfffffff0, 0xffffffff, 0xfffffff7
def put(b, offset, value): struct.pack_into('<Q', b, offset, value)
def get(b, offset): return struct.unpack_from('<Q', b, offset)[0]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--source',type=pathlib.Path,default=HERE)
    ap.add_argument('--hepta',type=pathlib.Path,required=True)
    ap.add_argument('--output',type=pathlib.Path,required=True)
    args = ap.parse_args(); args.output.mkdir(parents=True, exist_ok=False)
    original = args.source.resolve(strict=True)/'native'
    candidate = original
    compiler = args.hepta.resolve(strict=True)
    paths = [original/'public_inode_frontend.hepta', original/'public_inode_frontend_composition.json',
             candidate/'public_current_filebytes_frontend.hepta', candidate/'public_current_filebytes_frontend_composition.json',
             pathlib.Path(__file__).resolve().with_name('combined_file_gateway_vm_observer.py'), pathlib.Path(__file__)]
    paths += sorted(compiler.rglob('*.py'))
    inputs = {str(p): p.read_bytes() for p in paths}
    oldmeta = json.loads(inputs[str(paths[1])]); newmeta = json.loads(inputs[str(paths[3])])
    old = BufferVM(inputs[str(paths[0])], oldmeta['aliases'], compiler)
    new = BufferVM(inputs[str(paths[2])], newmeta['aliases'], compiler)
    assert newmeta['blocks'] == 1536 and newmeta['functions'] == 106 and newmeta['operations'] == 6893
    observations, controls = [], []

    def call(vm, label, function, workspace, *scalars, output=256):
        ins = [Buffer('s', 'readbuf', b''), Buffer('o', 'mutbuf', bytes(output)), Buffer('w', 'mutbuf', bytes(workspace))]
        result = vm.invoke(function, ins + list(scalars))
        number = len(observations); out = args.output/f'{number:03d}-{label}'; out.mkdir()
        for item in ins: (out/(item.name+'.input')).write_bytes(item.data)
        for name, raw in result['buffers'].items(): (out/(name+'.output')).write_bytes(raw)
        (out/'observation.json').write_bytes(ENC(result['report']))
        observations.append({'label':label, 'function':function, 'directory':out.name, 'report':result['report']})
        return result

    def workspace(kind=14, caller=b'', *, caller_flag=None, size=6144):
        w=bytearray(size); raw=b'{"host":"rog","path":"/tmp/x"}'
        for off, val in [(8,6),(96,int(bool(caller)) if caller_flag is None else caller_flag),(104,len(caller)),
                         (112,kind),(384,4352),(656,len(raw)),(512+4*32,4096),(520+4*32,128),(528+4*32,len(raw)),
                         (512+3*32,4224),(520+3*32,128),(528+3*32,len(caller))]: put(w,off,val)
        w[4096:4096+len(raw)]=raw; w[4224:4224+len(caller)]=caller
        return w,raw

    prepared=[]
    for kind, caller in [(14,b''),(15,b'caller-\x00exact'),(16,b''),(18,b'c'),(22,b'')]:
        w,raw=workspace(kind,caller)
        before=call(old,f'prepare-old-{kind}','prepare',w,6)
        after=call(new,f'prepare-new-{kind}','prepare',w,6)
        assert before['values']==after['values']==[CALL]
        expected=bytearray(before['buffers']['w'])
        if kind in (14,15):
            assert get(expected,48)==get(expected,272)==17
            put(expected,48,23);put(expected,272,23)
        assert after['buffers']['w']==expected
        assert before['buffers']['s']==after['buffers']['s'] and before['buffers']['o']==after['buffers']['o']
        at=get(expected,512); n=get(expected,56)
        frame=expected[at:at+n]
        if kind in (14,15):
            assert frame[:8]==(b'HRDIQ002' if kind==14 else b'HRDRQ002')
            assert frame[48:]==raw+caller
            prepared.append((kind,after['buffers']['w'],bytes(frame)))
        controls.append({'case':'prepare-selector-only','kind':kind,'passed':True,'frame':PIN(frame)})

    for name,kw in [('invalid-caller',{'caller_flag':2}),('no-capacity',{'size':4400})]:
        w,_=workspace(**kw)
        a=call(old,name+'-old','prepare',w,6);b=call(new,name+'-new','prepare',w,6)
        assert a['values']==b['values'] and a['buffers']==b['buffers']
        assert a['values']!=[CALL]
        controls.append({'case':name,'passed':True,'return':a['values']})

    for kind, prepared_w, original_frame in prepared:
        for reason in (0,1,2):
            w=bytearray(prepared_w); at=get(w,544)
            w[at:at+32]=struct.pack('<8sQQQ',b'HFBSEL01',reason,0,0)
            expected_w=bytearray(w);put(expected_w,8,106)
            expected=call(old,f'fallback-oracle-{kind}-{reason}', 'prepare_file_info' if kind==14 else 'prepare_binary_read',expected_w)
            actual=call(new,f'fallback-actual-{kind}-{reason}','after_tool',w,32,32)
            assert expected['values']==actual['values']==[CALL] and expected['buffers']==actual['buffers']
            out=actual['buffers']['w']; start=get(out,512); length=get(out,56)
            assert get(out,48)==get(out,272)==17 and out[start:start+length]==original_frame
            assert get(out,384)==get(prepared_w,384) and get(out,512)==get(prepared_w,512)
            controls.append({'case':'fallback-exact-original-preparation','kind':kind,'reason':reason,
                             'same_allocation_extent':True,'caller_and_json_bytes_exact':True,'passed':True})

    selected=prepared[0][1]
    for name,change in [('reason-3',(8,3)),('reserved-16',(16,1)),('reserved-24',(24,1)),
                        ('wrong-phase',(-8,5)),('wrong-kind',(-112,16))]:
        w=bytearray(selected);at=get(w,544);w[at:at+32]=struct.pack('<8sQQQ',b'HFBSEL01',0,0,0)
        offset,value=change;put(w,at+offset if offset>=0 else -offset,value)
        a=call(new,name,'after_tool',w,32,32)
        assert a['values']==[INVALID] and a['buffers']['w']==w
        controls.append({'case':name,'passed':True,'refused_before_fallback':True})

    for name,code,size,magic in [('wrong-magic',32,32,b'BADSEL01'),('wrong-size',32,31,b'HFBSEL01'),
                                ('transport-error',65,0,b'HFBSEL01'),('transport-invalid',INVALID,0,b'HFBSEL01')]:
        w=bytearray(selected);at=get(w,544);w[at:at+32]=struct.pack('<8sQQQ',magic,0,0,0)
        a=call(old,name+'-old','after_tool',w,code,size);b=call(new,name+'-new','after_tool',w,code,size)
        assert a['values']==b['values'] and a['buffers']==b['buffers']
        assert get(b['buffers']['w'],48)!=17
        controls.append({'case':name,'passed':True,'no_fallback':True})

    w=bytearray(selected);a=call(new,'cancelled','after_tool',w,CANCELLED,0)
    assert a['values'][0]!=CALL and get(a['buffers']['w'],48)!=17
    controls.append({'case':'cancelled','passed':True,'no_fallback':True,'return':a['values']})
    for name,changes,size in [('cancelled-size',{},1),('cancelled-phase',{8:5},0),('cancelled-kind',{112:16},0)]:
        w=bytearray(selected)
        for offset,value in changes.items():put(w,offset,value)
        a=call(new,name,'after_tool',w,CANCELLED,size)
        assert a['values']==[INVALID] and a['buffers']['w']==w
        controls.append({'case':name,'passed':True})

    assert all(pathlib.Path(p).read_bytes()==raw for p,raw in inputs.items())
    report={'schema':'hepta.runtime.combined-frontend-original-vm-controls.v1','passed':True,
            'compiler_source_inputs_recorded_exactly':True,'inputs':{p:PIN(b) for p,b in inputs.items()},
            'inputs_unchanged':True,'controls':controls,'calls':observations,'actual_vm_calls':len(observations),
            'product_hia_limits_unchanged':{'functions':128,'blocks':1536,'operations':8192},
            'observer_is_test_only_and_not_product_compiler_budget_proof':True,
            'native_compiled':False,'native_executed':False,'whole_runtime_qualified':False}
    raw=ENC(report);(args.output/'report.json').write_bytes(raw)
    print(json.dumps({'passed':True,'controls':len(controls),'actual_vm_calls':len(observations),'report':PIN(raw)}))

if __name__=='__main__':main()
