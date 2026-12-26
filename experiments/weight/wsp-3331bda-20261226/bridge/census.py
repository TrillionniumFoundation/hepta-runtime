"""Exhaustive sign-error diagnosis on the archived continuation head.
Emulate IEEE F32 locally in Python and cross-check with the native Runtime.
"""
from probe import *
import itertools, collections
def f32(v):
    return struct.unpack('<f',struct.pack('<f',v))[0]
def partial(w,x):
    return [[f32(a*b) for a,b in zip(w,row)] for row in x]
def accumulate(row):
    z=0.
    for v in row:
        z=f32(z+v)
    return z
def run():
    with tempfile.TemporaryDirectory() as d:
        t=Path(d)
        match,word,ids=compile_hia(t)
        w,x,y=fixture()
        exe=Path(os.environ['RUNTIME']).resolve(strict=True)
        assert sha(exe.read_bytes())=='1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52'
        root=t/'source'
        root.mkdir()
        pieces=[partial(struct.unpack_from('<49f',w,i*196),x) for i in range(3)]
        y=[[accumulate(pieces[k][i]) for k in range(3)] for i in range(96)]
        def evaluate(indices):
            source=bytearray(w)
            for j in indices:
                source[j*4+3]^=128
            z=[r[:] for r in y[:32]]
            for k in {i//49 for i in indices}:
                for i in range(32):
                    v=pieces[k][i][:]
                    for j in indices:
                        if j//49==k:
                            v[j%49]*=-1
                    z[i][k]=accumulate(v)
            return source,z
        def trial(js,source,z,n,records):
            choice,status=locate(source,x[:n]*(32//n),y[:n]*(32//n),z[:n]*(32//n),match,word)
            if choice is None:
                records[status]+=1
            else:
                idx=choice['index']
                new=source[:4*idx]+bytes.fromhex(choice['replacement_hex'])+source[4*idx+4:]
                records['correct' if new==w else 'incorrect']+=1
        # Repeat truncated probes only to simulate loss of diagnostic diversity.
        ablation={k:collections.Counter() for k in (1,2,4,8,16,32)}
        double=collections.Counter()
        with server(exe,root,config(root,t)) as call:
            def check(b,out,n):
                path=root/(str(n)+'.safetensors')
                raw=safetensors(b)
                path.write_bytes(raw)
                nominal=call('weight_linear_forward',source=dict(kind='path',path=str(path),tensor_name=NAME,
                        expected_sha256=sha(raw)),inputs=x[:32])
                # JSON decimal expansion of a Rust f32 can use the shortest roundtrip.
                assert [list(map(f32,r)) for r in nominal['outputs']]==out
            check(w,y[:32],-1)
            for i in range(147):
                b,z=evaluate((i,))
                check(b,z,i)
                for n,rec in ablation.items():
                    trial([i],b,z,n,rec)
        for k in range(3):
            for i,j in itertools.combinations(range(k*49,(k+1)*49),2):
                b,z=evaluate((i,j))
                trial([i,j],b,z,32,double)
        assert sum(double.values())==3528
        return dict(hia=ids,fixture=PIN,probes=ablation,within_row_double=double,
                    native_f32_parity_rows=148*32,changed_runtime_artifacts=0)
if __name__=='__main__':
    print(json.dumps(run()))
