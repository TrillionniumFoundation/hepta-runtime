"""Project the frozen E6 and joint-QP checkpoints into a new F64 head196 view."""
import argparse,copy,gzip,hashlib,json,math,os,struct
from fractions import Fraction as F
from pathlib import Path

def canonical(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def identity(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def write(path,raw):
    with path.open('xb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    os.chmod(path,0o600)
    return identity(raw)
def coordinates():
    return [('w2',r,c) for r in range(3) for c in range(48)]+[('b2',r,None) for r in range(3)]+[('w2',3,c) for c in range(48)]+[('b2',3,None)]
def get(model,field,row,col):return model['network'][field][row] if col is None else model['network'][field][row][col]

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--parent',type=Path,required=True);p.add_argument('--candidate',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    protocol=json.loads((Path(__file__).parent/'PROTOCOL.public.json').read_text())
    model_ids=protocol['model_identities']
    old_raw,new_raw=a.parent.read_bytes(),a.candidate.read_bytes()
    assert identity(old_raw)['sha256']==model_ids['parent_gzip_sha256']
    assert identity(new_raw)['sha256']==model_ids['candidate_gzip_sha256']
    old,new=json.loads(gzip.decompress(old_raw)),json.loads(gzip.decompress(new_raw))
    assert identity(canonical(new))['sha256']==model_ids['candidate_canonical_json_sha256']
    protected_old=copy.deepcopy(old);protected_new=copy.deepcopy(new)
    for model in (protected_old,protected_new):
        del model['network']['w2'];del model['network']['b2']
    assert canonical(protected_old)==canonical(protected_new)
    for model in (old,new):
        assert len(model['network']['w2'])==len(model['network']['b2'])==4
        assert all(len(row)==48 for row in model['network']['w2'])
    rows=[];old_payload=b'';new_payload=b'';norm=F()
    for i,(field,r,c) in enumerate(coordinates()):
        x,y=float(get(old,field,r,c)),float(get(new,field,r,c))
        assert math.isfinite(x) and math.isfinite(y)
        xb,yb=struct.pack('<d',x),struct.pack('<d',y)
        rows.append({'index':i,'field':'network.'+field,'row':r,'column':c,
                     'parent_F64_le_hex':xb.hex(),'candidate_F64_le_hex':yb.hex(),'changed':xb!=yb})
        old_payload+=xb;new_payload+=yb;norm+=(F(x)-F(y))**2
    assert len(rows)==196 and len(old_payload)==len(new_payload)==1568
    assert sum(r['changed'] for r in rows[:147])==147
    assert sum(r['changed'] for r in rows[147:])==17
    assert norm<=1
    coordinate_doc={'schema':'hepta.wsp.head196-coordinate-identities.v1','coordinates':rows,
                    'parent_checkpoint':identity(old_raw),'candidate_checkpoint':identity(new_raw)}
    coordinate_raw=canonical(coordinate_doc)
    metadata={'__metadata__':{
        'schema':'hepta.wsp.actual-head196-view.v1',
        'layout':'Q: w2[0:3] row-major, b2[0:3]; Belief: w2[3], b2[3]',
        'parent_checkpoint_sha256':identity(old_raw)['sha256'],
        'candidate_checkpoint_sha256':identity(new_raw)['sha256'],
        'coordinate_manifest_sha256':identity(coordinate_raw)['sha256']},
        'head196':{'data_offsets':[0,1568],'dtype':'F64','shape':[196]}}
    header_json=json.dumps(metadata,sort_keys=True,separators=(',',':')).encode()
    assert len(header_json)<=632
    header=struct.pack('<Q',632)+header_json.ljust(632,b' ')
    parent_artifact,candidate_artifact=header+old_payload,header+new_payload
    reconstructed=copy.deepcopy(old)
    for i,(field,r,c) in enumerate(coordinates()):
        value=struct.unpack_from('<d',new_payload,8*i)[0]
        if c is None:reconstructed['network'][field][r]=value
        else:reconstructed['network'][field][r][c]=value
    assert canonical(reconstructed)==canonical(new)
    a.out.mkdir(parents=True,exist_ok=False)
    artifacts={name:write(a.out/name,raw) for name,raw in [
        ('PARENT_HEAD196.safetensors',parent_artifact),('CANDIDATE_HEAD196.safetensors',candidate_artifact),
        ('HEAD196_WORDS.private.json',coordinate_raw)]}
    result={'schema':'hepta.wsp.head196-projection-result.v1','source':identity(Path(__file__).read_bytes()),
            'protocol':identity((Path(__file__).parent/'PROTOCOL.public.json').read_bytes()),
            'parent_checkpoint':identity(old_raw),'candidate_checkpoint':identity(new_raw),
            'parent_canonical':identity(canonical(old)),'candidate_canonical':identity(canonical(new)),
            'typed_artifacts':artifacts,'header_bytes':640,'payload_bytes':1568,'artifact_bytes':2208,
            'shape':[196],'dtype':'F64','changed_Q_words':147,'changed_Belief_words':17,'changed_words':164,
            'changed_bytes':sum(x!=y for x,y in zip(parent_artifact,candidate_artifact)),
            'exact_total_L2_squared':str(norm),'decoded_candidate_canonical_exact':True,
            'all_other_checkpoint_fields_exact':True,'new_checkpoint_created':False,
            'production_writes':0,'full_actor_calls':0,'heldout_reads':0}
    write(a.out/'PROJECTION.public.json',canonical(result))
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
