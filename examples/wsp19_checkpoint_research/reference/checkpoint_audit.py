"""Read-only health/support audit of pinned historical fit53 snapshots, not live hosts."""
import argparse
import gzip
import hashlib
import json
import platform
import struct
import time
from pathlib import Path
import numpy as np
import scipy
from scipy.linalg import expm

PARENT_SHA = '608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937'

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()

def changes(a, b, path=''):
    if isinstance(a, dict) and isinstance(b, dict):
        if a.keys() != b.keys():
            raise ValueError('schema mismatch: '+path)
        return [p for k in a for p in changes(a[k], b[k], path+'/'+k)]
    if isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            raise ValueError('shape mismatch: '+path)
        return [p for i, (x,y) in enumerate(zip(a,b)) for p in changes(x,y,path+'/'+str(i))]
    if isinstance(a, (int,float)) and isinstance(b, (int,float)):
        return [path] if struct.pack('<d',float(a)) != struct.pack('<d',float(b)) else []
    if a != b:
        raise ValueError('semantic change: '+path)
    return []

def audit(obj):
    if obj.get('schema') != 'joint-policy-v1' or obj.get('family') != 'renewal':
        raise ValueError('unsupported schema or family')
    n={k:np.asarray(v,dtype=np.float64) for k,v in obj['network'].items()}
    expected={'w1':(48,85),'b1':(48,),'w2':(4,48),'b2':(4,)}
    if n.keys()!=expected.keys() or any(n[k].shape!=s for k,s in expected.items()):
        raise ValueError('network shape mismatch')
    if not all(np.isfinite(x).all() for x in n.values()):
        raise ValueError('nonfinite network')
    core=obj['core']; shape=(obj['n_grid']+2,)*2
    gs={int(k):np.asarray(v) for k,v in core['generators'].items()}
    generators=[]; tables=[]
    for drive,g in gs.items():
        if g.shape!=shape or not np.isfinite(g).all():
            raise ValueError('malformed generator')
        off=g.copy(); np.fill_diagonal(off,0)
        generators.append(dict(drive=drive,row_sum_max_abs=float(abs(g.sum(1)).max()),
            off_diagonal_min=float(off.min()),diagonal_max=float(np.diag(g).max()),
            spectral_abscissa=float(np.linalg.eigvals(g).real.max())))
    for row in core['tables']:
        t=np.asarray(row['matrix'])
        if t.shape!=shape or not np.isfinite(t).all():
            raise ValueError('malformed transition')
        ref=expm(float(row['dt'])*gs[int(row['drive'])])
        tables.append(dict(drive=row['drive'],dt=row['dt'],minimum_probability=float(t.min()),
            row_sum_max_abs=float(abs(t.sum(1)-1).max()),generator_expm_max_abs=float(abs(t-ref).max())))
    head=np.column_stack((n['w2'],n['b2']))
    count=sum(x.size for x in n.values())+len(core['raw'])
    if count!=obj['parameter_count']:
        raise ValueError('parameter count mismatch')
    return dict(fit=obj['fit'],head_dimensions=obj['head_dimensions'],parameter_count=count,
        network_parameters=sum(x.size for x in n.values()),physical_parameters=len(core['raw']),
        continuation_parameters=147,belief_parameters=49,network_nonfinite_count=0,
        generators=generators,transitions=tables,
        affine_head_singular_values=np.linalg.svd(head,compute_uv=False).tolist(),
        head_word_sha256=sha(head.astype('<f8').tobytes()),core_sha256=sha(canonical(core)))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--inputs',type=Path,required=True); p.add_argument('--out',type=Path,required=True)
    args=p.parse_args(); wall=time.perf_counter(); cpu=time.process_time(); models={}; result={}
    for tag in ('A','C','M'):
        path=args.inputs/f'fit_53_{tag}.json.gz'; blob=path.read_bytes(); raw=gzip.decompress(blob)
        obj=json.loads(raw); models[tag]=obj
        if tag=='A' and sha(raw)!=PARENT_SHA:
            raise ValueError('not the published trained-final checkpoint')
        result[tag]=dict(identity=dict(file=path.name,compressed_sha256=sha(blob),
            decoded_sha256=sha(raw),canonical_sha256=sha(canonical(obj)),decoded_bytes=len(raw)),audit=audit(obj))
    allowed={f'/network/w2/{r}/{c}' for r in range(3) for c in range(48)}
    allowed.update(f'/network/b2/{r}' for r in range(3))
    for tag in ('C','M'):
        changed=changes(models['A'],models[tag]); counts={}
        for s in changed:
            parts=s.split('/'); k='/'.join(parts[:4] if parts[1:3]==['network','w2'] else parts[:3])
            counts[k]=counts.get(k,0)+1
        a=models['A']['network']; b=models[tag]['network']
        ha=np.column_stack((a['w2'],a['b2'])); hb=np.column_stack((b['w2'],b['b2']))
        result[tag]['relative_to_A']=dict(changed_numeric_words=len(changed),changed_word_counts=counts,
            only_continuation_head_changes=set(changed).issubset(allowed),
            unchanged_core=canonical(models['A']['core'])==canonical(models[tag]['core']),
            unchanged_representation=a['w1']==b['w1'] and a['b1']==b['b1'],
            belief_words_unchanged=ha[3].astype('<f8').tobytes()==hb[3].astype('<f8').tobytes(),
            head_delta_frobenius=float(np.linalg.norm(hb-ha)))
    report=dict(schema='hepta-wsp-checkpoint-audit-v1',results=result,
        environment=dict(python=platform.python_version(),numpy=np.__version__,scipy=scipy.__version__),
        cost=dict(wall_seconds=time.perf_counter()-wall,cpu_seconds=time.process_time()-cpu),
        limits=['Historical recovered snapshots do not attest live Pocket4 training.',
                'Binary64 SciPy consistency checks are not interval arithmetic proofs.',
                'Internal consistency does not prove correspondence to the true evaluation law.'])
    args.out.parent.mkdir(parents=True,exist_ok=True)
    with args.out.open('x') as f:
        json.dump(report,f,indent=2,sort_keys=True,allow_nan=False); f.write('\n')
    print(json.dumps({k:dict(parameters=v['audit']['parameter_count'],
        expm_error_max=max(t['generator_expm_max_abs'] for t in v['audit']['transitions']),
        relative_to_A=v.get('relative_to_A')) for k,v in result.items()},indent=2))

if __name__=='__main__':
    main()
