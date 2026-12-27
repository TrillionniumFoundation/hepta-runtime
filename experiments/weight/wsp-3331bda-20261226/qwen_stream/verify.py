"""Audit file digests, compatibility certificates and exact finite-world bounds."""
from pathlib import Path
import argparse,math,itertools,json
from release import HERE,H,W,BEFORE,AFTER,LAYERS,digest,encode,sha
from audit import load,sources,token
from independent import limits,MODES

RUNS=('projection','calibrate','packing','independent')


def compatible(item,n=65536):
    assert item['checked']==n and not item['missed'] and not item['ties'] and item['gain_radius']>0
    token(item['direction_sha'])
    if 'nonparallel_sha' in item:
        token(item['nonparallel_sha'])
        assert item['nonparallel_sha']!=item['direction_sha']


def coding(code,target):
    assert code['mask_bits']==(math.comb(W,64)-1).bit_length()
    assert code['replay']==dict.fromkeys(MODES,target)
    assert len(code['misses'])==code['bits']-1 and not code['misses'][-1]
    assert all(0<v<=65536 for v in code['misses'][:-1])
    assert code['bytes']==128*code['bits']
    token(code['code_sha'])
    compatible(code['reproved'])


def distance(partitions,a,b):
    return sum(count for groups,count in partitions.items()
        if not any(g&(1<<a) and g&(1<<b) for g in groups))


def bounds(obs,proof,mode,n):
    # Recover equality-pattern classes only. No BF16 values are retained.
    assert obs['hidden']==n*H
    parts={tuple(map(int,k.split(','))):v for k,v in proof['partitions'].items()}
    assert sum(parts.values())==n*H
    columns=[[] for _ in range(4)]
    for groups,count in parts.items():
        assert sum(groups)==15 and count>0
        for i in range(4):
            labels=[j for j,g in enumerate(groups) if g&(1<<i)]
            assert len(labels)==1
            columns[i].extend([labels[0]]*count)
    assert limits(columns)==proof
    ids=['0','1','-1']
    d=[distance(parts,i,j) for i,j in itertools.combinations(range(3),2)]
    assert obs['guaranteed_worst_case_errors'][mode]==(max(d)+1)//2
    for i,j in itertools.combinations(range(3),2):
        assert distance(parts,i,j)==obs['pair_differences'][ids[i]+'/'+ids[j]][mode]
    for i in range(3):
        assert distance(parts,i,3)==obs['unseen_misses'][ids[i]][mode]
    pair=max(distance(parts,i,j) for i,j in itertools.combinations(range(4),2))
    assert proof['minimum_worst_errors']>=(pair+1)//2
    return dict(worlds=proof['classes'],pair=pair,errors=proof['minimum_worst_errors'],
                queries=proof['query_depth'])


def validate(data):
    assert __debug__
    assert data['receipts']=={k:sha(encode(data[k])) for k in RUNS}
    shared=['projection.py','geometry.py','tiles.py','release.py']
    a,b,c,d=[data[k] for k in RUNS]
    sources(a,'files',shared)
    sources(b,'files',shared+['calibrate.py','blind.py'])
    sources(c,'files',shared+['packing.py'])
    assert d['source']==digest(HERE/'independent.py') and d['proposals_sha']==data['receipts']['calibrate']
    for obj in (a,b,c):
        assert obj['bases']==list(BEFORE) and obj['targets']==list(AFTER)
    checks=0
    summary={}
    for i,key in enumerate(map(str,LAYERS)):
        layer=a['layers'][key]
        item=layer['common']
        assert item['necessary']['excluded']==[1] and not item['necessary']['bad']
        assert item['necessary']['lower']<=6<=item['necessary']['upper']
        recorded=[]
        if item['verdict']=='projector':
            compatible(item['witness'])
            coding(item['encoding'],AFTER[i])
            recorded.append(item['encoding']['bits'])
        else:
            assert item['verdict']=='inconclusive' and item['best']['missed']>0
        result={}
        for name in ('0','1','8'):
            visible=b['layers'][key][name]
            proof=d['layers'][key][name]
            n=int(name)
            assert visible['visible']==(64-n)*H and visible['hidden']==n*H
            trials=visible['trials']
            assert [v['side'] for v in trials]==([0,1,-1] if n else [0])
            for j,r in enumerate(trials):
                assert r['verified'] and not r['trace'][-1]['missed']
                assert r['witness']['direction_sha']==proof['verified'][j]
                compatible(r['witness'],visible['visible'])
                checks+=visible['visible']*3
                if n:
                    token(r['witness']['prediction_sha'])
                else:
                    checks+=visible['visible']*3
                    coding(r['encoding'],AFTER[i])
                    recorded.append(r['encoding']['bits'])
            if n:
                result[name]={m:bounds(visible,proof['limits'][m],m,n) for m in MODES}
        pack=c['layers'][key]
        token(pack['code_sha'])
        assert pack['checked']==65536 and pack['peak_options']>=1
        assert pack['replay']==dict.fromkeys(MODES,AFTER[i])
        assert 2<=pack['stats']['continuous_min_k']<=min(recorded)
        assert pack['stats']['continuous_min_k']<=pack['k']<=63
        assert 2<=pack['t']<=63 and 0<=pack['e']<=255
        assert pack['bits']==20+pack['k']*H+pack['t']*64 and pack['nbytes']==(pack['bits']+7)//8
        summary[key]=dict(unseen=result,projector_bits=[pack['stats']['continuous_min_k'],min(recorded)],
                          free_rank1_bytes=pack['nbytes'])
    assert d['checks']==checks
    return summary


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    p=argparse.ArgumentParser()
    p.add_argument('--ingest',type=Path,nargs=4,metavar=RUNS)
    p.add_argument('--receipt',type=Path,default=HERE/'certificates.json')
    ns=p.parse_args()
    if ns.ingest:
        data={k:load(z) for k,z in zip(RUNS,ns.ingest,strict=True)}
        data['receipts']={k:sha(encode(data[k])) for k in RUNS}
        validate(data)
        ns.receipt.write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')
    print(json.dumps(validate(json.loads(ns.receipt.read_bytes())),sort_keys=True))


if __name__=='__main__':
    main()
