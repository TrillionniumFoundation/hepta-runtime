"""Audit the compact receipt. Optional independent public-data replay never calls Runtime."""
import argparse,json,sys,zlib,tempfile
from pathlib import Path
from release import (HERE,BASE,LOG,MODEL,LAYERS,BEFORE,AFTER,PINS,RUNTIME,W,H,N,ROWS,COUNTS,
                     check,digest,sha,encode)
import execute,geometry,emit,tiles


def load(path):
    raw=zlib.decompress(path.read_bytes())
    parsed=json.loads(raw)
    check(encode(parsed)==raw,'noncanonical receipt')
    return parsed


def sources(report,key,names):
    assert set(report[key])==set(names)
    for name,v in report[key].items():
        assert digest(HERE/name)==v,(key,name)


def token(s):
    assert len(s)==64 and bytes.fromhex(s).hex()==s


def audit(data):
    assert __debug__ and set(data)=={'execution','geometry','receipts'}
    stream=data['execution'];geo=data['geometry']
    assert data['receipts']=={k:sha(encode(data[k])) for k in ['execution','geometry']}
    assert emit.generate()==(HERE/'stream.hia').read_bytes() and emit.ABI==tiles.ABI
    shared=['stream.hia','release.py','tiles.py']
    sources(stream,'sources',shared+['execute.py','../bridge/stdio_local.py'])
    sources(geo,'files',shared+['geometry.py'])
    assert stream['pins']==PINS==geo['inputs']
    assert (stream['base_revision'],stream['log_revision'],stream['source'],stream['runtime'])==(BASE,LOG,MODEL,RUNTIME)
    assert stream['elapsed_ns']>0 and stream['activated'] is False and stream['streamed_inverse'] is True
    assert stream['checks']==tiles.qualify(tiles.Ref)
    assert stream['compiler']==geo['compiler']
    assert stream['compiler']['source']==digest(HERE/'stream.hia')
    for v in stream['compiler'].values():
        token(v)
    expected=tiles.TILES*len(LAYERS)
    nreads=(len(execute.PREFIX)+tiles.LENGTH+4095)//4096
    assert stream['calls']==dict(open=expected,patch=expected,restored=expected,read=expected*nreads,
        entries=sum(COUNTS),write_servers=expected//execute.BATCH,fresh_undo_servers=expected//execute.BATCH)
    assert geo['bases']==list(BEFORE) and geo['targets']==list(AFTER)
    assert set(geo['layers'])==set(map(str,LAYERS))
    assert len(stream['stage'])==len(stream['reverse'])==len(LAYERS)
    for j,k in enumerate(LAYERS):
        a=stream['stage'][j];b=stream['reverse'][j]
        s=a['summary']
        assert s==b['summary'] and s['source']==BEFORE[j] and s['target']==AFTER[j]
        assert a['denied']==11
        assert s['layer']==j and s['words']==COUNTS[j] and s['rows']==ROWS[j] and s['columns']==64
        assert s['slots']==H*64 and s['omitted']==H*64-COUNTS[j] and s['allow']==1
        assert 1<=s['per_block'][0]<=COUNTS[j]/tiles.TILES<=s['per_block'][1]<=1024
        for item in (s['record_sha'],s['tile_chain'],a['missing_hash'],b['outside_hash']):
            token(item)
            assert item not in (BEFORE[j],AFTER[j])
        metrics=geo['layers'][str(k)]
        assert set(metrics)==set(geometry.MODES)
        for key,stat in metrics.items():
            assert stat['verdict']=='compatible' and stat['checked']==H*64
            token(stat['witness'])
            assert stat['zero_cells']==0 and stat['zero_rows']==H-ROWS[j]
            assert stat['columns']==64 and stat['rows']==H and stat['ratio_edges']==4096
            assert stat['anchor']==0 and 0<=stat['tight']<=H and not stat['excludes_alpha6']
    return data['receipts']


def collect(execution,geo):
    data=dict(execution=load(execution),geometry=load(geo))
    data['receipts']={k:sha(encode(r)) for k,r in data.items()}
    audit(data)
    return data


def replay(data,root):
    with tempfile.TemporaryDirectory() as temp:
        a=Path(temp)/'stream.z'
        b=Path(temp)/'geometry.z'
        execute.run(root,a,True)
        geometry.run(root,b,True)
        stream=load(a)
        geo=load(b)
        assert not stream['calls'] and stream['runtime'] is None and stream['compiler'] is None
        assert geo['compiler'] is None
        for k,v in data['execution'].items():
            if k not in ('compiler','runtime','elapsed_ns','calls'):
                assert stream[k]==v,k
        for k,v in data['geometry'].items():
            if k!='compiler':
                assert geo[k]==v,k


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    p=argparse.ArgumentParser()
    p.add_argument('--ingest',nargs=2,type=Path)
    p.add_argument('--receipt',type=Path,default=HERE/'native.json')
    p.add_argument('--assets',type=Path)
    a=p.parse_args()
    if a.ingest:
        data=collect(*a.ingest)
        a.receipt.write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')
    data=json.loads(a.receipt.read_bytes())
    hashes=audit(data)
    if a.assets:
        replay(data,a.assets)
    print(json.dumps(dict(verified=hashes,public_replay=bool(a.assets))))


if __name__=='__main__':
    main()
