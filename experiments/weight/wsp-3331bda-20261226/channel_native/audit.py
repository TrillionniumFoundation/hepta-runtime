"""Recompute all semantics on a separate straight-line interpreter and exact oracle."""
from common import HERE,encode,sha,RUNTIME,V,G
from execute import emit,run
from pathlib import Path
from collections import Counter
import json,zlib,sys,tempfile,argparse
sys.path.append(str(HERE.parent/'wb_native'))
from interpreter import parse


def replay():
    source=emit.generate()
    assert source==(HERE/'channel.hia').read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        return run(parse(source),Path(tmp),False)


def check(receipt):
    result=receipt['native']
    assert receipt['digest']==sha(encode(result))
    assert result['enabled'] is False and result['runtime']==RUNTIME and result['elapsed_ns']>0
    expected=['common.py','channel.hia','emit.py','oracle.py','engine.py','execute.py','../bridge/stdio_local.py']
    assert result['sources']=={f:sha((HERE/f).read_bytes()) for f in expected}
    assert result['compiler']['source']==result['sources']['channel.hia']
    assert all(len(bytes.fromhex(result['compiler'][k]))==32 for k in ['source','binary','program'])
    assert result['runtime_calls']==dict(open=18,read=18,patch=6,restore=6,writer=6,cold=6,words=294)
    control=replay()
    for k,v in control.items():
        if k!='runtime_calls':
            assert result[k]==v,k
    return dict(receipt=receipt['digest'],calls=sum(result['calls'].values()),
        decisions={c['name']:[r['decision'] for r in c['variants']] for c in result['cases']})


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    p=argparse.ArgumentParser()
    p.add_argument('--ingest',type=Path)
    p.add_argument('--receipt',type=Path,default=HERE/'result.json')
    a=p.parse_args()
    if a.ingest:
        raw=zlib.decompress(a.ingest.read_bytes())
        receipt=dict(native=json.loads(raw),digest=sha(raw))
        summary=check(receipt)
        a.receipt.write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    else:
        summary=check(json.loads(a.receipt.read_bytes()))
    print(json.dumps(summary))


if __name__=='__main__':
    main()
