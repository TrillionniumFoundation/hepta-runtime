"""Optional ablation and mutation run for a caller's own four-row table."""
from accelerator import optimized,values,timings,oracle,source,sha,propose,need,ROOT
from pathlib import Path
import json,argparse


def experiment(k,p,*,expected,folder=ROOT,translated=False):
    src=source(k)
    h=sha(src)
    cert=propose(h,p)
    need(h==expected,'trusted input')
    values(k,21)
    values(p,22)
    need(oracle.audit(k,p),'reference')
    receipts=[]
    with optimized(folder,translated) as (base,modes):
        for g in [base]+modes:
            rec=g.verify(src,cert,expected=h)
            stat=dict(receipt=rec)
            if g!=base:
                rc,trace,retry=g.measured(values(k,21),values(p,22))
                need(rc==1 and rec['blocks']==trace[178],'replay')
                stat.update(mode=g.mode,retry=retry)
            receipts.append(stat)
        mut=0
        for row in range(4):
            for col in range(22):
                for delta in (-1,1):
                    if p[row][col]+delta<0:
                        continue
                    q=[list(x) for x in p]
                    q[row][col]+=delta
                    try:
                        modes[1].verify(src,propose(h,q),expected=h)
                    except ValueError:
                        mut+=1
                    else:
                        raise RuntimeError('mutation accepted')
        need(len(set(q['receipt']['trace'] for q in receipts))==1,'trace')
        speed=timings([base]+modes,k,p)
        result=dict(receipts=receipts,mutations=mut,program=base.meta['program'],bin=base.meta['binary'],
                base_loop=base.receipt['binary'],fast_loop=modes[0].audit_lib['binary'],times=speed,
                source_pins={n:sha((ROOT/n).read_bytes()) for n in ['native.json','optimized.json']})
    return result


def compare(record,expected):
    # Timings, architecture and binary code are environment-dependent.
    for field in ('receipts','mutations','source_pins'):
        need(record[field]==expected[field],field)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--lib',type=Path,default=ROOT)
    parser.add_argument('--translated',action='store_true')
    args=parser.parse_args()
    from study import fixtures
    ref=json.loads((ROOT/'native.json').read_bytes())['facts']
    result=experiment(fixtures(),ref['proposal'],expected=ref['verification']['counts'],
                      folder=args.lib,translated=args.translated)
    print(json.dumps(result,sort_keys=True,indent=2))
