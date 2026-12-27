"""Run the sealed single-use plan, the full four-op table and separate fault injections."""
from pathlib import Path
from collections import Counter
from shared import HERE,ROOT,TOOLS,RUNTIME,sha,digest,wire,decode,require,PIN,sys,zlib
from runtime import Session,Engine
from operations import controls
from cards import proposal
import tempfile,time,json,argparse
PUBLIC={
 'plan_runtime':'shared.py operations.py cards.py runtime.py grading.py plan_emit.py plan.hia run_study.py',
 'adaptive':'trial.py kernels.py identify.py mixed.hia',
 'circuit_dispatch':'run.py oracle.py dispatch.hia',
 'circuit_repair':'repair.py repair.hia',
 'native_rank1':'model.py qualify.py rpc.py rank.hia',
 'bridge':'stdio_local.py'}
PROPOSAL='c851eece89364653faa3afeaf9c62bf430c9fbbf2219310c7b0d67e342f1cada'
OBS='4faff5c2bd9de91d65e14b1f80e44253e0e0a01139f6d1e00b4d13fa45740df1'


def sources():
    return {folder+'/'+name:sha((ROOT/folder/name).read_bytes()) for folder,names in PUBLIC.items()
            for name in names.split()}


def inject(run):
    first=proposal(run.cards[0],'align_one')
    second=proposal(run.cards[1],'rank_one')
    malformed=dict(first,steps=[{'op':'align_one','score':1}])
    dup=wire(first).decode().replace('"v":1','"v":1,"v":1')
    cases=[
        ('reported_gain',0,dict(first,gain=100),'plan_fields'),
        ('instruction_argument',0,malformed,'grammar'),
        ('multiple_steps',0,dict(first,steps=first['steps']*2),'grammar'),
        ('duplicate',0,dup,'duplicate_key'),
        ('bool_version',0,dict(first,v=True),'version'),
        ('wrong_parent',0,dict(first,parent='0'*64),'parent'),
        ('wrong_obs',0,dict(first,observation='0'*64),'observation'),
        ('binding',0,first,'capability'),
        ('missing_pair',1,proposal(run.cards[1],'align_one'),'capability'),
        ('stale_word',0,first,'preimage'),
        ('protected',1,second,'site'),
        ('extra',0,first,'word_count'),
        ('interrupted',0,first,'after_stage'),
        ('wrong_word',0,first,'artifact_identity'),
        ('missing_holdout',0,first,'guard_count'),
        ('missing_edge',0,first,'missing_state'),
        ('wrong_score',0,first,'gate'),
        ('evidence_swap',0,first,'gate'),
        ('after_admit',0,first,'post_verdict'),
        ('retry',0,first,'recovery_retry')]
    rows=[]
    for name,index,item,expected in cases:
        value=run.case(index,item,name)
        require(value['reason']==expected and not value['admitted'],name)
        require((value['restored'] is True)==bool(value['words']),name)
        rows.append(value)
    return rows


def summary(rows):
    return dict(n=len(rows),attempted=sum(r['op']!='keep' for r in rows),
                patched=sum(bool(r['words']) for r in rows),passed=sum(r['admitted'] for r in rows),
                words=sum(r['words'] for r in rows),recoveries=sum(r['restored'] is True for r in rows),
                reasons=dict(Counter(r['reason'] for r in rows)))


def study(tape,proposals,native=True):
    if not __debug__:
        raise RuntimeError('enable assertions')
    raw=Path(proposals).read_bytes()
    require(sha(raw)==PROPOSAL,'unrecognized proposal')
    entries=decode(raw)
    require(wire(entries)==raw,'noncanonical')
    with tempfile.TemporaryDirectory() as folder:
        engine=Engine(folder if native else None)
        abi=controls(engine)
        context=Session(tape,engine,native)
        require(sha(wire(context.cards)+b'\n')==OBS,'observation seal')
        records={}
        for op in ('gpt',*TOOLS):
            seq=entries if op=='gpt' else [proposal(card,op) for card in context.cards]
            records[op]=context.run(seq)
            print(op,summary(records[op]['rows']),flush=True)
        for i,row in enumerate(records['gpt']['rows']):
            require(row==records[row['op']]['rows'][i],'unstable replay')
        fault=inject(context)
        records['faults']=dict(rows=fault)
        print('faults',summary(fault),flush=True)
        result=dict(fixture=PIN,sources=sources(),observations=OBS,programs=engine.backend,abi=abi,
                    calls=dict(engine.calls),runtime=RUNTIME if native else None,rea=dict(context.counts),
                    records=records,activated=False)
        return result


def main():
    p=argparse.ArgumentParser()
    p.add_argument('tape',type=Path)
    p.add_argument('proposals',type=Path)
    p.add_argument('out',type=Path)
    p.add_argument('--reference',action='store_true')
    ns=p.parse_args()
    begin=time.perf_counter_ns()
    item=study(ns.tape,ns.proposals,not ns.reference)
    item['elapsed_ns']=time.perf_counter_ns()-begin
    raw=wire(item)
    with ns.out.open('xb') as f:
        f.write(zlib.compress(raw,9))
    print(json.dumps(dict(bytes=ns.out.stat().st_size,digest=sha(raw),rea=item['rea'],abi=item['abi'])))


if __name__=='__main__':
    main()
