"""Check published records or reproduce the full reference controller and compare it to native."""
from pathlib import Path
from collections import Counter
from shared import (HERE,ROOT,TOOLS,PIN,RUNTIME,require,wire,digest,sha,decode,
                    zlib,repair,qualify,Q,math)
from run_study import sources,summary,study,PROPOSAL,OBS
from operations import Rules,controls,Engine
from cards import parse,proposal
import argparse,json


GROUPS=('gpt',*TOOLS,'faults')


def groups(folder=HERE):
    return {g:decode((folder/(g+'.json')).read_bytes()) for g in GROUPS}


def package(folder=HERE):
    meta=decode((folder/'result.json').read_bytes())
    key=meta.pop('raw_receipt')
    checks=meta.pop('files')
    for name,pin in checks.items():
        require(sha((folder/name).read_bytes())==pin,'entry '+name)
    meta['records']=groups(folder)
    require(digest(meta)==key,'receipt digest')
    return meta


def publish(data,folder):
    docs=data['records']
    meta={k:v for k,v in data.items() if k!='records'}
    meta.update(raw_receipt=digest(data),files={})
    for name in GROUPS:
        content=wire(docs[name])+b'\n'
        require(len(content)<90000,'file size')
        filename=name+'.json'
        meta['files'][filename]=sha(content)
        with (folder/filename).open('xb') as f:
            f.write(content)
    with (folder/'result.json').open('x') as f:
        json.dump(meta,f,sort_keys=True,indent=2)
        f.write('\n')
    require(package(folder)==data,'published reconstruction')


def row_checks(row):
    last=0
    seen=[]
    for event,state in row['trajectory']:
        require(Rules.transition(last,event)==state and state>=0,'trajectory')
        seen.append(event)
        last=state
    require(last in (9,10,11),'not terminal')
    require((last==9)==bool(row['words']) and (last==11)==(row['reason']=='keep'),'terminal')
    if row['words']:
        require(1<=row['words']<=126 and row['restored'] is True,'restore')
        require(row['recovery']==row['parent'] and row['candidate']!=row['parent'],'recovery hash')
        require(seen[-2:]==[9,10] and 5 in seen,'recovery order')
    else:
        require(row['restored'] is None and not row['admitted'] and row['after'] is None,'preflight')
    before=row['before']
    after=row['after']
    require(row['parent']==before['bound'],'source')
    for observation in (before,after):
        if not observation:
            continue
        require(0<=observation['wrong']<=64 and 0<=observation['flips']<=64,'guard')
        require(len(observation['laws'])==2,'laws')
        for law in observation['laws']:
            require(abs(law['J']-(law['mean']-law['cvar']/4-law['calls']/100))<1.e-12,'objective')
            require(0<=law['submit']<=1 and 1<=law['calls']<=7 and law['fee']>=0,'legal metrics')
    if after:
        for j,(a,b) in enumerate(zip(before['laws'],after['laws'])):
            slack=Q*(b['J']-a['J'])-row['gains_q36'][j]
            require(-.001<=slack<=1.001,'printed gain')
        complete=int(all(m['submit']==1 for m in after['laws']))
        gate=Rules.gate(int(after['bound']==row['candidate']),64,16,before['wrong'],after['wrong'],
                        after['flips'],complete,*row['gains_q36'],1)
        require(gate==row['mask'],'quality')
        require((gate==0)==(7 in seen),'provisional decision')
    require(row['admitted']==(row['reason']=='verified')==(7 in seen and 8 not in seen and last==9),
            'false admission')
    if row['admitted']:
        require(after and row['mask']==0 and row['words']>0,'provisional only')


def check(meta):
    require(meta['fixture']==PIN and meta['runtime']==RUNTIME and meta['activated'] is False,'scope')
    require(meta['sources']==sources(),'sources')
    require(meta['observations']==sha((HERE/'observations.json').read_bytes())==OBS,'cards')
    require(meta['abi']==controls(Engine()),'abi')
    programs=meta['programs']
    require(set(programs)=={'plan','response','dispatch','repair','rank'},'bound programs')
    kernels={'plan':'plan_runtime/plan.hia','dispatch':'circuit_dispatch/dispatch.hia',
             'repair':'circuit_repair/repair.hia','rank':'native_rank1/rank.hia',
             'response':'adaptive/mixed.hia'}
    for name,path in kernels.items():
        record=programs[name]
        require(record['source']==meta['sources'][path] and len(record['program'])==len(record['binary'])==64,'kernel')
    require(programs['dispatch']['program']==repair.cd.PROGRAM and
            programs['rank']['binary']==qualify.ELF and programs['rank']['program']==qualify.CORE,'known builds')
    observations=decode((HERE/'observations.json').read_bytes())
    data=meta['records']
    require(set(data)==set(GROUPS),'group set')
    summary_table={}
    lookup={v['id']:v for v in observations}
    baseline={row['id']:row['before'] for row in data['keep']['rows']}
    require(len(baseline)==len(lookup)==16,'card count')
    for name in GROUPS:
        rows=data[name]['rows']
        for row in rows:
            row_checks(row)
            require(row['before']==baseline[row['id']] and row['parent']==lookup[row['id']]['parent'],'pair')
        summary_table[name]=summary(rows)
        if name=='faults':
            require(len({r['fault'] for r in rows})==len(rows)==20 and all(not r['admitted'] for r in rows),'faults')
            continue
        require(len(rows)==16,'table')
        plans=[]
        for j,(row,card) in enumerate(zip(rows,observations)):
            require(row['id']==card['id'] and row['op'] in TOOLS,'order')
            if name=='gpt':
                require(row==data[row['op']]['rows'][j],'tool replay')
            else:
                require(row['op']==name,'fixed method')
            plans.append(proposal(card,row['op']))
        require(digest(plans)==data[name]['proposals'],'plan binding')
    require(data['gpt']['proposals']==PROPOSAL,'fixed plan')
    rows=[row for group in data.values() for row in group['rows']]
    patched=sum(bool(row['words']) for row in rows)
    counts=meta['rea']
    require(patched==counts['patches']==counts['restores']==33,'patches')
    require(sum(r['words'] for r in rows)==counts['words']==533,'word count')
    require(counts['processes']==len(rows)+patched+1 and counts['reloaded']==patched-1,'restart')
    require(counts['opens']==188 and counts['reads']==2268,'reader')
    return summary_table


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--ingest',type=Path)
    p.add_argument('--fixture',type=Path)
    p.add_argument('--proposals',type=Path,default=ROOT/'plans_eval'/'proposal.json')
    args=p.parse_args()
    if args.ingest:
        raw=zlib.decompress(args.ingest.read_bytes())
        data=decode(raw)
        require(wire(data)==raw,'receipt encoding')
    else:
        data=package()
    counts=check(data)
    if args.fixture:
        reference=study(args.fixture,args.proposals,False)
        for k in ('records','calls','observations','fixture','sources','abi'):
            require(reference[k]==data[k],'native divergence '+k)
    if args.ingest:
        publish(data,HERE)
    print(json.dumps(dict(receipt=digest(data),counts=counts,rea=data['rea']),sort_keys=True))


if __name__=='__main__':
    main()
