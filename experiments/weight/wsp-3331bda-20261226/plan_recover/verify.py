"""Verify the process log and fault coverage independently from the filesystem controller."""
from collections import Counter
from pathlib import Path
import argparse
from copy import deepcopy
from engine import reference,require,controls,Ops,BASE
from run import source,summary,CASES
from schema_probe import encode,sha,RUNTIME
from journal import decode,PATCH,RESTORE,READ,OPEN

FAULTS={'foreign':5,'corrupt':5,'partial':5,'chain':4,'handle':6,'intent':7,'undo_data':5,'undo_link':6}
# Each observed action has a definite source (stage, patch count, restore count).
CONTRACT={10:(1,0,0),11:(2,1,0),12:None,13:(5,1,0),14:(5,1,1),
          15:(6,1,1),16:(7,1,1),17:(8,0,0)}


def verify_row(group,case):
    label,stage,retries,damage,verdict=case
    require(group['label']==label and group['outcome']==verdict and group['unchanged'] is True,'case')
    entries=group['records']
    actual=[]
    stats=Counter()
    actions=[]
    for j,(r,cut) in enumerate(zip(entries,[stage,*retries,'none','none'],strict=True)):
        require(r['mode']==('stage' if j==0 else 'recover') and r['cut']==cut,'phase')
        writes=backs=reads=drops=0
        if cut.startswith('lost_'):
            drops=1
        require(r['code']==(77 if drops else 0 if cut=='none' else 73),'exit')
        require((r['status']=='exit')==(cut!='none'),'abnormal status')
        if cut!='none':
            require(not r['complete_controls'],'abrupt')
        expected_status='exit'
        if j==0:
            require(not r['trace'],'cannot recover while staging')
            writes=int(cut not in ('prepared','issued'))
            reads=1+int(cut in ('validated','none'))
            if cut=='none':
                expected_status='staged'
        else:
            require(r['trace'],'missing action')
            if cut=='none':
                require(r['complete_controls'].get('action')==len(r['trace']),'HIA count')
            for index,(op,facts) in enumerate(r['trace']):
                require(reference('action',*facts)==op,'unexpected control')
                actual.append((op,facts[:3]))
                actions.append(op)
                if op==-1:
                    require(verdict=='quarantine' and len(r['trace'])==1,'failure case')
                    require(facts[9]==int(j==len(entries)-1),'blocked recheck')
                    if damage in FAULTS:
                        require(not facts[FAULTS[damage]],'failure signal')
                    elif damage=='duplicate':
                        require(facts[:3]==[2,2,0],'duplicate')
                    else:
                        require(facts[:3]==[2,0,0] and label=='issued','ambiguous issue')
                    expected_status='quarantine'
                else:
                    require(facts[3:]==[1]*6+[0],'untrusted action')
                    need=CONTRACT[op]
                    if need:
                        require(tuple(facts[:3])==need,'source')
                    else:
                        require(facts[:3] in ([3,1,0],[4,1,0]),'undo source')
                    backs+=int(op==13)
                    reads+=2*int(op in (15,16))+int(op in (10,17))
                    if op in (15,16,17) and cut=='none':
                        require(index==len(r['trace'])-1,'terminal action')
                        expected_status={15:'restored',16:'confirmed',17:'unchanged'}[op]
        require(r['status']==expected_status,'outcome')
        predicted={PATCH:writes,RESTORE:backs,READ:reads,OPEN:reads,'dropped':drops}
        require(r['rpc']=={k:v for k,v in predicted.items() if v},'RPC accounting')
        stats.update(r['rpc'])
    require(entries[-1]['status']==verdict,'final verdict')
    require(stats[PATCH]<=1 and stats[RESTORE]<=stats[PATCH],'repeated write')
    if verdict=='confirmed':
        require(stats[PATCH]==stats[RESTORE]==1,'write counts')
        expected=[]
        if stage in ('lost_patch','patch_reply','patch_draft'):
            expected.append(11)
        expected.extend([12,13])
        if any(c in ('lost_restore','restore_reply','restore_draft') for c in retries):
            expected.append(14)
        expected.append(15)
        if 'verified' in retries:
            expected.append(15)
        if 'closed' in retries:
            expected.append(16)
        expected.append(16)
        require(actions==expected,'recovery ordering')
    elif verdict=='unchanged':
        require(actions==[10,17,17] and not stats[PATCH],'no patch')
    else:
        require(actions==([12,13,-1,-1] if retries else [-1,-1]),'quarantine ordering')
    return stats


def canonical_rows(doc):
    # A failed directory walk stops at the first corrupt entry. Only in these
    # two cases is there also another complete entry with a random ordering.
    rows=deepcopy(doc['rows'])
    for row in rows:
        name=row['label']
        if name not in ('undo_data','undo_link'):
            continue
        data_fault=name=='undo_data'
        last=row['records'][-2:]
        require(last[0]['complete_controls']==last[1]['complete_controls'],'scan reordering')
        for r in last:
            ctrl=r['complete_controls']
            require(ctrl['word'] in (1,2) and ctrl['equal']==ctrl['word']+int(data_fault),'scan counts')
            # Report the canonical counts with the failed inverse entry first.
            ctrl.update(word=1,equal=1+int(data_fault))
    return rows


def verify(doc,native=True):
    require(doc['controls']==controls(Ops(BASE,None)) and doc['sources']==source(),'integrity')
    prog=doc['program']
    require(prog['source']==sha((BASE/'recover.hia').read_bytes()),'source')
    require(doc['runtime']==(RUNTIME if native else None) and doc['activation'] is False,'scope')
    if native:
        require(prog['program']=='f82028b1de206e34f17f758266dc548aac02e614275866455f999079b7bb3c84'
                and prog['binary']=='9dbe04364491726c012daba8c7b50bc4010107b17f2f6b3c657f4a99ec817ee8',
                'native kernel')
    else:
        require(prog['binary'] is None,'reference only')
    events=Counter()
    for g,c in zip(doc['rows'],CASES,strict=True):
        events.update(verify_row(g,c))
    require(doc['summary']==summary(doc['rows']),'summary')
    require(events==Counter({PATCH:23,RESTORE:16,READ:97,OPEN:97,'dropped':10}),'total')
    return sha(encode(canonical_rows(doc)))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('receipt',type=Path)
    p.add_argument('--reference',type=Path)
    p.add_argument('--local',action='store_true')
    a=p.parse_args()
    raw=a.receipt.read_bytes()
    result=decode(raw)
    require(raw==encode(result)+b'\n','canonical form')
    fingerprint=verify(result,not a.local)
    if a.reference:
        ref=decode(a.reference.read_bytes())
        require(fingerprint==verify(ref,False) and canonical_rows(result)==canonical_rows(ref),'native/reference divergence')
    print('receipt',sha(raw),'rows',fingerprint,result['summary'])
