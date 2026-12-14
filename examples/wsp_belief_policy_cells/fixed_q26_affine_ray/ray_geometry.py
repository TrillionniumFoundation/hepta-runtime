"""Complete argmax events on one fixed real B ray; no candidate rounding."""
from fractions import Fraction as F
from certified_log import LogBounds,Unresolved

def endpoint_action(row,z,logs):
    c=row['c'];best=row['nonterminal']
    if c>=1:return best
    if c==0:return best if z==0 else 5 if z>0 else 4
    lo,hi=logs.threshold(c)
    if z>hi:return 5
    if z< -hi:return 4
    if abs(z)<=lo:return best
    return None

def transition_counts(rows):
    answer={}
    for r in rows:
        key=str(r['old'])+'->'+str(r['new'])
        answer[key]=answer.get(key,0)+1
    return answer

def event_records(rows):
    events=[]
    for r in rows:
        old,new=r['old'],r['new'];c,a,b=r['c'],r['a'],r['b'];nt=r['nonterminal']
        if old==new:continue
        if b==0 or c>=1:raise Unresolved('different endpoints on constant-action state')
        if c==0:signs=[0]
        elif old in (4,5) and new in (4,5):signs=[-1,1]
        elif old in (4,5) and new==nt:signs=[-1 if old==4 else 1]
        elif old==nt and new in (4,5):signs=[-1 if new==4 else 1]
        else:raise Unresolved('unsupported endpoint action transition')
        for sign in signs:
            if sign==0:
                before,after=(4,5) if b>0 else (5,4)
                q=None;scale=F(0);shift=-a/b;key=('rational',str(shift))
            else:
                before,after=((4,nt) if sign<0 else (nt,5)) if b>0 else ((nt,4) if sign<0 else (5,nt))
                q=(1+c)/(1-c);scale=F(sign)/b;shift=-a/b
                key=('log',str(q),str(scale),str(shift))
            events.append(dict(state=r['index'],before=before,after=after,at=nt,
                sign=sign,q=q,scale=scale,shift=shift,key=key))
    return events

def event_interval(event,logs):
    if event['q'] is None:return event['shift'],event['shift']
    lo,hi=logs.log(event['q'])
    a=event['scale']*lo+event['shift'];b=event['scale']*hi+event['shift']
    return min(a,b),max(a,b)

def certify(rows,levels,cost,limits,expected_transitions):
    if transition_counts(rows)!=expected_transitions:raise Unresolved('retained endpoint transition counts')
    caches={};endpoint_level=None;endpoint_proof=None
    for level,(bits,terms) in enumerate(levels):
        logs=LogBounds(bits,terms,cost,limits['log_series_terms']);caches[level]=logs
        proofs=[];pending=0
        for row in rows:
            pair=[]
            for alpha,wanted in ((0,row['old']),(1,row['new'])):
                if cost['endpoint_classifications']>=limits['endpoint_classifications']:raise Unresolved('endpoint classification budget')
                cost['endpoint_classifications']+=1
                action=endpoint_action(row,row['a']+alpha*row['b'],logs)
                if action is None:pending+=1
                elif action!=wanted:raise Unresolved('ideal/machine endpoint action differs at '+str(row['index']))
                pair.append(action)
            proofs.append(dict(state=row['index'],actions=pair))
        if not pending:endpoint_level=level;endpoint_proof=proofs;break
    if endpoint_level is None:raise Unresolved('endpoint log comparison unresolved')
    events=event_records(rows);cost['individual_events']=len(events)
    if len(events)>limits['individual_events']:raise Unresolved('tight event budget')
    combined={}
    for event in events:combined.setdefault(event['key'],[]).append(event)
    groups=[]
    for key,items in sorted(combined.items()):
        if len({x['state'] for x in items})!=len(items):raise Unresolved('multiple same-state coincident events')
        groups.append(dict(key=key,events=items))
    ordered=None;ordering_level=None
    for level in range(endpoint_level,len(levels)):
        if level not in caches:
            bits,terms=levels[level];caches[level]=LogBounds(bits,terms,cost,limits['log_series_terms'])
        logs=caches[level];candidate=[]
        for group in groups:
            lo,hi=event_interval(group['events'][0],logs)
            candidate.append(dict(**group,lower=lo,upper=hi))
        candidate.sort(key=lambda x:(x['lower'],x['upper'],x['key']))
        if (all(0<x['lower']<=x['upper']<1 for x in candidate)
                and all(a['upper']<b['lower'] for a,b in zip(candidate,candidate[1:]))):
            ordered=candidate;ordering_level=level;break
    if ordered is None:raise Unresolved('event order or endpoint separation unresolved')
    cost['unique_events']=len(ordered)
    certificate=dict(endpoint_level=endpoint_level,ordering_level=ordering_level,
        endpoint_actions=endpoint_proof,endpoint_transition_counts=expected_transitions,
        individual_events=len(events),unique_events=len(ordered),
        merged_events_have_identical_symbolic_expressions=True,
        log_bounds=[caches[k].certificate() for k in sorted(caches)],
        groups=[dict(index=i,key=list(g['key']),lower_exact=str(g['lower']),upper_exact=str(g['upper']),
            events=[{k:e[k] for k in ('state','before','at','after','sign')} for e in g['events']])
            for i,g in enumerate(ordered)])
    return ordered,certificate
