# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Structural tick bound for this explicitly bounded-loop profile.

Core admission precedes this check. Numeric iteration bounds are tied to
generate.py guards, not a general termination proof for arbitrary HIA.
"""
def successors(t):
    if t['op']=='jump':return [t['target']]
    if t['op']=='branch':return [t['then']['target'],t['else']['target']]
    return []

def analyze(document,bounds,target):
    fs={f['name']:f for f in document['functions']};cache={};active=set();used=set()
    def function(name):
        if name in cache:return cache[name]
        if name in active:raise ValueError('recursive call graph')
        active.add(name);f=fs[name];blocks={x['id']:x for x in f['blocks']}
        succ={k:successors(v['term']) for k,v in blocks.items()};pred={k:set() for k in blocks}
        for a,ss in succ.items():
            for d in ss:pred[d].add(a)
        entry=f['entry'];dom={k:({k} if k==entry else set(blocks)) for k in blocks}
        while True:
            new={entry:{entry}}
            for k in blocks:
                if k!=entry:new[k]={k}|(set.intersection(*(dom[x] for x in pred[k])) if pred[k] else set())
            if new==dom:break
            dom=new
        backs=[(a,d) for a,ss in succ.items() for d in ss if d in dom[a]];loops={}
        for a,h in backs:
            key=name+':'+h
            if key not in bounds:raise ValueError('unannotated backedge '+key)
            used.add(key);members=loops.setdefault(h,{h});todo=[a]
            while todo:
                k=todo.pop()
                if k in members:continue
                members.add(k);todo.extend(pred[k])
        ls=list(loops.values())
        for i,a in enumerate(ls):
            for d in ls[i+1:]:
                if a&d and not(a<=d or d<=a):raise ValueError('irreducible loop overlap')
        rem={k:[x for x in ss if (k,x) not in backs] for k,ss in succ.items()};seen=set();stack=set()
        def visit(k):
            if k in stack:raise ValueError('uncertified control cycle')
            if k in seen:return
            stack.add(k)
            for x in rem[k]:visit(x)
            stack.remove(k);seen.add(k)
        for k in blocks:visit(k)
        ticks=1;depth=1;rows=[]
        for k,v in blocks.items():
            visits=1
            for h,members in loops.items():
                if k in members:visits*=bounds[name+':'+h]+int(k==h)
            cost=len(v['ops'])+1
            for op in v['ops']:
                if op['op']=='call':
                    result=function(op['attrs']['function']);cost+=result['ticks'];depth=max(depth,1+result['depth'])
            ticks+=visits*cost;rows.append({'block':k,'visits_upper':visits,'ticks_per_visit_with_calls':cost})
        active.remove(name);cache[name]={'ticks':ticks,'depth':depth,'blocks':rows,'natural_loops':{h:sorted(m) for h,m in loops.items()}}
        return cache[name]
    answer=function(target)
    if used!=set(bounds):raise ValueError('unused or missing loop annotations')
    return {'method':'natural-loop inclusive bounds, sum all CFG branches, acyclic call costs',
            'target':target,'max_vm_ticks':answer['ticks'],'max_call_depth':answer['depth'],'functions':cache,
            'scope':'numeric iteration bounds require frozen typed-input guard derivation; not arbitrary HIA'}
