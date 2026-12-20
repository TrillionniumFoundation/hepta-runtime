"""Exact saved-policy DAG attribution. Forward occupancy is counted as new DP."""
from fractions import Fraction as F
TERMINAL=(0,4,5)

def need(v,m):
    if not v:raise ValueError(m)

def occupancy(law,actions,root,c):
    n=law['n'];need(len(actions)==n and 0<=root<n,'occupancy extent')
    c['occupancy_DP_passes']=c.get('occupancy_DP_passes',0)+1
    d=[F(0)]*n;d[root]=F(1);terminal_mass=F(0)
    for i,a in enumerate(actions):
        c['occupancy_DP_rows']=c.get('occupancy_DP_rows',0)+1
        need(type(a)is int and 0<=a<6 and law['masks'][i][a],'legal saved action')
        need(0<=d[i]<=1,'acyclic visit probability')
        if a in TERMINAL:terminal_mass+=d[i]
        else:
            row=law['edges'][i][a]
            need(row and sum((p for p,_,_ in row),F(0))==1,'normalized row')
            for p,ch,fee in row:
                need(i<ch<n and p>=0 and fee>=0,'DAG edge')
                d[ch]+=d[i]*p;c['occupancy_edge_updates']=c.get('occupancy_edge_updates',0)+1
    need(terminal_mass==1,'unit termination mass')
    return d

def action_parts(law,i,a,v):
    """Terminal payoff, negative expected edge fee, baseline continuation value."""
    need(law['masks'][i][a],'legal component action')
    if a in TERMINAL:return law['rewards'][i][a],F(0),F(0)
    row=law['edges'][i][a]
    return F(0),-sum((p*f for p,_,f in row),F(0)),sum((p*v[ch] for p,ch,_ in row),F(0))

def decompose(law,old_actions,new_actions,old_values,new_values,root,c):
    n=law['n'];need(all(len(x)==n for x in (old_actions,new_actions,old_values,new_values)),'all-state extent')
    for acts,vs in ((old_actions,old_values),(new_actions,new_values)):
        for i,v in enumerate(vs):
            need(sum(action_parts(law,i,acts[i],vs),F(0))==v,'saved Bellman equality')
            c['saved_Bellman_rows_checked']=c.get('saved_Bellman_rows_checked',0)+1
    old_d=occupancy(law,old_actions,root,c);new_d=occupancy(law,new_actions,root,c)
    rows=[];total=[F(0)]*3
    for i in range(n):
        a=action_parts(law,i,old_actions[i],old_values);b=action_parts(law,i,new_actions[i],old_values)
        parts=tuple(y-x for x,y in zip(a,b));adv=sum(parts,F(0))
        need(adv==sum(b,F(0))-old_values[i],'baseline advantage equality')
        if old_actions[i]==new_actions[i]:need(adv==0 and all(x==0 for x in parts),'unchanged action zero')
        weighted=tuple(new_d[i]*x for x in parts);total=[x+y for x,y in zip(total,weighted)]
        rows.append({'old_visit':old_d[i],'new_visit':new_d[i],'advantage':adv,'parts':parts,'weighted_parts':weighted,'contribution':new_d[i]*adv})
        c['advantage_rows']=c.get('advantage_rows',0)+1
    delta=new_values[root]-old_values[root];need(sum(total,F(0))==delta,'exact full performance difference')
    c['exact_root_identities']=c.get('exact_root_identities',0)+1
    return rows,tuple(total),delta
