"""Fixed-law Fraction Bellman values and the predeclared four-root objective."""
from fractions import Fraction as F
from certified_log import Unresolved

def evaluate(graph,legal,actions,cost,limits):
    if len(graph)!=len(actions) or len(legal)!=len(actions):raise ValueError('graph/action extent')
    if cost['world_law_DP_passes']>=limits['world_law_DP_passes']:raise Unresolved('world-law DP budget')
    cost['world_law_DP_passes']+=1
    values=[F(0)]*len(actions)
    for i in reversed(range(len(actions))):
        if cost['DP_state_backups']>=limits['DP_state_backups']:raise Unresolved('state backup budget')
        cost['DP_state_backups']+=1
        action=graph[i][legal[i].index(actions[i])]
        total=action['reward']
        for p,child,fee in action['edges']:
            if cost['DP_edge_terms']>=limits['DP_edge_terms']:raise Unresolved('edge term budget')
            cost['DP_edge_terms']+=1
            total+=p*(values[child]-fee)
        values[i]=total
    return values

def contrast(values,baseline):
    delta=[x-y for x,y in zip(values,baseline,strict=True)]
    return delta,dict(root_delta_exact=str(delta[0]),negative=sum(x<0 for x in delta),
        positive=sum(x>0 for x in delta),zero=sum(x==0 for x in delta),
        minimum_exact=str(min(delta)),maximum_exact=str(max(delta)))

def objective(group_reports):
    if len(group_reports)!=4:raise ValueError('exactly four fixed world-law groups')
    feasible=all(r['negative']==0 for r in group_reports)
    mean=sum((F(r['root_delta_exact']) for r in group_reports),F(0))/4
    return feasible,mean
