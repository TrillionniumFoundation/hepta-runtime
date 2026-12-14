"""Enumerate every open cell and singleton, including first-index ties."""
from ray_geometry import Unresolved

def enumerate_cells(rows,groups,limit):
    if 2*len(groups)+3>limit:raise Unresolved('cell/point budget')
    current=[r['old'] for r in rows]
    yield dict(kind='endpoint',alpha_exact='0'),tuple(current)
    left=dict(kind='endpoint',alpha_exact='0');left_upper=0
    for index,group in enumerate(groups):
        right=dict(kind='event',event_index=index,symbolic_expression=list(group['key']))
        yield dict(kind='open_cell',left=left,right=right,
            certified_nonempty_gap=[str(left_upper),str(group['lower'])]),tuple(current)
        boundary=current.copy()
        for event in group['events']:
            i=event['state']
            if current[i]!=event['before']:raise Unresolved('event sweep left action disagreement')
            boundary[i]=event['at']
        yield dict(kind='event_point',event_index=index,symbolic_expression=list(group['key']),
            exact_first_index_nonterminal_tie=True),tuple(boundary)
        for event in group['events']:current[event['state']]=event['after']
        left=right;left_upper=group['upper']
    yield dict(kind='open_cell',left=left,right=dict(kind='endpoint',alpha_exact='1'),
        certified_nonempty_gap=[str(left_upper),'1']),tuple(current)
    if current!=[r['new'] for r in rows]:raise Unresolved('event sweep final endpoint disagreement')
    yield dict(kind='endpoint',alpha_exact='1'),tuple(current)
