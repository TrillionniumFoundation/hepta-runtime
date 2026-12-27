"""Issue observations. The input tape and validation records stay outside the agent channel."""
from dataclasses import dataclass
from pathlib import Path
from shared import (require,wire,sha,decode,digest,load,TOOLS,CONTRACT,PIN,
                    trial,model,anchor,probes,labels,damage,random,F,sys)


@dataclass(frozen=True)
class Evidence:
    before:bytes
    reference:bytes|None
    expected:str|None
    calibration:tuple
    teacher:tuple
    orthogonal:tuple


def rank(rows):
    basis={}
    for row in rows:
        v=list(map(F,row))
        for index,line in basis.items():
            k=v[index]
            v=[x-k*y for x,y in zip(v,line)]
        if any(v):
            j=next(i for i,value in enumerate(v) if value)
            basis[j]=[x/v[j] for x in v]
    return len(basis)


def difference(e,stored):
    actual=probes(trial.parse(stored))
    return [[x-y for x,y in zip(t,row,strict=True)] for t,row in zip(e.orthogonal,actual,strict=True)]


def features(e,stored):
    measured=labels(trial.parse(stored),e.calibration[:32])
    ref=e.teacher[:32]
    channels=[j for j in range(4) if any(a[0][j]!=b[j] for a,b in zip(measured,ref))]
    changes=sum(tuple(a[0])!=b for a,b in zip(measured,ref))
    direct=difference(e,stored)
    protected=any(sum(t*model.sign(k,j) for k,t in enumerate(row))!=0
                  for row in direct for j in range(0,48,8))
    from identify import pick
    flips=sum(y!=pick(b,mask) for (_,y),b,(_,mask) in zip(measured,ref,e.calibration[:32],strict=True))
    return dict(tensors=trial.SHAPES,precision='F64',max_words=126,trusted_pair=e.reference is not None,
                query_rows=32,extra_queries=2,orthogonal_rows=64,changed_rows=changes,
                affected_channels=channels,action_flips=flips,
                direct_residual_channels=[i for i,row in enumerate(direct) if any(row)],
                direct_residual_rank=rank(direct),protected_changed=protected)


def card(e,stored):
    require(stored==e.before,'wrong_parent')
    parent=sha(stored)
    binding=digest(dict(contract=CONTRACT,fixture=PIN,calibration=digest(e.calibration),
                        target=digest(e.teacher),orthogonal=digest(e.orthogonal),
                        reference=None if e.reference is None else sha(e.reference),expected=e.expected))
    item=dict(id=digest([binding,parent])[:12],parent=parent,contract=binding,
              tools=list(TOOLS),features=features(e,stored))
    return dict(item,observation=digest(item))


def instances(data):
    w=data['w']
    teacher=tuple(tuple(a) for a,y in data['teacher'])
    cal=tuple((tuple(x),tuple(mask)) for x,mask in data['cal'])
    matrix=tuple(tuple(r) for r in probes(w))
    expected=sha(trial.serialize(w))
    paired=anchor(w)
    order=list(range(16))
    random.Random(63872991).shuffle(order)
    for i in order:
        trusted=i in (0,1,2,3,4,5,12,14)
        yield Evidence(trial.serialize(damage(w,i)),paired if trusted else None,
                       expected if trusted else None,cal,teacher,matrix)


def observe(tape):
    items=[card(e,e.before) for e in instances(load(tape))]
    require(len({v['id'] for v in items})==len({v['parent'] for v in items})==16,'duplicate identity')
    return items


def proposal(obs,op):
    require(op in TOOLS,'unknown opcode')
    return dict(v=1,observation=obs['observation'],parent=obs['parent'],steps=[dict(op=op)])


def parse(item,obs):
    if type(item) in (str,bytes):
        item=decode(item)
    require(type(item) is dict and set(item)=={'v','observation','parent','steps'},'plan_fields')
    require(type(item['v']) is int and item['v']==1,'version')
    seq=item['steps']
    require(type(seq) is list and len(seq)==1 and type(seq[0]) is dict and set(seq[0])=={'op'},'grammar')
    name=seq[0]['op']
    require(type(name) is str and name in TOOLS,'opcode')
    for key in ('parent','observation'):
        require(type(item[key]) is str and item[key]==obs[key],key)
    return TOOLS.index(name)


if __name__=='__main__':
    with Path(sys.argv[2]).open('xb') as f:
        f.write(wire(observe(sys.argv[1]))+b'\n')
