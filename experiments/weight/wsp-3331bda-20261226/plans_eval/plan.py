"""One-pass planner transcript and controls, bound to immutable public observations."""
from hashlib import sha256
from pathlib import Path
import json,random
ROOT=Path(__file__).resolve().parent
PIN='4faff5c2bd9de91d65e14b1f80e44253e0e0a01139f6d1e00b4d13fa45740df1'
OPS=('keep','align_one','response_one','rank_one')
# Direct choices recorded before running the executor, in the published order.
DECISIONS=(1,3,1,2,0,3,2,1,1,0,0,2,2,1,1,2)
def observations():
    data=(ROOT.parent/'plan_runtime/observations.json').read_bytes()
    assert sha256(data).hexdigest()==PIN
    cards=json.loads(data)
    assert len(cards)==len(DECISIONS)==16 and all(tuple(x['tools'])==OPS for x in cards)
    return cards
def bind(o,op):
    assert op in o['tools']
    return dict(v=1,observation=o['observation'],parent=o['parent'],steps=[dict(op=op)])
def heuristic(f):
    if not f['changed_rows']:return 'keep'
    if f['trusted_pair']:return 'align_one'
    if len(f['direct_residual_channels'])>=2:return 'rank_one'
    return 'response_one'
def typed(f):
    if not f['changed_rows']:return 'keep'
    if f['direct_residual_rank']==1 and 0 in f['direct_residual_channels'] and not f['protected_changed']:
        return 'rank_one'
    if f['trusted_pair']:return 'align_one'
    if f['direct_residual_rank']>=2 or len(f['direct_residual_channels'])>1:return 'keep'
    return 'response_one'
def plans():
    obs=observations()
    choices={'gpt':[OPS[i] for i in DECISIONS],'menu':[heuristic(o['features']) for o in obs],
             'typed':[typed(o['features']) for o in obs]}
    for k in OPS:choices[k]=[k]*len(obs)
    rng=random.Random(188379)
    choices['uniform']=[rng.choice(OPS) for o in obs]
    choices['shuffled']=list(choices['gpt'])
    rng.shuffle(choices['shuffled'])
    return {k:[bind(o,op) for o,op in zip(obs,v,strict=True)] for k,v in choices.items()}
if __name__=='__main__':
    for key,value in plans().items():
        data=json.dumps(value,sort_keys=True,separators=(',',':')).encode()
        print(key,sha256(data).hexdigest())
        if key=='gpt':
            with (ROOT/'proposal.json').open('xb') as f:f.write(data)
