"""Counterexamples and replay checks in freshly owned, local synthetic directories."""
from contextlib import contextmanager
from pathlib import Path
from copy import deepcopy
from unittest.mock import patch
import tempfile,unittest
import journal
from engine import Ops,BASE,reference,controls
from emit import generate
from run import fresh
from transport import Replica
from journal import (A,B,Ledger,PATCH,RESTORE,inventory,FILE,request,decode,encode,lease,path)
from verify import verify,canonical_rows


@contextmanager
def saved():
    with tempfile.TemporaryDirectory(dir=BASE,prefix='isolated-') as d:
        root=Path(d)/'case'
        fresh(root)
        ops=Ops(root.parent,None)
        driver=Replica(root)
        ledger=Ledger(root,ops)
        ledger.append(1)
        ledger.append(2)
        token=driver(PATCH,**request(root))['artifact_id']
        ledger.append(3,token)
        ledger.append(5)
        back=driver(RESTORE,artifact_id=token)['artifact_id']
        cache=inventory(root)
        yield root,ops,cache/token,cache/back
        assert path(root).read_bytes()==A


def perturb(obj):
    """Change each leaf separately."""
    if type(obj) is dict:
        for k,v in obj.items():
            for replacement in perturb(v):
                yield dict(obj,**{k:replacement})
    elif type(obj) is list:
        for i,v in enumerate(obj):
            for replacement in perturb(v):
                yield [*obj[:i],replacement,*obj[i+1:]]
    elif type(obj) is str:
        yield obj+'x'
    elif type(obj) is bool:
        yield not obj
    elif type(obj) is int:
        yield obj+1
    else:
        yield 'invalid'


class Tests(unittest.TestCase):
    def test_program(self):
        self.assertEqual(generate(),(BASE/'recover.hia').read_bytes())
        self.assertEqual(controls(Ops(BASE,None)),dict(action=11520,edge=121,equal=9,word=384))

    def test_inventory(self):
        with saved() as (root,ops,a,b):
            self.assertEqual(Ledger(root,ops).inspect()[0],14)
            checked=0
            for slot in (a,b):
                p=slot/FILE
                content=p.read_bytes()
                for i in range(96):
                    p.write_bytes(content[:i]+bytes([content[i]^1])+content[i+1:])
                    self.assertEqual(Ledger(root,ops).inspect()[0],-1)
                    checked+=1
                p.write_bytes(content)
                m=slot/'manifest.json'
                raw=m.read_bytes()
                for altered in perturb(decode(raw)):
                    m.write_bytes(encode(altered))
                    self.assertEqual(Ledger(root,ops).inspect()[0],-1)
                    checked+=1
                m.write_bytes(raw)
            self.assertEqual(checked,228)
            self.assertEqual(Ledger(root,ops).inspect()[0],14)

    def test_corruption_order(self):
        for data_error in (True,False):
            for inverse_first in (True,False):
                with tempfile.TemporaryDirectory(dir=BASE,prefix='isolated-') as d:
                    root=Path(d)/'case'
                    fresh(root)
                    ops=Ops(root.parent,None)
                    ledger=Ledger(root,ops)
                    token,back=['wa1_'+s*64 for s in ('10' if inverse_first else '01')]
                    for phase in (1,2,3,5):
                        ledger.append(phase,token if phase==3 else None)
                    for k,parent,obj in [(token,None,B),(back,token,A)]:
                        slot=inventory(root)/k
                        slot.mkdir(parents=True)
                        rec=journal.manifest(root,k,parent)
                        if parent:
                            if data_error:
                                obj=B
                            else:
                                rec.update(parent_artifact_id='wa1_'+'f'*64)
                        (slot/FILE).write_bytes(obj)
                        (slot/'manifest.json').write_bytes(encode(rec))
                    inner=Ops(root.parent,None)
                    self.assertEqual(Ledger(root,inner).inspect()[0],-1)
                    scans=1 if inverse_first else 2
                    self.assertEqual(inner.calls,dict(action=1,edge=4,word=scans,equal=scans+int(data_error)))

    def test_parent_and_lease(self):
        with saved() as (root,ops,a,b):
            real=journal.read
            with lease(root):
                with self.assertRaises(BlockingIOError):
                    with lease(root):
                        pass
            with patch('journal.read',side_effect=lambda p,r:B if p==path(r) else real(p,r)):
                action,facts=Ledger(root,ops).inspect()
            self.assertEqual((action,facts[3]),(-1,0))
            self.assertEqual(Ledger(root,ops).inspect()[0],14)

    def test_prefixes(self):
        target={10:(8,0,0),11:(3,1,0),12:(5,1,0),13:(5,1,1),14:(6,1,1),15:(7,1,1)}
        def select(state):
            return reference('action',*state,*([1]*6),0)
        outcomes={}
        for s in range(10):
            for p in range(3):
                for r in range(3):
                    state=s,p,r
                    if select(state)<0:
                        continue
                    seen=[]
                    node=state
                    while select(node) in target:
                        self.assertNotIn(node,seen)
                        seen.append(node)
                        node=target[select(node)]
                    self.assertIn(select(node),(16,17))
                    self.assertLessEqual(sum(select(x)==13 for x in seen),1)
                    self.assertEqual(node[1],state[1])
                    self.assertEqual(node[1],node[2])
                    outcomes[state]=len(seen)
        self.assertEqual(len(outcomes),9)
        self.assertEqual(max(outcomes.values()),5)
        self.assertEqual(outcomes[(2,1,0)],5)

    def test_verifier(self):
        native=(BASE/'answer.json').exists()
        raw=(BASE/('answer.json' if native else 'local.json')).read_bytes()
        ref=decode(raw)
        verify(ref,native)
        yes=[r for r in ref['rows'] if r['outcome']=='confirmed']
        signatures=[{op for item in r['records'] for op,_ in item['trace']} for r in yes]
        self.assertEqual(sum(11 in s for s in signatures),5)
        self.assertEqual(sum(14 in s for s in signatures),3)
        self.assertEqual(sum({11,14}.isdisjoint(s) for s in signatures),7)
        for k in range(6):
            data=deepcopy(ref)
            item=data['rows'][3]['records'][1]
            if k==0:
                item['rpc'][RESTORE]+=1
            if k==1:
                item['trace'][0][1][4]=0
            if k==2:
                item['status']='confirmed'
            if k==3:
                item['trace']=item['trace'][1:]
            if k==4:
                item['code']=77
            if k==5:
                data['rows'][-1]['records'][-1]['complete_controls']['word']=3
            with self.assertRaises(ValueError):
                verify(data,native)


if __name__=='__main__':
    unittest.main()
