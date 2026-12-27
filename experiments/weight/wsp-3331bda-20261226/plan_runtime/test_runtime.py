import json,unittest,copy,itertools
from pathlib import Path
from cards import proposal,parse
from runtime import Lifecycle
from operations import Engine,Rules
from shared import HERE,ROOT,TOOLS,sha,wire,decode,Q,F
from verify_run import check,package,row_checks,PROPOSAL,OBS
from submit import load_plans
from grading import statistic
from plan_emit import generate


class Tests(unittest.TestCase):
    def setUp(self):
        self.cards=decode((HERE/'observations.json').read_bytes())

    def test_instructions(self):
        for j,key in enumerate(TOOLS):
            command=proposal(self.cards[0],key)
            self.assertEqual(parse(command,self.cards[0]),j)
            for field in ['gain','allowed','address','tensor','bytes','target','weights']:
                with self.assertRaises(ValueError):
                    parse(dict(command,**{field:0}),self.cards[0])
                with self.assertRaises(ValueError):
                    parse(dict(command,steps=[dict(op=key,**{field:0})]),self.cards[0])
            for bad in (True,1.,'1',None,0):
                with self.assertRaises(ValueError):
                    parse(dict(command,v=bad),self.cards[0])
            with self.assertRaises(ValueError):
                parse(command,self.cards[1])

    def test_external(self):
        raw=(ROOT/'plans_eval'/'proposal.json').read_bytes()
        self.assertEqual(sha(raw),PROPOSAL)
        self.assertEqual(sha((HERE/'observations.json').read_bytes()),OBS)
        entries=load_plans(raw,self.cards)
        bad=raw.replace(b'"op":',b'"op":"keep","op":',1)
        for malformed in (b'',bad,b' '*32769,wire(entries[:15]),wire(entries[::-1]),wire(entries+[entries[0]])):
            with self.assertRaises(ValueError):
                load_plans(malformed,self.cards)

    def test_state_graph(self):
        visited=set()
        def walk(state,events):
            visited.add(state)
            successors={event:Rules.transition(state,event) for event in range(1,13)}
            next_edges={k:v for k,v in successors.items() if v>=0}
            self.assertLess(len(events),13)
            if not next_edges:
                self.assertIn(state,(9,10,11,12))
                if 5 in events:
                    self.assertIn(state,(9,12))
                    if state==9:
                        self.assertEqual(events[-2:],[9,10])
                        if 8 not in events:
                            self.assertIn(7,events)
                else:
                    self.assertIn(state,(10,11))
            for k,v in next_edges.items():
                walk(v,events+[k])
        walk(0,[])
        self.assertEqual(visited,set(range(13)))
        life=Lifecycle(Engine())
        with self.assertRaises(ValueError):
            life.move(7)
        self.assertEqual(life.state,0)

    def test_gate(self):
        good=[1,64,16,64,0,0,1,1,1,1]
        wrong=[0,63,15,0,1,1,0,0,0,0]
        for mask in range(1024):
            args=[b if mask>>j&1 else a for j,(a,b) in enumerate(zip(good,wrong))]
            self.assertEqual(Rules.gate(*args),mask)
        self.assertEqual((HERE/'plan.hia').read_bytes(),generate())

    def test_numeric_and_address(self):
        self.assertEqual(Rules.word(3,3,0,-1,126,1,2),0)
        self.assertEqual(Rules.word(3,3,1,-1,126,1,2),1)
        self.assertEqual(Rules.word(1,3,1,-1,2,1,2),0)
        self.assertEqual(Rules.word(2,3,1,1,1,1,2),0)
        self.assertEqual(Rules.word(2,3,1,-1,1,1,0x7ff8000000000000),0)
        self.assertEqual(Rules.word(2,3,1,-1,1,1,1),0)

    def test_partial_tail(self):
        payoff={F(-2):F(1,40),F(-1):F(3,40),F(1):F(9,10)}
        stats=statistic(payoff,F(3,2),F(1),F(1,10))
        self.assertEqual(stats['cvar'],F(3,2))
        self.assertEqual(stats['J'],stats['mean']-F(3,8)-F(3,200))

    def test_native_record(self):
        if not (HERE/'result.json').exists():
            self.skipTest('native receipt pending')
        x=package()
        check(x)
        row=x['records']['gpt']['rows'][0]
        for key,val in [('admitted',False),('restored',False),('mask',1),('trajectory',row['trajectory'][:-1])]:
            with self.assertRaises(ValueError):
                row_checks(dict(row,**{key:val}))


if __name__=='__main__':
    unittest.main()
