from fractions import Fraction as F
import json,unittest
from contamination import envelope,support,pool,vector,optimum
from radius import solve,prove
from shared import HERE,sha


def row(table,calls=F(1)):
    return dict(payoff=table,mean=sum(r*w for r,w in table.items()),calls=calls)


def point(r):
    return row({F(r):F(1)})


def score(batch):
    z=pool(batch)
    return support(z,optimum(z))


class Certificates(unittest.TestCase):
    def test_counterexample(self):
        change=row({F(-1,10):F(1,10),F(1,25):F(9,10)})
        zero=point(0)
        self.assertEqual(score([change])-score([zero]),F(1,1000))
        self.assertEqual(score([change,zero])-score([zero,zero]),-F(12,1000))

    def test_single(self):
        old=envelope([point(0)]*2)
        new=envelope([point(F(3,5)),point(F(-1,5))])
        report=solve(old,new)
        self.assertEqual(report['world_mass'],[[1,1.]])
        self.assertEqual(report['radius'],3/8)
        self.assertLess(report['trial_gain'],0)

    def test_interior(self):
        old=envelope([row({F(0):F(1)},F(5))]*3)
        physical=[row({-F(1,10):F(p,1000),F(0):1-F(p,1000)},F(c,100))
                  for p,c in ((52,198),(47,213),(51,174))]
        new=envelope(physical)
        report=solve(old,new)
        self.assertEqual(report['world_mass'],[[0,.6],[1,.4]])
        self.assertEqual(report['critical_candidate'],'3/50')
        self.assertEqual(report['radius'],5/9)
        self.assertEqual(report['n_interior'],1)
        self.assertEqual(report['ties'],2)
        b,_,x,_=old
        c,_,y,_=new
        trial=lambda cut,r,w: prove(b,x,c,y,sorted(c),{F(0):cut},r,F(0),w)
        good={0:F(3,5),1:F(2,5)}
        self.assertLess(trial(F(3,50),F(5,9),good)[1],0)
        for bad in [(F(0),F(5,9),good),(F(3,50),F(5,9),{1:F(1)}),
                    (F(3,50),F(5,9)+F(1,10**12),good),(F(3,50),F(5,9)-F(1,10**12),good)]:
            with self.assertRaises(ValueError):
                trial(*bad)

    def test_sweep(self):
        outcomes=[row({F(-1,10):F(p,100),F(1,7):1-F(p,100)}) for p in (1,6,85)]
        cuts=sorted([F(-1,7),F(1,10),F(1,3),F(-4),F(0)],reverse=True)
        for r in outcomes:
            self.assertEqual(vector(r,cuts),{t:support(r,t) for t in cuts})

    def test_pins(self):
        for parent,child in (('transfer','contamination'),('contamination','radius')):
            path=HERE/(child+'.json')
            if not path.exists():
                self.skipTest('record pending')
            report=json.loads(path.read_bytes())
            self.assertEqual(report[parent],sha((HERE/(parent+'.json')).read_bytes()))
            self.assertEqual(report['script'],sha((HERE/(child+'.py')).read_bytes()))


if __name__=='__main__':
    unittest.main()
