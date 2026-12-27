"""CPU-only regressions, using the published receipt and regenerable inputs."""
import random,unittest
from readonly import (HERE,old,Golden,prepare,risk,table,curve,D,SHELL,R,Q,S,F,
                      EXTRA,sha,encode,math,struct,itertools,json)
from service_native import Dispatcher,consume,draw
from execute_native import TABLE,qualify
from generate import generate
from export_more import build as additional,records
from export import build,panel,snapshot
from memory import CTX


def no_bit():
    raise AssertionError("unexpected entropy request")


def exact_limits(tape):
    lo,hi=F(0),F(1)
    for label,atoms,knots in tape:
        assert sum(math.prod(a[3],start=F(1)) for a in atoms)==1
        for t,floor,ceil in knots:
            num=F(0)
            acc=0
            for abc,w,fee,p,c in atoms:
                num+=math.prod(p,start=F(1))*max(0,2*w+c-t)
                acc=Golden.atom(*abc,w,fee,ceil,acc)
            bound=min(F(1),num/(2-t))
            approx=Golden.cap(acc,floor)
            assert 0<=bound*Q-approx<=16*len(atoms)+8
            if label:
                lo=max(lo,1-bound)
            else:
                hi=min(hi,bound)
    return lo,hi


class Contracts(unittest.TestCase):
    def test_tree(self):
        record=dict(f=.13,tables=[[[.42,.58],[.19,.81]]]*6)
        valid=[([-1],0,0),([0],1,1),([1],1,.5)]
        self.assertEqual(4,len(prepare(dict(record,leaves=valid))))
        for leaves in [[],valid[1:],valid+valid,[((),1,0),([0],1,0)],
                       [([-2],0,1.25)],[([-2]*7,1,.01)],
                       [([-2],2,0)],[([2],0,.2)]]:
            with self.assertRaises(AssertionError):
                prepare(dict(record,leaves=leaves))

    def test_synthetic_bounds(self):
        rng=random.Random(636886)
        for i in range(48):
            n=i%3+1
            leaves=[(list(path),rng.randrange(2),str(F(rng.randrange(14),13)))
                    for path in itertools.product((-1,0,1),repeat=n)]
            channels=[[[rng.randrange(1,10000),rng.randrange(1,10000)] for _ in range(2)]
                      for _ in range(n)]
            f=[0,1,2.**-47,1-2.**-47,rng.random()][i%5]
            r=dict(f=f,tables=channels,leaves=leaves)
            tape=prepare(r)
            p=rng.random()
            lo,hi=exact_limits(tape)
            q,total,count,_=risk(Golden,tape,p,True)
            self.assertEqual(old.certificate(r,p),q)
            self.assertTrue(0<count<=total)
            self.assertEqual(lo>hi,q is None)
            trial=risk(Golden,tape,p,False)[0]
            if trial is not None:
                self.assertTrue(lo<=trial<=hi)

    def test_reject_unrepresentable_probability(self):
        # Zero fee, physically independent observation. Exact feasible set {1/3}.
        r=dict(f=0,tables=[[[2,1],[2,1]]],leaves=[([-1],0,0),([0],0,0),([1],1,0)])
        t=prepare(r)
        self.assertEqual(exact_limits(t),(F(1,3),F(1,3)))
        self.assertEqual(risk(Golden,t,.81,True)[0],F(1,3))
        self.assertIsNone(risk(Golden,t,.81,False)[0])

    def test_boundary_curve(self):
        rng=random.Random(115361)
        for x in [0,1,S,3*S]+[rng.randrange(3*S) for _ in range(150)]:
            term=F(1)
            for k in range(16,0,-1):
                term=1+term*x/(S*k)
            self.assertLessEqual(F(curve(x),S),(term-1)/(term+1))
        self.assertEqual(curve(-1),0)
        self.assertEqual(curve(3*S+1),0)
        a=math.tanh(.5*R)-2.**-17-1.e-12
        self.assertGreater(math.tanh(.5*R)-a,2.**-17)
        self.assertEqual(Golden.pick(math.ceil(a*S)+1,-2*S,-1,1),0)
        self.assertEqual(Golden.pick(math.ceil(a*S)-12,-2*S,-1,1),4)

    def test_shell(self):
        maximal=set()
        for v in itertools.product(range(5),repeat=3):
            if sorted(v) in ([0,0,4],[1,1,3],[1,2,2],[0,2,3]):
                maximal.add((max(v[:2]),min(v[:2]),v[2]))
        self.assertEqual(maximal,set(SHELL[:-1]))
        self.assertEqual(len(set(25*i+5*j+k for i,j,k in SHELL)),len(SHELL))
        rng=random.Random(65135)
        for _ in range(500):
            a,b,z=[rng.randrange(-S,S) for _ in range(3)]
            n=rng.randrange(1,4)
            direct=any(sum(bool(t) for t in (i,j,k))<=n and
                       curve(z+D[k])>=max(0,a-D[i],b-D[j])+(S>>17)
                       for u,v,k in SHELL for i,j in ((u,v),(v,u)))
            self.assertEqual(direct,bool(Golden.pick(a,b,z,n)))

    def test_guard(self):
        self.assertEqual(1,Golden.verify(2,2,4,4,S>>17,1))
        for args in [(3,2,4,4,S>>17,1),(2,2,4,5,S>>17,1),(2,2,4,4,(S>>17)-1,1),
                     (2,2,4,4,S>>17,0),(1,1,3,3,S>>17,1)]:
            self.assertEqual(0,Golden.verify(*args))
        self.assertEqual(Golden.decide(3,1,0,2),2)
        self.assertEqual(Golden.decide(3,3,1,2),5)
        self.assertEqual(Golden.decide(2,2,0,2),2)

    def test_draw(self):
        for i in range(65):
            n=0
            for j in range(64):
                bits=iter((j>>k)&1 for k in range(5,-1,-1))
                n+=draw(F(i,64),lambda:next(bits))
            self.assertEqual(n,i)
        with self.assertRaises(ValueError):
            draw(F(1,3),lambda:9)


class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data=build()
        more=additional()
        assert sha(data)==old.PIN and sha(more)==EXTRA
        cls.rows=json.loads(data[old.BYTES:])+json.loads(more)
        cls.source=data[:old.BYTES]
        cls.bank=table(old.parse(cls.source))[0]
        cls.d=Dispatcher.bind(Golden,cls.source,cls.bank)
        cls.out=json.loads((HERE/"result.json").read_bytes())

    def test_binding(self):
        self.assertEqual(self.source,snapshot())
        self.assertEqual(sha(self.bank),TABLE)
        self.assertEqual(len(self.bank),1016)
        with self.assertRaises(ValueError):
            Dispatcher.bind(Golden,self.source[:-1],self.bank)
        with self.assertRaises(ValueError):
            Dispatcher.bind(Golden,self.source,self.bank[::-1])
        with self.assertRaises(TypeError):
            self.d.bank[1][(3,-1)]=0

    def test_native(self):
        reply=self.out["receipt"]
        self.assertTrue(reply["native"])
        self.assertEqual(self.out["receipt_sha"],sha(encode(reply)))
        self.assertEqual(reply["checks"],qualify(Golden))
        self.assertEqual(reply["calls"],{"rea_model_session_open":2,"rea_model_session_read":20})
        self.assertEqual(generate(),(HERE/"dispatch.hia").read_bytes())
        for path,h in reply["sources"].items():
            self.assertEqual(sha((HERE/path).read_bytes()),h)
        for key,t in reply["benchmark"].items():
            for kind in ("cpu_us","wall_us"):
                self.assertEqual(len(t[kind]),11)
                self.assertEqual(sorted(t[kind])[5],t["median_"+kind])

    def test_decisions(self):
        receipt=self.out["receipt"]
        self.assertEqual(len(self.rows),92)
        for r,saved in zip(self.rows,receipt["records"],strict=True):
            exact=self.d.evaluate(r)
            inner=self.d.evaluate(r,False)
            self.assertEqual(inner["q"],saved["inner_q"])
            for k in ("actions","prior","verified","required"):
                self.assertEqual(inner[k],exact[k])
            for k in exact:
                if k!="records":
                    self.assertEqual(exact[k],saved[k])
            for actual,native in zip(exact["records"],saved["records"],strict=True):
                self.assertAlmostEqual(actual["margin"],native["margin"],delta=2.e-13)
                for k in actual:
                    if k!="margin":
                        self.assertEqual(actual[k],native[k])
            if r["case"] in ("two_only","inverted"):
                self.assertEqual(exact["verified"],1)
                self.assertEqual(consume(exact,no_bit),exact["prior"])
            if r["case"]=="mixed-1206-0":
                self.assertEqual(exact["records"][1]["words"],5)
                blocked=self.d.evaluate(dict(r,budget=4))
                self.assertEqual(consume(blocked,no_bit),blocked["prior"])

    def test_current_prefix(self):
        roots=panel()
        states=[(p,CTX.initial(p)) for p in roots]+[(p,s) for p,s,name in records()]
        rows=self.rows[:11]+self.rows[13:]
        for (p,s),r in zip(states,rows,strict=True):
            for exact in (True,False):
                plan=self.d.evaluate(r,exact)
                for bit in (lambda:0,lambda:1):
                    self.assertEqual(consume(plan,bit),self.d.online(p,s,r["budget"],exact,bit))
        self.assertEqual(self.source,snapshot())


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("enable assertions")
    unittest.main()
