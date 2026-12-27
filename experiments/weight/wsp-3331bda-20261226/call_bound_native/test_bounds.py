"""Fast checks of authority, equality, uncertainty and delegated endpoints."""
from contextlib import ExitStack
from pathlib import Path
import json,unittest
from kernel import ROOT,raw,need,source,propose,values,sha
from study import fixtures
from accelerator import optimized
from emit import BAD,D


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack=ExitStack()
        native=all((ROOT/n).is_file() for n in ('fast.so','traverse.so','bound_hia.so'))
        cls.g,cls.modes=cls.stack.enter_context(optimized(translated=not native))
        cls.data=json.loads((ROOT/'native.json').read_bytes())['facts']
        cls.src=source(fixtures())
        cls.pin=cls.data['verification']['counts']
        cls.cert=propose(cls.pin,cls.data['proposal'])

    @classmethod
    def tearDownClass(cls):
        cls.stack.close()

    def test_strict(self):
        f=self.g.api
        self.assertEqual(f.judge(0,0,0),1)
        self.assertEqual(f.judge(1,0,0),0)
        self.assertEqual(f.judge(1,0,1),2)
        self.assertEqual(f.judge(0,-1,0),2)
        self.assertEqual(f.judge(0,1,-1),BAD)
        self.assertEqual(f.step(0,0,0,1,3,0),1)
        for args in ((0,1,0,1,3,0),(0,0,0,2,3,0),(0,0,1,2,3,0),
                     (0,0,1,2,2,0),(0,0,1,2,1,2)):
            self.assertEqual(f.step(*args),BAD)
        self.assertEqual(f.done(88,175),BAD)

    def test_source_and_shape(self):
        g=self.modes[-1]
        self.assertEqual(sha(self.src),self.pin)
        for src,proof in [(source(fixtures()[::-1]),self.cert),(self.src,self.cert+b' '),
                          (self.src,self.cert[:-1]+b',"points":[]}'),
                          (self.src,propose('0'*64,self.data['proposal']))]:
            with self.assertRaises(ValueError):
                g.verify(src,proof,expected=self.pin)
        for row in ([513]*21,[1,0]+[1]*19,[True]*21):
            src=source([row]+fixtures()[1:])
            pin=sha(src)
            with self.assertRaises(ValueError):
                g.verify(src,propose(pin,self.data['proposal']),expected=pin)

    def test_receipts(self):
        for name in ('native','translated','optimized','control','cells','search'):
            x=json.loads((ROOT/(name+'.json')).read_bytes())
            if 'facts' in x:
                self.assertEqual(sha(raw(x['facts'])),x['digest'])
            for file,pin in x.get('pins',x.get('files',{})).items():
                self.assertEqual(sha((ROOT/file).read_bytes()),pin,file)

    def test_agreement(self):
        for g in [self.g]+self.modes:
            rec=g.verify(self.src,self.cert,expected=self.pin)
            self.assertEqual(rec['trace'],self.data['verification']['trace'])
            self.assertEqual(rec['endpoints'],176)
            for j in (0,21):
                q=[list(r) for r in self.data['proposal']]
                q[3][j]+=1
                with self.assertRaises(ValueError):
                    g.verify(self.src,propose(self.pin,q),expected=self.pin)

    def test_exact_extremes(self):
        for g in [self.g]+self.modes:
            self.assertEqual(g.point([0]*21,21,1),0)
            self.assertEqual(g.point([0]*21,0,1),0)
            self.assertEqual(g.point([1]*21,20,2),1)
            self.assertEqual(g.point([1]*21,20,3),0)
            self.assertEqual(g.point([512]*21,0,D),0)
            self.assertEqual(g.point([512]*21,21,6*D),0)
            self.assertEqual(g.point([512]*21,21,1),1)

    def test_insufficient(self):
        k=values(fixtures(),21)
        p=values(self.data['proposal'],22)
        self.assertEqual(self.g._check(k,p,2)[0],-5)


if __name__=='__main__':
    unittest.main()
