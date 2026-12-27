import json,unittest,math
from array import array
from struct import pack
from action import Engine,ROOT,S,Refused,sha
from rational import constants
from study import digest,zeros,negative


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e=Engine()

    def test_constants(self):
        self.assertEqual(constants()['guaranteed_lower_bound_at_2m25'],423212)

    def test_margin(self):
        w=zeros()
        w[0][0]=2.**-25
        x=[[v]+[0.]*48 for v in (1.,-1.,0.)]
        s,r=self.e.evaluate(w,x,[3]*3,[1]*3)
        self.assertEqual(s['first_failure'],1)
        self.assertEqual([v['status'] for v in r],['certified','disproved','ambiguous'])
        self.assertGreaterEqual(r[0]['gap_units'],423212)

    def test_sticky(self):
        w=zeros()
        x=[[1.]*49]
        for v in (5e-324,-5e-324,53/S,-53/S):
            self.assertTrue(self.e.certify(w,x,[1],[0],observed=[[v]*5])['complete'])
        for v in (math.nextafter(53/S,math.inf),math.nextafter(-53/S,-math.inf)):
            with self.assertRaises(Refused) as c:
                self.e.certify(w,x,[1],[0],observed=[[v]*5])
            self.assertEqual(c.exception.status,4)

    def test_tanh(self):
        w=zeros()
        w[3][-1]=1.
        x=[[0.]*48+[a] for a in (-1.,1.)]
        s,r=self.e.evaluate(w,x,[49]*2,[4,5])
        self.assertTrue(s['complete'])
        for row in r:
            lo,hi=row['actions'][row['target']]
            self.assertLess(lo,math.tanh(.5)*S)
            self.assertGreater(hi,math.tanh(.5)*S)
            self.assertNotEqual(row['target'],row['rival'])

    def test_byte_paths(self):
        w=zeros()
        w[3][-1]=1.
        x=[[0.]*48+[a] for a in (-1.,1.)]
        b=[0.]*4
        s=self.e.certify(w,x,[49]*2,[4,5],b)
        wb=pack('<196d',*sum(w,[]))
        xb=pack('<98d',*sum(x,[]))
        sb=self.e.certify(wb,xb,b'11',bytes([4,5]),bytes(32),expected_input=s['input_sha256'])
        self.assertEqual(s,sb)
        vm=lambda buf,shape:memoryview(buf).cast('d',shape=shape)
        sv=self.e.certify(vm(wb,[4,49]),vm(xb,[2,49]),[49,49],[4,5],array('d',b))
        self.assertEqual(s,sv)
        with self.assertRaises(ValueError):
            self.e.certify(vm(wb,[49,4]),xb,[49,49],[4,5])

    def test_errors(self):
        self.assertEqual(negative(self.e),{'host':19,'native':51,'closed':10})

    def test_receipt(self):
        answer=json.loads((ROOT/'answer.json').read_bytes())
        self.assertEqual(digest(answer['facts']),answer['semantic'])
        self.assertEqual(answer['binary'],self.e.receipt['binary'])
        for name,h in answer['pins'].items():
            self.assertEqual(sha((ROOT/name).read_bytes()),h)


if __name__=='__main__':
    unittest.main()
