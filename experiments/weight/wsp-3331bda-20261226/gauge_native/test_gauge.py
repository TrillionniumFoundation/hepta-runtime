"""Portable and native boundary tests. Native mode activates when libraries are present."""
import unittest,json
from contextlib import ExitStack
from array import array
from exercise import session,ROOT,words,ONE,TWO,NEG,HI,sha,faults,verify,Rejected,oracle
from behavior import run as behavior
from emit import generate


def power(i):
    return 1<<(i+149) if i<-126 else (i+127)<<23


class GaugeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack=ExitStack()
        native=(ROOT/'gauge.so').exists()
        cls.g=cls.stack.enter_context(session(ROOT,not native))

    @classmethod
    def tearDownClass(cls):
        cls.stack.close()

    def test_all_power_pairs(self):
        v=list(range(-149,128))
        bs=words([power(j)|NEG for j in v])
        for i in v:
            a=words([power(i)]*len(v))
            z=self.g.balance(a,bs,len(v),check=False)
            self.assertEqual(z.k,tuple((j-i)//2 for j in v))
            self.assertEqual(z.a,words([power((i+j)//2) for j in v]))
            self.assertEqual(z.b,words([power((i+j+1)//2)|NEG for j in v]))

    def test_sorted_inputs_and_inverse(self):
        a=words([ONE,ONE,ONE,NEG,ONE,NEG])
        b=words([ONE,ONE,TWO,ONE,ONE,HI])
        t=words([ONE,TWO,ONE,ONE,ONE,HI])
        v=self.g.balance(a,b,2)
        w=self.g.balance(a,t,2,b_transposed=True)
        self.assertEqual(v.k,w.k)
        self.assertEqual(v.a,w.a)
        self.assertTrue(verify(a,b,2,v))
        self.assertEqual(self.g.restore(a,b,2,v),(a,b))
        # Every exact product term and the summed matrix agree.
        def dense(x,y):
            q=[oracle.units(h) for h in array('I',x)]
            r=[oracle.units(h) for h in array('I',y)]
            return [tuple(r[i*2+k]*q[k*3+j] for k in range(2)) for i in range(3) for j in range(3)]
        self.assertEqual(dense(a,b),dense(v.a,v.b))

    def test_tie_with_no_alternative(self):
        # Exact X=4Y, A has one odd least-subnormal word. The upper minimizer
        # k=0 is representable, but the tie rule mandates k=-1 and must veto.
        a=words([1,1,1,1])
        b=words([1])
        self.assertEqual(oracle.optimum([1]*4,[1]),-1)
        with self.assertRaises(Rejected) as r:
            self.g.balance(a,b,1)
        self.assertTrue(r.exception.rollback)
        self.assertEqual(r.exception.reason,'inexact')

    def test_nonfinite_and_zero(self):
        for word,reason in ((0,'zero'),(NEG,'zero'),(0x7f800001,'nonfinite'),(0xff800000,'nonfinite')):
            with self.assertRaises(Rejected) as e:
                self.g.balance(words([ONE]),words([word]),1)
            self.assertEqual(e.exception.reason,reason)

    def test_rollback_faults(self):
        self.assertEqual(len(faults(self.g)['rollback_codes']),8)

    def test_float_buffers_and_shape(self):
        x=array('f',[1.,-0.,4.,0.])
        y=array('f',[8.,1.,0.,0.])
        a=memoryview(x).cast('B').cast('f',shape=[2,2])
        b=memoryview(y).cast('B').cast('f',shape=[2,2])
        z=self.g.balance(a,b,2)
        self.assertEqual(z.k,(1,-1))
        self.assertEqual(self.g.restore(a,b,2,z),(x.tobytes(),y.tobytes()))
        with self.assertRaises(ValueError):
            self.g.balance(a,b,1)

    def test_behavior(self):
        self.assertEqual(behavior(self.g)['results'],
                          json.loads((ROOT/'behavior.json').read_bytes())['results'])

    def test_source_and_receipts(self):
        self.assertEqual(generate(),(ROOT/'gauge.hia').read_bytes())
        local=json.loads((ROOT/'local.json').read_bytes())
        original=json.loads((ROOT/'native.json').read_bytes())
        self.assertEqual(local['facts'],original['facts'])
        device=json.loads((ROOT/'x230.json').read_bytes())
        manifest=json.loads((ROOT/'hia.json').read_bytes())
        self.assertEqual(device['facts'],original['facts'])
        other=json.loads((ROOT/'portable.json').read_bytes())
        self.assertEqual(other['facts'],original['facts'])
        for record in (device,original,other,local):
            raw=json.dumps(record['facts'],sort_keys=True,separators=(',',':')).encode()
            self.assertEqual(sha(raw),record['same_input_sha'])
        for native in (original,device,other):
            self.assertEqual(native['hia_binary'],manifest['binary'])
            self.assertEqual(native['program'],manifest['program'])
        for name,h in original['sources'].items():
            self.assertEqual(sha((ROOT/name).read_bytes()),h)
        self.assertEqual(original['facts']['checks'],self.g.meta['checks'])


if __name__=='__main__':
    unittest.main()
