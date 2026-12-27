import unittest,json,ctypes
from radius import HERE,N
from exercise import controls,small,floats,words,oracle,fixture
from portable import fixture as local
from audit import witness,audit


class RadiusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=local()
        cls.make=staticmethod(cls.tmp.__enter__())

    @classmethod
    def tearDownClass(cls):
        cls.tmp.__exit__(None,None,None)

    def test_oracle(self):
        self.assertEqual(small(self.make),128)
        self.assertEqual(controls(self.make)['rejections'],38)

    def test_float_search(self):
        for normal,k in [(False,932081),(True,917501)]:
            self.assertEqual(witness(normal,self.make)['k'],k)

    def test_exact_saturation(self):
        g=self.make(3)
        b=words([1,0x7f7f,0xff7f])
        v=words([0x8001,0x7f7f,0xff7f])
        report=g.check(b,v)
        self.assertEqual(report['delta_squared'],4)
        self.assertTrue(report['productive'])
        self.assertTrue(report['within'])
        self.assertFalse(report['proven_maximal'])

    def test_fp_environment(self):
        libc=ctypes.CDLL(None)
        old=libc.fegetround()
        self.assertEqual(old,0)
        a=words([0x3f80])
        d=floats([0.125])
        g=self.make(1)
        try:
            self.assertEqual(libc.fesetround(0x400),0)
            with self.assertRaisesRegex(ValueError,'rounding environment'):
                g.solve(a,d,1.)
        finally:
            self.assertEqual(libc.fesetround(old),0)
        self.assertEqual(g.solve(a,d,1.)[2]['numerator'],163840)

    def test_byte_buffers(self):
        a,d,r=fixture()
        g=self.make(256)
        c,x,i=g.solve(bytearray(a),memoryview(d),r)
        p,q,v=oracle(a,d,r)
        self.assertEqual((c,x),(p,q))
        self.assertTrue(all(i[k]==w for k,w in v.items()))
        self.assertRaises(ValueError,g.check,memoryview(a+a)[::2],c)
        self.assertRaises(ValueError,self.make,0)
        self.assertRaises(ValueError,self.make,N+1)

    def test_numpy(self):
        try:
            import numpy as np
        except ImportError:
            self.skipTest('optional NumPy input')
        a,d,r=fixture()
        g=self.make(256)
        b=np.frombuffer(a,dtype='<u2').reshape(16,16)
        raw=np.frombuffer(d,dtype='<f4').reshape(16,16)
        c,x,i=g.solve(b,raw,r)
        child=np.frombuffer(c,dtype='<u2').reshape(16,16)
        after=np.frombuffer(x,dtype='<u2').reshape(16,16) if x else None
        j=g.verify(b,raw,r,i['numerator'],child,after)
        self.assertTrue(j['proven_maximal'])
        self.assertRaises(ValueError,g.check,b.T,c)
        self.assertRaises(ValueError,g.check,b.astype('>u2'),c)
        self.assertRaises(ValueError,g.check,b.view('f2'),c)
        self.assertRaises(ValueError,g.solve,b,raw.view('u4'),r)

    def test_published(self):
        h=json.loads((HERE/'hia.json').read_bytes())
        a=json.loads((HERE/'answer.json').read_bytes())
        result=audit(a,h)
        self.assertEqual(result['k'],643508)
        a['full']['info']['following_squared']-=1
        with self.assertRaises(ValueError):
            audit(a,h)


if __name__=='__main__':
    unittest.main()
