"""Synthetic ABI, numerical parity and fail-closed output checks."""
from locate import *
import unittest

class Fit(unittest.TestCase):
    def setUp(self):
        self.rng=np.random.default_rng(404)
        self.x=self.rng.integers(-32768,32769,(553,768),dtype='<i8')
        self.z=self.rng.integers(-32768,32769,553,dtype='<i8')
        self.a=self.rng.integers(-4096,4097,768,dtype='<i8')
    def test_sweep(self):
        g=dots(self.x,self.z)
        for block in (1,7,59,168):
            np.testing.assert_array_equal(g,dots(self.x,self.z,block))
        for t in range(1,12):self.assertEqual(len(plan(g,self.a,t)),7)
    def test_tie(self):
        g=np.zeros(768,dtype='<i8')
        self.assertEqual(len(plan(g,self.a,11)),0)
        g[[1,6,50,100]]=[1,-1,1,-1]
        np.testing.assert_equal(plan(g,self.a*0,11)[:,0],[1,6,50,100])
    def test_extreme(self):
        X=np.full((1024,768),-32768,dtype='<i8')
        g=dots(X,X[:,0].copy())
        self.assertEqual(int(g[0]),2**40)
        self.assertGreater(int(plan(g,self.a,11)[0,2]),0)
    def test_reject_atomic(self):
        for tag in ('x','z','g','prior','misaligned'):
            x=self.x[:7].copy()
            z=self.z[:7].copy()
            g=np.zeros_like(self.a)
            if tag=='x':x[-1,-1]=32769
            if tag=='z':z[-1]=-32769
            if tag=='g':g[-1]=1
            v=packet(x,z,g)
            if tag=='misaligned':v[3]-=1
            orig=g.tobytes()
            self.assertNotEqual(moment(*v,1022 if tag=='prior' else 0),0)
            self.assertEqual(orig,g.tobytes())
    def test_bad_plan(self):
        for tag in ('amp','a','g','shape'):
            tmp=np.full(1536,43,'<i8')
            out=np.full(21,44,'<i8')
            g=np.zeros_like(self.a)
            a=self.a.copy()
            if tag=='a':a[-1]=4097
            if tag=='g':g[-1]=-(2**40)-1
            v=packet(g,a,tmp,out)
            if tag=='shape':v[-1]-=1
            self.assertNotEqual(locate(*v,12 if tag=='amp' else 1),0)
            self.assertTrue((tmp==43).all() and (out==44).all())
    def test_alias_and_nonfinite(self):
        with self.assertRaises(ValueError):packet(self.a,self.a)
        with self.assertRaises(ValueError):pack(np.array([np.inf]),1,1)
        with self.assertRaises(ValueError):pack(np.array([np.nan]),1,1)
        with self.assertRaises(ValueError):plan(self.a,self.z,1)
        with self.assertRaises(ValueError):dots(self.x[:,1:],self.z)

if __name__=='__main__':unittest.main()
