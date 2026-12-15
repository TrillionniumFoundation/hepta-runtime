"""Independent synthetic tests against the direct HIA entry points."""
import ctypes as c
from fractions import Fraction as F
from hashlib import sha256
from pathlib import Path
import random
import subprocess
import unittest

import numpy as np

ROOT = Path(__file__).resolve().parent
H = c.CDLL(str(ROOT / "target" / "test.so"))
for key, scalars in {"grid": "bb", "store": "bii", "path": "bbbi",
                     "settle": "bbbi", "select": "b"}.items():
    f = getattr(H, "w20_"+key)
    f.argtypes = [v for t in scalars for v in ((c.c_void_p,c.c_uint64) if t=="b" else (c.c_int64,))]
    f.restype = c.c_uint64

N = 10**9
MISSING = -10**15


def b(x):
    if not x.flags.c_contiguous:
        raise ValueError("layout")
    return x.ctypes.data, x.nbytes


def reference(q, w):
    result = []
    for i, (a, p, d, e) in enumerate(q.tolist()):
        if i % 4 == 0:
            remaining = 2
        values = (0, 2*d+w, 2*e+w) if remaining == 2 else (0, a, p)
        k = values.index(max(values)) if remaining else 0
        result.append(k)
        remaining -= int(k != 0)
    return result


class Program(unittest.TestCase):
    def test_breakpoints(self):
        rng = np.random.default_rng(2089)
        for _ in range(48):
            q = rng.integers(-6, 7, size=(12, 4), dtype="<i8")
            q[3] = MISSING
            grid = np.empty(2*len(q)+1, dtype="<i8")
            self.assertEqual(H.w20_grid(*b(q), *b(grid)), 0)
            cuts = {-2*max(x[2:]) for x in q.tolist() if x[2] != MISSING}
            self.assertEqual(set(grid), cuts | {x+2 for x in cuts} | {0})
            observed = set()
            for w in set(grid):
                image = np.zeros(2, dtype="<i8")
                acts = np.zeros(len(q), dtype="u1")
                self.assertEqual(H.w20_store(*b(image), 0, int(w)), 0)
                self.assertEqual(H.w20_path(*b(q), *b(image), *b(acts), 1), 0)
                self.assertEqual(acts.tolist(), reference(q, int(w)))
                observed.add(tuple(acts))
                self.assertEqual(H.w20_store(*b(image), int(w), 0), 0)
                self.assertEqual(image.tobytes(), bytes(16))
            self.assertEqual(observed, {tuple(reference(q, w)) for w in range(-16, 17)})

    def test_settle(self):
        rng = np.random.default_rng(2077)
        for i in range(100):
            act = rng.integers(0, 3, size=40, dtype="u1")
            pay = rng.integers(-8*N, 8*N, size=(40, 2), dtype="<i8")
            pay[:, 1] = np.abs(pay[:, 1]) // 20
            pay[i % 40] = [0, -1]
            fee = [0,N//10,N//4,N//2][i%4]
            out = np.zeros(3, dtype="<i8")
            self.assertEqual(H.w20_settle(*b(act), *b(pay), *b(out), fee), 0)
            cash = holes = 0
            total = F(0)
            for start in range(0,40,4):
                v = F(0)
                for j in range(start+3,start-1,-1):
                    g,k = pay[j].tolist()
                    sign = [0,1,-1][act[j]]
                    if sign and k == -1:
                        holes += 1
                        v = F(-4)
                        continue
                    c0 = g*sign-k-fee if sign else 0
                    cash += c0
                    v = min(F(4), max(F(-4), F(c0,N)+v*F(15,16)))
                total += v
            self.assertEqual(out.tolist(), [cash, total*N*4096, holes])

    def test_minimax(self):
        rng = random.Random(2013)
        for n in [1,2,8,31,200,721]:
            x = np.zeros((n, 37), dtype="<i8")
            answer = []
            for i in range(n):
                w = rng.randint(-30, 30)
                x[i,0] = w
                z = [[rng.randint(-1,18), rng.randint(-1,30), int(rng.random()<.03)]
                     for _ in range(12)]
                x[i,1:] = np.ravel(z)
                if all(c>0 and u>0 and h==0 for c,u,h in z):
                    answer.append((min(t[1] for t in z),min(t[0] for t in z),-abs(w),-w,-i))
            self.assertEqual(H.w20_select(*b(x)), 1-max(answer)[-1] if answer else 0)
        x = np.zeros((2,37), dtype="<i8")
        x[:,1::3] = x[:,2::3] = 100
        x[:,0] = [1, -1]
        self.assertEqual(H.w20_select(*b(x)), 2)
        x[0,1] = 0
        x[1,5] = -1
        self.assertEqual(H.w20_select(*b(x)), 0)
        x[-1,-1] = -1
        self.assertEqual(H.w20_select(*b(x)), 65535)

    def test_invalid_and_restore(self):
        image = np.array([9,0],dtype="<i8")
        self.assertEqual(H.w20_store(*b(image), 8, 1), 65535)
        self.assertEqual(H.w20_store(*b(image), 9, 160000003), 65535)
        self.assertEqual(image.tolist(), [9,0])
        image[1]=1
        self.assertEqual(H.w20_store(*b(image), 9, 1), 65535)
        self.assertEqual(image.tolist(), [9,1])
        q=np.zeros((4,4),dtype="<i8")
        a=np.zeros(4,dtype="u1")
        self.assertEqual(H.w20_path(*b(q),*b(image),*b(a),1),65535)
        z=np.zeros(9,dtype="<i8")
        q[-1,-1]=80000001
        self.assertEqual(H.w20_grid(*b(q),*b(z)),65535)
        self.assertEqual(H.w20_grid(*b(q),*b(z[:8])),65535)
        a[0]=3
        pay=np.zeros((4,2),dtype="<i8")
        self.assertEqual(H.w20_settle(*b(a),*b(pay),*b(z[:3]),0),65535)
        for raw in [bytes(48),b"WSPY020\0\x01\x00\x00\x00"]:
            res=subprocess.run([ROOT/"target"/"wsp20",sha256(raw).hexdigest(),"0"*64],
                               input=raw,capture_output=True)
            self.assertEqual((res.returncode,res.stdout),(2,b""))


if __name__=="__main__":
    unittest.main(verbosity=2)
