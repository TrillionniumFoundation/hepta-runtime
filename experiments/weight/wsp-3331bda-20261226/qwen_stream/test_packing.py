import random,itertools,unittest
from packing import search,possible_peaks,pack,unpack


def brute(entries,maximum=4,exponents=3):
    n,m=len(entries),len(entries[0])
    best=None
    for k in range(2,maximum+1):
        cap=(1<<(k-1))-1
        for p in itertools.product(range(1,cap+1),repeat=n):
            if max(p)!=cap:
                continue
            for e in range(exponents+1):
                for t in range(2,maximum+1):
                    limit=(1<<(t-1))-1
                    if all(any(all(l+a<=x*y*(1<<e)<=u-b for x,(l,u,a,b) in zip(p,col,strict=True))
                               for y in range(1,limit+1)) for col in zip(*entries,strict=True)):
                        cost=n*k+m*t
                        best=cost if best is None else min(best,cost)
    return best


class Exact(unittest.TestCase):
    def test_pack(self):
        for k,t in ((2,3),(21,24),(31,17)):
            p=[-((1<<(k-1))-1),0,1,1]
            q=[0,(1<<(t-1))-1]
            self.assertEqual(unpack(pack(p,q,k,t,142),len(p),len(q)),(p,q,142))

    def test_exhaustive(self):
        rng=random.Random(432)
        for _ in range(80):
            n=2;m=3
            data=[]
            for i in range(n):
                row=[]
                for j in range(m):
                    v=rng.randint(1,12)
                    row.append((v,v+rng.randint(1,25),bool(rng.randrange(2)),bool(rng.randrange(2))))
                data.append(row)
            answer,_=search(data,possible_peaks(data),4,3)
            expected=brute(data)
            self.assertEqual(expected,None if answer is None else n*answer[2]+m*answer[3])


if __name__=='__main__':
    unittest.main()
