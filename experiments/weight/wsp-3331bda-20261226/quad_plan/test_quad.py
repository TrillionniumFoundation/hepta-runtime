"""Compact replay, including shifted 96-bit top-four and supplied-mask checks."""
from itertools import combinations,islice
from random import Random
from struct import pack
import unittest,json
from quad import Engine,TOP,Refused,_parse,_encode,_inspect,rank,unrank,sha
from quademit import N,TOTAL,ROOT,SIZE
from study import digest,negative,one,must,EMPTY,FULL


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e=Engine()

    def test_rank(self):
        for i,t in enumerate(islice(combinations(range(N),4),1500)):
            self.assertEqual(rank(*t),i)
            self.assertEqual(unrank(i),t)
        for i in range(TOTAL-1,0,-501):
            self.assertEqual(rank(*unrank(i)),i)
        self.assertEqual(unrank(TOTAL-1),(97,98,99,100))

    def test_increment(self):
        p=self.e.prepare([must(i) for i in [0,10,11,100]])
        self.assertEqual(p.first(),(0,10,11,100))
        self.assertEqual(list(p.survivors()),[(0,10,11,100)])
        q=p.extend([must(13)])
        self.assertIsNone(q.first())
        self.assertTrue(q.certify()['complete'])
        self.assertEqual(p.certify()['remaining'],1)
        with self.assertRaises(ValueError):
            p.extend([must(13)],expected_input=p.certify()['input_sha256'])

    def test_high_limb_fallback(self):
        b=TOP//4
        for d in (-1,0,1):
            q=[b-2,b-1,b+2,b+1+d]+[TOP]*(N-4)
            meta,mask=self.e.enumerate([(q,TOP)])
            self.assertEqual(meta['stages'][0]['exact'],1)
            expected=bytearray(FULL)
            if d<0:
                expected[0]^=1
            self.assertEqual(mask,bytes(expected))

    def test_dominance(self):
        rng=Random(139)
        for trial in range(15):
            a=[rng.getrandbits(94) for _ in range(N)]
            b=[rng.getrandbits(94) for _ in range(N)]
            s=sum(sorted((x-y for x,y in zip(a,b)),reverse=True)[:4])
            self.assertTrue(1<=s<TOP)
            for delta in (0,-1):
                raw=_encode(_parse([(a,s+delta),(b,0)]),False)
                supplied=raw[:-2]+pack('<H',0)
                if delta==0:
                    result=self.e._run(supplied,2,EMPTY)
                    meta,first,mask=_inspect(result,supplied,2,EMPTY,False)
                    self.assertEqual((meta['kept'],first,mask),(1,None,EMPTY))
                else:
                    with self.assertRaises(Refused) as error:
                        self.e._run(supplied,2,EMPTY)
                    self.assertEqual(error.exception.status,4)

    def test_seed(self):
        # This is a subset query only. Public full-domain planning has no caller-supplied seed.
        rng=Random(602)
        rows=[([rng.getrandbits(95) for _ in range(N)],TOP*2//3) for _ in range(4)]
        wire=_encode(_parse(rows),False)
        seed=bytearray(SIZE)
        expected=bytearray(SIZE)
        for k in rng.sample(range(TOTAL),3000)+[0,7,8,TOTAL-1]:
            s=unrank(k)
            seed[k//8]|=1<<(k%8)
            if all(sum(q[i] for i in s)>=r for q,r in rows):
                expected[k//8]|=1<<(k%8)
        data=self.e._run(wire,4,bytes(seed))
        a,t,mask=_inspect(data,wire,4,bytes(seed),False)
        self.assertEqual(mask,bytes(expected))

    def test_refusals(self):
        self.assertEqual(negative(self.e),dict(host=21,native=29))

    def test_receipt(self):
        rec=json.loads((ROOT/'answer.json').read_bytes())
        self.assertEqual(digest(rec['facts']),rec['semantic'])
        self.assertEqual(rec['binary'],self.e.receipt['binary'])
        for name,expected in rec['pins'].items():
            self.assertEqual(sha((ROOT/name).read_bytes()),expected)


if __name__=='__main__':
    unittest.main()
