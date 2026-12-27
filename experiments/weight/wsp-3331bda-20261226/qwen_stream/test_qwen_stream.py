from pathlib import Path
import unittest,random,sys,io,struct,json
from release import HERE,H,W,COUNTS,ROWS,npy
import emit,tiles,geometry,synthetic,audit
from geometry import Cells,F,lower_code,unit32,value,sign,inside,solve
sys.path.append(str(HERE.parent/'wb_native'))
from interpreter import parse


class Stream(unittest.TestCase):
    def test_hia(self):
        raw=(HERE/'stream.hia').read_bytes()
        self.assertEqual(emit.generate(),raw)
        self.assertEqual(emit.ABI,tiles.ABI)
        self.assertGreater(sum(tiles.qualify(parse(raw),full=False).values()),3000)

    def test_receipt(self):
        result=json.loads((HERE/'native.json').read_bytes())
        self.assertEqual(audit.audit(result),result['receipts'])
        result['execution']['stage'][0]['summary']['words']-=1
        with self.assertRaises(AssertionError):
            audit.audit(result)

    def test_synthetic(self):
        results=synthetic.exercise()
        self.assertEqual(tuple(r['words'] for r in results),COUNTS)
        self.assertEqual(tuple(r['rows'] for r in results),ROWS)
        self.assertEqual(sum(r['omitted'] for r in results),884)

    def test_array(self):
        data=synthetic.arrayfile('<u2',2,b'\0'*4)
        with self.assertRaises(ValueError):
            npy(io.BytesIO(data),'<u2',1)
        with self.assertRaises(ValueError):
            npy(io.BytesIO(data),'<u4',2)
        with self.assertRaises(ValueError):
            list(tiles.binary_entries(io.BytesIO(b'\0'*9)))

    def test_faults(self):
        cols=list(range(64))
        old=struct.pack('<H',1)*(tiles.LENGTH//2)
        bad=[[(0,2),(0,3)],[(0,2),(64,2)],[(0,0x7f80)],[(0,1)],[(-1,2)],[(tiles.END,2)]]
        for items in bad:
            with self.assertRaises(ValueError):
                tiles.Scanner(tiles.Ref,0,cols,items).tile(0,old)
        with self.assertRaises(ValueError):
            tiles.Scanner(tiles.Ref,0,cols,[(0,2,3)],True).tile(0,old)
        with self.assertRaises(ValueError):
            tiles.Scanner(tiles.Ref,0,cols,[]).tile(1,old)
        with self.assertRaises(ValueError):
            tiles.Scanner(tiles.Ref,0,cols,[]).tile(0,old[:-1])
        with self.assertRaises(ValueError):
            tiles.Scanner(tiles.Ref,0,cols,[]).finish('','')


class Intervals(unittest.TestCase):
    def test_unit32(self):
        rng=random.Random(123)
        for _ in range(10000):
            code=rng.randrange(-0x7f7ffffd,0x7f7ffffd)
            x=unit32(code)
            decoded=struct.unpack('<f',struct.pack('<I',abs(code)))[0]
            self.assertEqual(x, int(decoded*(1<<150))*(-1 if code<0 else 1))
            self.assertEqual(lower_code(x),code)
            self.assertEqual(lower_code(x+1),code)
            self.assertEqual(lower_code(x-1),code-1)

    def test_round_cells(self):
        cells=Cells(tiles.Ref)
        for m in (0,1,2,127,128,129,0x3f00,0x3f80,0x4000,0x7f7e):
            for w in (m,m+32768):
                for mode in ('real','sum32'):
                    box=cells.target(w,mode)
                    a,b,c,d=box
                    self.assertEqual(inside(F(a),box),not c)
                    self.assertEqual(inside(F(b),box),not d)
                    if m:
                        self.assertTrue(inside(F(value(w)),box))
                    self.assertFalse(inside(F(a-1),box))
                    self.assertFalse(inside(F(b+1),box))
                for mode in geometry.MODES:
                    if m:
                        self.assertEqual(sign(cells.delta(w,w,mode)),0)

    def test_rational_cycles(self):
        # Closed equal-ratio cycle is feasible. A single strict endpoint excludes it.
        for strict in (False,True):
            e=[[None,(2,3,strict,0)],[(3,2,False,1),None]]
            weights,proof=solve(e)
            if strict:
                self.assertEqual(proof['ratio'],1.)
                self.assertTrue(proof['strict'])
            else:
                self.assertEqual(weights[1]/weights[0],F(2,3))
        z=solve([[None,(1,2,False,0)],[(3,2,True,1),None]])[1]
        self.assertEqual(z['ratio'],.75)

    def test_rank(self):
        rows=[[(0x3f80,0x4000),(0x3f80,0x4040)],[(0x3f80,0x4040),(0x3f80,0x40a0)]]
        for m in geometry.MODES:
            for x,verdict in ((0x40a0,'compatible'),(0x4040,'cycle'),(0xbf80,'sign_conflict')):
                rows[-1][-1]=(0x3f80,x)
                result=geometry.rank_certificate(lambda:iter(rows),m,Cells(tiles.Ref))
                self.assertEqual(result['verdict'],verdict)


if __name__=='__main__':
    unittest.main()
