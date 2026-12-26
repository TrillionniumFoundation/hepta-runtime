"""Independent policy replay with no Runtime calls."""
import json,sys,math,struct,zlib,unittest
from pathlib import Path
from collections import Counter
from execute import PIN,sha,Q,MAX,PAD,oracle
HERE=Path(__file__).resolve().parent

def reference(path):
    raw=zlib.decompress(Path(path).read_bytes())
    assert sha(raw)==PIN
    t=json.loads(raw)
    answers=[]
    summary=Counter()
    for world in t['rows']:
        batch=[]
        for row in world:
            a,b,l,r,p,q,events,neutral,peak,floor=row
            if events==7 and p==q:
                summary['equal_price']+=1
            ok=oracle(*row,0,0)
            v=oracle(*row,1,0)
            if not ok:
                assert v==0
                batch.append(None)
                continue
            gain=(q-p) if a==1 else (p-q)
            summary['gain_'+str(gain)]+=1
            assert gain>0
            low=oracle(*row,1,50)
            high=oracle(*row,1,120)
            assert not high and (low==v if gain>50 else low==0)
            code=struct.pack('<d',(t['bias'][b-1]+v)/Q).hex() if v else None
            batch.append([1,code,int(bool(low)),0])
        answers.append(batch)
    return dict(tape=PIN,answers=answers,breakdown=dict(summary))
class Test(unittest.TestCase):
    def test_edges(self):
        args=[1,2,2,1,10,120,7,1,MAX-PAD,0,1,109]
        self.assertEqual(oracle(*args),MAX)
        for i,bad in [(0,2),(1,1),(2,1),(3,2),(4,120),(5,10),(6,5),(7,0),(8,MAX-PAD+1),(10,3),(11,110)]:
            changed=args.copy()
            changed[i]=bad
            self.assertEqual(oracle(*changed),0)
        args[7]=0
        args[10]=0
        self.assertEqual(oracle(*args),1)
    def test_stored(self):
        p=HERE/'result.json'
        if not p.exists():
            self.skipTest('no evidence file')
        r=json.loads(p.read_bytes())
        self.assertEqual(r['native']['hia']['source'],sha((HERE/'retime.hia').read_bytes()))
        self.assertEqual(r['native']['tape'],PIN)
        n=r['counts']
        self.assertEqual(n['scalar'],r['native']['counts']['restored'])
        self.assertEqual(n['price50'],r['native']['counts']['priced'])
        self.assertGreaterEqual(r['min_margin'],2**-16-2**-46)
        for metrics in r['metrics'].values():
            self.assertEqual(metrics['decode'],metrics['scalar'])
            self.assertEqual(metrics['price120'],metrics['suffix'])
            for k in ['scalar','price50','price120']:
                diff=metrics[k]['vs_suffix']['delta']
                self.assertEqual(diff['calls'],0)
                self.assertEqual(diff['accuracy'],0)
                self.assertGreaterEqual(diff['mean'],0)
                self.assertLessEqual(diff['CVaR95'],0)
                self.assertAlmostEqual(diff['J'],diff['mean']-.25*diff['CVaR95'])
if __name__=='__main__':
    if len(sys.argv)==3:
        ref=reference(sys.argv[1])
        data=json.loads(zlib.decompress(Path(sys.argv[2]).read_bytes()))
        assert ref['tape']==data['tape'] and ref['answers']==data['answers']
        print(ref['breakdown'])
    else:
        unittest.main()
