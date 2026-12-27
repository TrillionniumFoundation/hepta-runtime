from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest,json
from edit import ROOT,Engine,Span,Rejected,PAGE,sha,diff,_pages,layout
from fixtures import small,random_case
from sandbox import prepare,trial,recover,Quarantine,LIVE
from pack_sparse import minimal
from study import digest,primitive


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.g=Engine()

    def test_roundtrip(self):
        x,y,s=small()
        for plan in (s,diff(x,y),diff(x,y,gap=12),minimal(x,y)):
            r=self.g.stage(x,plan,expected=sha(x),target=sha(y))
            self.assertEqual(r.data,y)
            self.assertEqual(self.g.undo(y,r.journal,expected=sha(y),target=sha(x),
                                         log_sha256=sha(r.journal)),x)
            self.assertEqual(self.g.revert(y,plan,expected=sha(y),target=sha(x)),x)

    def test_no_change(self):
        x,_,_=small()
        self.assertEqual(minimal(x,x),())
        self.assertEqual(self.g.apply(x,(),expected=sha(x),target=sha(x)),x)

    def test_conflict(self):
        x,y,s=small()
        with self.assertRaises(Rejected) as rv:
            self.g.apply(x,s+s[-1:],expected=sha(x),target=sha(y))
        self.assertEqual(rv.exception.status,5)
        h,t=layout(x)
        b=t[0][1]
        with self.assertRaises(Rejected):
            self.g.apply(x,(Span(b-1,x[b-1:b+1],b'AB'),),expected=sha(x),target=sha(y))

    def test_abi(self):
        self.assertEqual(primitive(self.g)['records'],60)

    def test_page_limit(self):
        s=tuple(Span(i,b'0',b'1') for i in range(PAGE))
        log=_pages(s,PAGE)[0]
        self.assertEqual(len(log),655384)
        output,back=self.g._page(b'0'*PAGE,log,0)
        self.assertEqual(output,b'1'*PAGE)
        self.assertEqual(self.g._page(output,back,0),(b'0'*PAGE,log))

    def test_disk(self):
        x,y,s=small()
        with TemporaryDirectory(dir=ROOT) as root:
            p=Path(root)/'shadow'
            t=prepare(p,self.g,x,s,expected=sha(x),target=sha(y))
            with self.assertRaises(FileExistsError):
                prepare(p,self.g,x,s,expected=sha(x),target=sha(y))
            with self.assertRaises(Quarantine):
                recover(p,self.g,replace(t,inode=t.inode+1))
            self.assertEqual(trial(p,self.g,t,s,review=lambda v:False),'denied_then_restored')
            self.assertEqual(recover(p,self.g,t),'parent')
            self.assertEqual((p/LIVE).read_bytes(),x)

    def test_records(self):
        for name in ('answer.json','cost.json'):
            record=json.loads((ROOT/name).read_bytes())
            self.assertEqual(digest(record['facts']),record['digest'])
            for n,h in record['files'].items():
                self.assertEqual(sha((ROOT/n).read_bytes()),h)


if __name__=='__main__':
    unittest.main()
