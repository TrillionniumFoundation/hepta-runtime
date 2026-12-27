import json
import unittest
from contract import Engine,Spec,Document,Slot,ROOT,require,sha
from study import demonstrate,malformed,rollback,encode


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.g=Engine()

    def test_transitions(self):
        self.assertEqual(rollback(self.g)['restores'],2)

    def test_errors(self):
        self.assertEqual(malformed(self.g)['truncated'],24)

    def test_order(self):
        rows=demonstrate(self.g)['rows']
        self.assertEqual([r['score'] for r in rows[:4]],[-11,11,-13,-11])

    def test_nested(self):
        original=' {"payload":[{"甲":1,"λ":"ok"}], "mark":null} '
        target=' {"mark":null, "payload":[{"λ":"ok","甲":1}]} '
        output=self.g.reorder(original.encode(),('mark','payload'),('null','array'),
                              nested={('payload',0):Spec(('λ','甲'),('str','number'))})
        self.assertEqual(output,target.encode())

    def test_boundaries(self):
        for raw in (b'{}',b' {  } \n'):
            self.assertEqual(raw,self.g.reorder(raw,()))
        raw=b'{"\\u0061":-0,"\\uD83D\\uDE00":3E0}'
        x=self.g.reorder(raw,('😀','a'),('float','int'))
        self.assertEqual(x,b'{"\\uD83D\\uDE00":3E0,"\\u0061":-0}')
        with self.assertRaises(ValueError):
            self.g.reorder(raw,('😀','a'),goal_sha256=sha(raw))

    def test_source(self):
        receipt=json.loads((ROOT/'answer.json').read_bytes())
        self.assertEqual(receipt['semantic'],sha(encode(receipt['facts'],True)))
        for n,h in receipt['pins'].items():
            self.assertEqual(sha((ROOT/n).read_bytes()),h)


if __name__=='__main__':
    unittest.main()
