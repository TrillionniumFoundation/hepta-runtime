import unittest
import json
from checked import ROOT,StrictEngine,Engine,Spec,Refused,Document
from build import sha
from strict_study import test_metadata as exercise_metadata
from study import encode
import byte_example


class Strict(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.g=StrictEngine()

    def test_direct(self):
        self.assertTrue(byte_example.run(ROOT/'strict.so',self.g.record['binary'])['unchanged'])

    def test_labels(self):
        self.assertEqual(exercise_metadata(self.g,Engine())['bit_flips'],1456)

    def test_text(self):
        x=b'{"\\ud83d\\udc3e":"\\t,","\\u0000":[1.0,{"\\\\":"X"}],"a":true}'
        y=b'{"a":true,"\\u0000":[1.0,{"\\\\":"X"}],"\\ud83d\\udc3e":"\\t,"}'
        self.assertEqual(self.g.reorder(x,('a','\0','🐾'),('bool','array','str')),y)
        with self.assertRaises(ValueError):
            self.g.reorder(x,('a','\0','🐾'),('int','array','str'))

    def test_integrity(self):
        r=json.loads((ROOT/'strict_answer.json').read_bytes())
        self.assertEqual(r['digest'],sha(encode(r['facts'],True)))
        for p,h in r['pins'].items():
            self.assertEqual(sha((ROOT/p).read_bytes()),h)
