import unittest,struct,json
from common import HERE,N,C,D,G,S,Q,dataset,SCENES
from memory import from_fp32,interpreter
from adapter import adapt
from stress import examples,run


class Buffer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ops=interpreter()

    def test_native_inputs(self):
        receipt=json.loads((HERE/'result.json').read_bytes())['native']
        for case in receipt['cases']:
            train=dataset(case['name'])
            blob=struct.pack('<224f',*(x/D for p,y in train for x in p))
            report=from_fp32(blob,[y for p,y in train],self.ops)
            expected=[[v/G for v in row] for row in case['plan']['q']]
            self.assertEqual(report['matrix'],expected)
            self.assertEqual(report['input_extra'],0)
            self.assertEqual(report['maximum_error'],case['proof']['output_error'])
            self.assertEqual(len(report['fp32']),196)

    def test_rational_inputs(self):
        train=examples('smooth',42)
        blob=struct.pack('<224f',*(x/sum(p) for p,y in train for x in p))
        report=from_fp32(blob,[y for p,y in train])
        self.assertEqual(report['input_extra'],648/Q)
        self.assertLessEqual(report['maximum_error'],report['error_upper'])
        self.assertGreaterEqual(report['min_floor_slack'],0)
        self.assertTrue(report['within_numeric_budget'])

    def test_unsupported(self):
        y=[0]*32
        for bad in (-1.,float('inf'),float('nan')):
            with self.assertRaises(ValueError):
                from_fp32(struct.pack('<224f',bad,*([.1]*223)),y)
        with self.assertRaises(ValueError):
            from_fp32(bytes(224*4),y)
        with self.assertRaises(ValueError):
            from_fp32(bytes(224*4),[-1]*32)
        with self.assertRaises(ValueError):
            from_fp32(bytes(224),y)

    def test_fractional_stress(self):
        output=run(self.ops)
        self.assertEqual(output,json.loads((HERE/'stress.json').read_bytes()))
        if (HERE/'stress-native.json').exists():
            native=json.loads((HERE/'stress-native.json').read_bytes())
            compiler=native.pop('compiler')
            self.assertEqual(output,native)
            primary=json.loads((HERE/'result.json').read_bytes())['native']
            self.assertEqual(compiler,primary['compiler'])


if __name__=='__main__':
    unittest.main()
