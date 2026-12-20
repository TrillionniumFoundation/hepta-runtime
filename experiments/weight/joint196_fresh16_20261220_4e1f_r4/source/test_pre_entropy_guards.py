"""Control/identity tests; no NumPy, RNG, model, world or DP invocation."""
from pathlib import Path
import tempfile,unittest
from fresh16_support import ROOT,Evidence,read_pin,release_gate,sha
class Guards(unittest.TestCase):
    def test_draft_cannot_release_even_if_candidate_flag_set(self):
        p={"schema":"hepta-joint196-fresh16-frozen-v1","status":"DRAFT","candidate_set_finalized":True}
        with self.assertRaisesRegex(ValueError,"draft cannot execute"):release_gate(p,ROOT)
    def test_final_candidate_decision_is_required(self):
        p={"schema":"hepta-joint196-fresh16-frozen-v1","status":"FROZEN_APPROVED","candidate_set_finalized":False}
        with self.assertRaisesRegex(ValueError,"final LP decision required"):release_gate(p,ROOT)
    def test_same_length_changed_input_rejected(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'preparation') as d:
            p=Path(d)/'input';p.write_bytes(b'first');pin={"path":str(p),"bytes":5,"sha256":sha(b'first')}
            self.assertEqual(read_pin(pin),b'first');p.write_bytes(b'other')
            with self.assertRaisesRegex(ValueError,"exact whole-file identity"):read_pin(pin)
    def test_existing_evidence_preserved_and_overflow_never_created(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'preparation') as d:
            p=Path(d)/'event';e=Evidence(p,2097152);e.raw('first',b'original')
            with self.assertRaises(FileExistsError):Evidence(p,2097152)
            with self.assertRaisesRegex(ValueError,"total output cap"):e.raw('overflow',b'x'*1048576)
            self.assertEqual((p/'first').read_bytes(),b'original');self.assertFalse((p/'overflow').exists())
if __name__=='__main__':unittest.main(verbosity=2)
