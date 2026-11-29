"""No model calls: draft refusal and a complete nine-payload seal boundary."""
from pathlib import Path
import tempfile
import unittest
from bindings import active, complete_seal, HERE
from contract import ARMS, SEEDS, save, sha


class SealTests(unittest.TestCase):
    def test_draft_cannot_execute_real_inputs(self):
        with self.assertRaises(ValueError):
            active(dict(status="DRAFT_NO_REAL_EXECUTION",worker_source_files={},worker_source_commit=None))

    def test_every_head_must_match_before_a_held_stage(self):
        with tempfile.TemporaryDirectory() as d:
            work=Path(d)
            rows={}
            for seed in SEEDS:
                directory=work/str(seed)/"native"
                directory.mkdir(parents=True)
                raw=b'{"public_synthetic_record":true}\n'
                (directory/"RESULT.json").write_bytes(raw)
                heads={}
                for arm in ARMS:
                    payload=bytes(98304)
                    (directory/(arm+".f32")).write_bytes(payload)
                    heads[arm]=sha(payload)
                rows[str(seed)]=dict(result_sha256=sha(raw),selected_sha256=heads)
            save(work/"ALL_HEADS_SEALED.json",dict(
                protocol_sha256=sha((HERE/"PROTOCOL.json").read_bytes()),parents=rows))
            self.assertEqual(len(complete_seal(work,dict(seeds=SEEDS,arms=ARMS))["parents"]),3)
            (work/"557/native/scale_free.f32").write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                complete_seal(work,dict(seeds=SEEDS,arms=ARMS))


if __name__=="__main__":
    unittest.main()
