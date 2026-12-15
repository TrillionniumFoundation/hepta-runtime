"""Raw-input tests. No daily gains or candidate logits enter this route."""
from fractions import Fraction
import math
from pathlib import Path
import subprocess
import unittest

import numpy as np

from forward_packet import call_binary, native_forward, packet
from test import image, sha

BIN = Path(__file__).resolve().parent / "target" / "wsp19-forward"


def fixture():
    h = np.zeros((360, 7, 768), "<f4")
    h[:, 6, 0] = 1
    labels = np.full(360, 3, int)
    labels[240:] = 6
    return dict(src=image({2378: 1.0}), H=h, W=np.zeros(768), b=0.,
                M=np.array([-13, -6, -2, 0, 2, 6, 13]), V=np.zeros((4, 3)),
                ids=np.arange(360), label=labels, day=30000+np.arange(360)//40,
                cost=np.zeros(360), pay=np.broadcast_to([1., 0.], (360, 3, 2)).copy())


class NativeForward(unittest.TestCase):
    def setUp(self):
        self.m = fixture()
        self.images = [image({1610: 6., 2378: 1.})]
        self.mixes = [Fraction(1)]

    def reject(self, request):
        with self.assertRaises(subprocess.CalledProcessError) as caught:
            request()
        self.assertEqual(caught.exception.stdout, b"")
        self.assertEqual(caught.exception.returncode, 2)

    def test_success(self):
        reply = native_forward(BIN, self.m, self.images, self.mixes)
        self.assertAlmostEqual(reply["source_raw_nll"], math.log(7))
        self.assertEqual(reply["offline_pick"], sha(self.images[0]))
        r = reply["reports"][0]
        self.assertEqual((r["calls"], r["puts"], r["max_holes"]), (60, 0, 0))
        self.assertAlmostEqual(r["mixed_nll"], math.log1p(6*math.exp(-6)), places=13)
        self.assertAlmostEqual(r["prior_nll"], math.log(247))
        self.assertEqual((r["reject_mask"], r["stress_mask"]), (0, 0))
        np.testing.assert_allclose(r["nominal_cash"], [18]*3, atol=1e-12)
        np.testing.assert_allclose(r["nominal_ndu_lower"], [9*(1+15/16)]*3, atol=1e-12)
        # C-block labels cannot change either B prior or F decisions.
        self.m["label"][120:240] = -1
        other = native_forward(BIN, self.m, self.images, self.mixes)
        self.assertNotEqual(reply["packet_sha256"], other["packet_sha256"])
        self.assertEqual(reply["panel_sha256"], other["panel_sha256"])

    def test_stress_and_holes(self):
        self.m["pay"][:, :, 0] = .25
        r = native_forward(BIN, self.m, self.images, self.mixes)
        self.assertIsNone(r["offline_pick"])
        self.assertEqual(r["reports"][0]["reject_mask"], 0)
        self.assertNotEqual(r["reports"][0]["stress_mask"], 0)
        self.m["pay"][240, 1] = np.nan
        r = native_forward(BIN, self.m, self.images, self.mixes)
        self.assertEqual(r["known"], 119)
        self.assertEqual(r["reports"][0]["max_holes"], 1)
        self.assertTrue(r["reports"][0]["reject_mask"] & 8)

    def test_committed_data(self):
        m = self.m
        raw = packet(m, self.images, self.mixes)
        self.reject(lambda: call_binary(BIN, m["src"], self.images, raw[:-1]))
        self.reject(lambda: call_binary(BIN, m["src"], self.images, raw + b"!"))
        self.reject(lambda: call_binary(BIN, m["src"], [image({1611: 2})], raw))
        self.reject(lambda: native_forward(BIN, m, self.images, [Fraction(2)]))
        m["H"][240, 6, 0] += 1
        self.reject(lambda: native_forward(BIN, m, self.images, self.mixes, pinned=sha(raw)))
        m["H"][240, 0, 1] = np.nan
        self.reject(lambda: native_forward(BIN, m, self.images, self.mixes))

    def test_scope_and_chronology(self):
        for pos in [0, 66, 1609, 2378]:
            bad = image({1610: 1, 2378: 1, pos: 2})
            self.reject(lambda: native_forward(BIN, self.m, self.images+[bad], [1, 1]))
        self.m["ids"][245] = 244
        self.reject(lambda: native_forward(BIN, self.m, self.images, self.mixes))


if __name__ == "__main__":
    unittest.main(verbosity=2)
