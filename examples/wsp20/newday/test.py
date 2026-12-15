"""No private inputs. Exercise the intervention semantics against a deliberate small circuit."""
from collections import Counter
from hashlib import sha256
from types import SimpleNamespace as NS
import unittest

import numpy as np

from audit import envelope
from branch import PROBES, walk
from target.controller import BLANK, SLICE, Preview


def memory(n, l, h, amount, values):
    # All lower-bound cells are equal on this fixture. Both floor corners win.
    def index(i):
        x = min(4., max(-4., (i / 4 - 4. - amount) * 16 / 15))
        return int((x + 4.) * 4)
    return index(l), index(h)


def score(acts, pays, lag, fee):
    cash = np.where(acts, acts * pays[:, lag, 0] - pays[:, lag, 1] - fee, 0.)
    lo = hi = short = 0.
    for i in reversed(range(len(acts))):
        r = cash[i]
        if np.isnan(r):
            lo, hi = -4., 4.
            short = -4.
        else:
            def fold(x):
                return min(4., max(-4., r + x * 15 / 16))
            lo, hi, short = fold(lo), fold(hi), fold(short if i % 4 != 3 else 0.)
        if i == 4:
            end = short
    return [np.nansum(cash), lo, hi, short + end, np.isnan(cash).sum(),
            (acts > 0).sum(), (acts < 0).sum()]


class Interventions(unittest.TestCase):
    def setUp(self):
        w = np.zeros((40, *SLICE), "<f4")
        lo = np.zeros((41, *SLICE), "<f8")
        w[32, 2, 2, 528] = 1
        w[33, 2, 1, :528] = -1
        w[36, 2, 2, 528] = 2
        w[36, 1, 2, 528] = -1
        self.pr = NS(W=w, L=lo)
        self.image = w.tobytes() + lo.tobytes()
        self.sha = sha256(self.image).hexdigest()
        self.view = Preview()
        y = np.zeros((8, 3, 2))
        y[0, :, 0] = 2.
        self.p = NS(t=np.arange(8), s=np.array([2] * 4 + [1] * 4), y=y)
        self.c = Counter()

    def run_mode(self, mode, expected, base=None, at=0, op=None):
        law = NS(memory=memory, decide=lambda *args: np.array(expected))
        return walk(self.view, self.pr, law, NS(score=score), self.p,
                    mode, 1, 0., self.c, base, at, op)

    def test_one_step_undo(self):
        with self.view.apply(self.image, self.sha):
            base = self.run_mode("joint", [1, -1, 0, 0, 0, 0, 0, 0])
            variants = {op: self.run_mode("joint", None, base, 1, op) for op in PROBES}
            for op, result in variants.items():
                self.assertEqual(result.actions[0], 1)
                self.assertEqual(result.actions[1], -1 if op == "reset_low" else 0)
            fork = self.run_mode("joint", None, base, 0, "erase_readout")
            self.assertEqual(fork.actions.tolist(), [0, 0, 0, 0, -1, 0, 0, 0])
            self.assertEqual(self.c["writes"], self.c["inverses"])
            self.assertEqual(self.view.digest(), self.sha)
        self.assertEqual(self.view.digest(), BLANK)

    def test_hour_stop_expires(self):
        with self.view.apply(self.image, self.sha):
            base = self.run_mode("hour", [0, 0, 0, 0, -1, 0, 0, 0])
            self.assertEqual(base.moves[:4], [2] * 4)
            alt = self.run_mode("hour", None, base, 0, "other_layer")
            self.assertEqual(alt.actions.tolist(), [1, 0, 0, 0, -1, 0, 0, 0])

    def test_missing_keeps_halt(self):
        self.p.y[0] = np.nan
        with self.view.apply(self.image, self.sha):
            base = self.run_mode("hour", [0, 0, 0, 0, -1, 0, 0, 0])
            alt = self.run_mode("hour", None, base, 0, "other_layer")
            self.assertEqual(alt.actions.tolist(), [1] + [0] * 7)
            self.assertEqual(alt.score[4], 1)

    def test_prefix_bound(self):
        self.p.y[0, :, 0] = -5.
        a, b = np.zeros(8, int), np.zeros(8, int)
        a[0] = b[0] = a[1] = 1
        low, high, same = envelope(self.p, a, b, 1, 0.)
        self.assertEqual((low, high, same), (-4., -1.25, True))


if __name__ == "__main__":
    unittest.main()
