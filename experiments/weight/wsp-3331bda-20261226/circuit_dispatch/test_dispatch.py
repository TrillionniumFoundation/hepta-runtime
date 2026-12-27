"""Independent finite checks on the graph prior, signed matching and physical addresses."""
import itertools
import json
import math
from pathlib import Path
import struct
import unittest

from oracle import Golden, PRIOR, Refusal, decode, dispatch, reference, topology
from run import decision, materialize, moved, offset, route, split
from certificate import certificate, census


def dense(h):
    return split([0.25+i/(1 << 16) for i in range(90*h+4)], h)


def tiny(vectors, out):
    return [[v for p in vectors for v in [*p, *([0.]*83)]], [0.]*2, list(out)+[0.]*6, [0.]*4]


def pack(header, data):
    body = json.dumps(header, separators=(",", ":")).encode()
    body += b' ' * (-len(body) % 8)
    return struct.pack("<Q", len(body))+body+data


def brute(target_vectors, target_out):
    src = [(1, 0), (0, 1)]
    old_out = (1, -1)
    plans = []
    for perm in itertools.permutations(range(2)):
        for signs in itertools.product((-1, 1), repeat=2):
            differences = []
            for i in range(2):
                j, s = perm[i], signs[i]
                for lane in range(2):
                    if target_vectors[j][lane] != s*src[i][lane]:
                        differences.append((0, i*85+lane, j*85+lane, s))
                if target_out[j] != s*old_out[i]:
                    differences.append((2, i, j, s))
            if len(differences) <= 1:
                plans.append((tuple((p+1)*s for p, s in zip(perm, signs)), differences))
    return plans


class CircuitTests(unittest.TestCase):
    def test_all_signed_two_unit_explanations(self):
        a, ar, ap = materialize(tiny([(1, 0), (0, 1)], [1, -1]), 3, {0})
        vecs = [p for p in itertools.product((-1, 0, 1), repeat=2) if any(p)]
        trials = 0
        totals = [0, 0, 0]
        for pair in itertools.permutations(vecs, 2):
            if pair[0] == tuple(-x for x in pair[1]):
                continue
            for out in itertools.product((-1, 1), repeat=2):
                b, br, bp = materialize(tiny(pair, out), trials, {2})
                plans = brute(pair, out)
                totals[min(2, len(plans))] += 1
                expected = None
                if len(plans) == 1:
                    mapping, changed = plans[0]
                    delta = None
                    if changed:
                        t, i, j, sign = changed[0]
                        delta = ap[t, i], bp[t, j], sign
                    expected = ar, br, mapping, delta
                for fn, args in [(dispatch, (Golden,)), (reference, ())]:
                    got, _ = decision(fn, *args, a, b, PRIOR)
                    self.assertEqual(got, expected)
                trials += 1
        self.assertEqual(trials, 192)
        self.assertEqual(totals, [136, 40, 16])

    def test_all_lanes_and_signs(self):
        m = dense(1)
        for sign, wire in itertools.product((1, -1), range(94)):
            z = moved(m, [0], [sign])
            role, lane = route(wire)
            t = role-1
            ix = offset(role, 1, 0, lane)
            z[t][ix] += .25
            a, ar, ap = materialize(m, wire, {0, 2})
            b, br, bp = materialize(z, 1000+wire, set())
            expected = ar, br, (sign,), (ap[t, ix], bp[t, ix], sign if role < 4 else 1)
            self.assertEqual(dispatch(Golden, a, b, PRIOR), expected)
            self.assertEqual(reference(a, b, PRIOR), expected)

    def test_every_layout_on_supported_widths(self):
        trials = 0
        for h in range(1, 85):
            if h == 4:
                continue
            for s, t in itertools.product((1, -1), repeat=2):
                dims = [(h, 85)[::s], (h,), (4, h)[::t], (4,)]
                codes = (s, 2, 3*t, 4)
                for order in itertools.permutations(range(4)):
                    records = [(dims[i], ()) for i in order]
                    self.assertEqual(topology(Golden, records),
                                     (h, tuple(codes[i] for i in order), tuple(order.index(i) for i in range(4))))
                    trials += 1
        self.assertEqual(trials, 83*4*24)

    def test_topology_refusals(self):
        for h in (4, 85):
            a, *_ = materialize(dense(h), 35, {2})
            for fn, args in [(dispatch, (Golden,)), (reference, ())]:
                with self.assertRaisesRegex(Refusal, "graph"):
                    fn(*args, a, a, PRIOR)
        a, *_ = materialize(dense(5), 3, {})
        b, *_ = materialize(dense(6), 4, {0})
        with self.assertRaisesRegex(Refusal, "width"):
            dispatch(Golden, a, b, PRIOR)
        with self.assertRaisesRegex(Refusal, "missing_interface"):
            dispatch(Golden, a, a, ("relu", 85, 4, "same"))

    def test_ignored_misleading_names(self):
        a, *_ = materialize(dense(5), 3, {2})
        n = int.from_bytes(a[:8], "little")
        d = json.loads(a[8:8+n])
        bad = {k: v for k, v in zip(("b2", "w1", "w2", "b1"), reversed(list(d.values())))}
        b = pack(bad, a[8+n:])
        self.assertEqual(dispatch(Golden, a, b, PRIOR), dispatch(Golden, a, a, PRIOR))

    def test_reject_malformed_input(self):
        a, *_ = materialize(dense(5), 9, {2})
        n = int.from_bytes(a[:8], "little")
        body = a[8+n:]
        for bad in [a[:-1], a+b"!", b"", b"\xff"*42,
                    a[:8+n]+struct.pack("<d", math.inf)+body[8:],
                    a[:8+n]+struct.pack("<d", math.nan)+body[8:],
                    struct.pack("<Q", 16)+b'{"a":0,"a":1}   '+body]:
            with self.assertRaises(Refusal):
                decode(bad)
        for key, val in (("dtype", "F32"), ("data_offsets", [0, 0]), ("shape", [True])):
            d = json.loads(a[8:8+n])
            d[next(iter(d))][key] = val
            with self.assertRaises(Refusal):
                decode(pack(d, body))
        d = json.loads(a[8:8+n])
        first = min(d.values(), key=lambda r: r["data_offsets"][0])
        first["data_offsets"] = [x+8 for x in first["data_offsets"]]
        with self.assertRaises(Refusal):
            decode(pack(d, body))

    def test_same_function_ambiguous_duplicate(self):
        a = dense(2)
        a[0][85:] = a[0][:85]
        a[1][1] = a[1][0]
        b = [x[:] for x in a]
        for i in range(4):
            b[2][2*i] += .125
            b[2][2*i+1] -= .125
            self.assertEqual(sum(a[2][2*i:2*i+2]), sum(b[2][2*i:2*i+2]))
        ra = materialize(a, 8, {2})[0]
        rb = materialize(b, 9, {0})[0]
        with self.assertRaisesRegex(Refusal, "duplicate_incoming"):
            dispatch(Golden, ra, rb, PRIOR)

    def test_unknown_history_can_masquerade_as_one_word(self):
        # Two incoming edits equal one outgoing edit after changing the hidden sign.
        a = [[1., 2.]+[0.]*83, [0.], [3., 0., 0., 0.], [0.]*4]
        b = [x[:] for x in a]
        b[0][:2] = [-1., -2.]
        ra, _, pa = materialize(a, 41, {0})
        rb, _, pb = materialize(b, 42, {2})
        result = dispatch(Golden, ra, rb, PRIOR)
        self.assertEqual(result[-1], (pa[2, 0], pb[2, 0], -1))
        self.assertEqual(result[2], (-1,))
        self.assertEqual(a[2], b[2])

    def test_separation_certificate(self):
        m = dense(2)
        a = materialize(m, 1, {0, 2})[0]
        self.assertTrue(certificate(a)["sufficient"])
        self.assertEqual(census(a)["local_witnesses"], 2*90*2+4)
        m[0][85:] = m[0][:85]
        b = materialize(m, 2, set())[0]
        cert = certificate(b)
        self.assertEqual(cert["minimum_signed_incoming_distance"], 1)
        self.assertFalse(cert["sufficient"])
        with self.assertRaisesRegex(Refusal, "no_certificate"):
            census(b)

    def test_public_trace(self):
        here = Path(__file__).resolve().parent
        a = json.loads((here/"golden.json").read_bytes())
        self.assertEqual((a["comparisons"], a["edits"], a["forward_calls"]), (36, 0, 0))
        self.assertEqual(a["counters"]["target_addresses"], 22*4324+3*634)
        from verify import validate
        data = json.loads((here/"native.json").read_bytes())
        validate(data)
        data["counters"]["reads"] += 1
        with self.assertRaises(AssertionError):
            validate(data)

    def test_orbit_distance(self):
        m = dense(3)
        actual = certificate(materialize(m, 9, {0, 2})[0])["signed_orbit_distance"]
        distances = []
        for p in itertools.permutations(range(3)):
            for signs in itertools.product((1, -1), repeat=3):
                c = moved(m, p, signs)
                if c != m:
                    distances.append(sum(x != y for a, b in zip(c, m) for x, y in zip(a, b)))
        self.assertEqual(min(distances), actual)


if __name__ == "__main__":
    unittest.main()
