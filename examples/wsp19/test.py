"""Black-box tests against the statically linked HIA kernels on synthetic inputs."""
import hashlib
import itertools
import json
from pathlib import Path
import random
import struct
import subprocess
import tempfile
import unittest

EXE = Path(__file__).resolve().parent / "target" / "wsp19"
HEADER = b"candidate\twords\tday\ttotal\tknown\tprice\tcash\tndu\n"
BASE = [(i, 4, 4, 10, 20, 30) for i in range(3)]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def panel(*arms):
    return HEADER + b"".join(
        ("\t".join(map(str, (name, words, *row))) + "\n").encode()
        for name, words, rows in arms for row in rows)


def image(changes):
    data = bytearray()
    fields = {}
    for prefix, a, b in (("act_head.2", (1, 64), (2, 1)),
                         ("scorer.1", (2, 768), (4, 2)),
                         ("scorer.3", (1, 768), (1, 1))):
        for suffix, (r, c) in zip("AB", (a, b), strict=True):
            start = len(data)
            data.extend(bytes(4 * r * c))
            fields[f"model.{prefix}.{suffix}"] = dict(
                dtype="F32", shape=[r, c], data_offsets=[start, len(data)])
    info = json.dumps(fields, separators=(",", ":")).encode().ljust(464, b" ")
    for j, v in changes.items():
        struct.pack_into("<f", data, j * 4, v)
    return struct.pack("<Q", len(info)) + info + data


def invoke(data, source=None, bundle=None, commit=None):
    if source is None:
        return subprocess.run([EXE], input=data, capture_output=True)
    with tempfile.TemporaryDirectory() as td:
        f = Path(td, "private.bin")
        f.write_bytes(bundle)
        result = subprocess.run(
            ["bash", "-c", 'exec "$1" --images "$2" "$3" 3<"$4"', "_",
             EXE, sha(source), commit or sha(data), f], input=data, capture_output=True)
        if f.read_bytes() != bundle:
            raise RuntimeError("input changed")
        return result


def exhaustive(rows):
    # Every subset of at most two days. In half-micro units the sharp
    # quantization-adjusted lower contribution is 2*g - 1.
    return [min(sum(2 * row[k] - 1 for j, row in enumerate(rows) if j not in drop)
                for n in range(3) for drop in itertools.combinations(range(len(rows)), n))
            for k in range(3, 6)]


class KernelTest(unittest.TestCase):
    def accept(self, *args):
        r = invoke(*args)
        self.assertEqual(r.returncode, 0, r.stderr)
        result = json.loads(r.stdout)
        self.assertFalse(result["deployment_authorized"])
        self.assertFalse(result["model_forward_recomputed"])
        self.assertEqual(result["live_writes"], 0)
        self.assertEqual(result["panel_sha256"], sha(args[0]))
        return result

    def reject(self, *args):
        r = invoke(*args)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertEqual(r.stdout, b"")

    def test_differential(self):
        rng = random.Random(190019)
        for n in range(3, 19):
            arms = []
            expected = []
            winners = []
            for i in range(64):
                words = rng.randrange(1, 2314)
                name = f"{i:064x}"
                rows = [(j, 9, 9, *(rng.randint(-20, 35) for _ in range(3))) for j in range(n)]
                arms.append((name, words, rows))
                lower = exhaustive(rows)
                mask = sum(1 << k for k, v in enumerate(lower) if v <= 0)
                expected.append((mask, lower))
                if not mask:
                    winners.append((-lower[2], words, name))
            result = self.accept(panel(*arms))
            self.assertEqual(result["offline_pick"], min(winners)[2] if winners else None)
            self.assertEqual([(r["reject_mask"], r["delete2_lower_half_micro"])
                              for r in result["reports"]], expected)

    def test_concentration(self):
        # All one-day deletions stay positive. The two-day loss is real.
        rows = [(i, 1, 1, 1, 1, v) for i, v in enumerate([8, 8, -1, -1])]
        result = self.accept(panel(("0"*64, 1, rows)))
        self.assertEqual(result["reports"][0]["reject_mask"], 4)
        self.assertIsNone(result["offline_pick"])

    def test_quantization_and_coverage(self):
        rows = [(j, 2, 1, v, 1, 2) for j, v in enumerate([9, 8, 1, 0])]
        r = self.accept(panel(("a"*64, 1, rows)))["reports"][0]
        self.assertEqual(r["delete2_lower_half_micro"], [0, 2, 6])
        self.assertEqual(r["reject_mask"], 9)
        self.assertIsNone(r["inverse_readback"])

    def test_extremes_and_ties(self):
        n = 366
        b = 1 << 39
        rows = [(j, 1000000, 1000000, b, b, b) for j in range(n)]
        lo = [(j, 1000000, 1000000, -b, -b, -b) for j in range(n)]
        result = self.accept(panel(("a"*64, 3, rows), ("c"*64, 2, rows),
                                   ("b"*64, 2, rows), ("0"*64, 1, lo)))
        self.assertEqual(result["offline_pick"], "b"*64)
        self.assertEqual(result["reports"][0]["delete2_lower_half_micro"], [(n-2)*(2*b-1)]*3)
        self.assertEqual(result["reports"][-1]["delete2_lower_half_micro"], [n*(-2*b-1)]*3)

    def test_reject(self):
        q = panel(("0"*64, 1, BASE))
        for bad in [b"", HEADER, q+b"\n", q[:-1]+b"\t\n", q.replace(b"price", b"cost"),
                    q.replace(b"30", b"1e50"), q.replace(b"30", b"-549755813889"),
                    q.replace(b"30", b"549755813889"), q.replace(b"30", b"-9223372036854775808"),
                    q.replace(b"4\t4", b"4\t5"), q.replace(b"4\t4", b"1\t-1"),
                    panel(("a"*64, 1, BASE[:2])), panel(("a"*64, 1, BASE[::-1])),
                    panel(("a"*64, 1, BASE + BASE)), panel(("a"*64, 5000, BASE)),
                    panel(("A"*64, 1, BASE)), panel(("a"*64, 1, BASE), ("b"*64, 1, BASE[:-1])),
                    panel(("a"*64, 1, BASE), ("b"*64, 1, BASE), ("a"*64, 1, BASE)),
                    panel(("a"*64, 1, BASE), ("b"*64, 1, [(i, 4, 3, 3, 4, 5) for i in range(3)])),
                    panel(*[(f"{i:064x}", 1, BASE) for i in range(65)])]:
            self.reject(bad)

    def test_whole_image_and_atomic_receipt(self):
        src = image({})
        first = image({66: 1.0})
        for j in (0, 65, 66, 1601, 1602, 1609, 1610, 2377, 2378):
            for bad in (float("nan"), float("inf"), float("-inf")):
                corrupt = image({j: bad})
                # Valid first candidate, invalid last candidate. Nothing can be emitted.
                q = panel((sha(first), 1, BASE), (sha(corrupt), 1, BASE))
                self.reject(q, src, src+first+corrupt)
                self.reject(panel((sha(src), 1, BASE)), corrupt, corrupt+src)
                # Copy the invalid word unchanged into the proposed image. It
                # is absent from the tape, so a changed-word-only check fails.
                dst = image({j: bad, 128: 0.125})
                self.reject(panel((sha(dst), 1, BASE)), corrupt, corrupt+dst)
        locked = image({0: 1, 66: 1})
        self.reject(panel((sha(first), 1, BASE), (sha(locked), 2, BASE)), src, src+first+locked)
        bad = [(i, 2, 2, 2**39+1, 0, 0) for i in range(3)]
        other = image({2378: -1})
        # The second HIA review fails after exchange. The whole result is withheld.
        self.reject(panel((sha(first), 1, BASE), (sha(other), 1, bad)), src, src+first+other)

    def test_exchange(self):
        src = image({})
        x = image({66: 1, 2378: -0.25})
        y = image({1610: -0.3})
        fail = [(j, 4, 4, 1, -1, 1) for j in range(3)]
        data = panel((sha(x), 2, BASE), (sha(y), 1, fail))
        result = self.accept(data, src, src+x+y)
        self.assertEqual(result["source_sha256"], sha(src))
        self.assertEqual(result["offline_pick"], sha(x))
        self.assertEqual([r["reject_mask"] for r in result["reports"]], [0, 2])
        self.assertTrue(all(r["inverse_readback"] for r in result["reports"]))
        self.reject(data, src, src+y+x)
        self.reject(data, src, src+x+y+b"!")
        self.reject(data, src, src+x)
        self.reject(data, x, src+x+y)
        self.reject(data, src, src+x+y, "0"*64)
        self.reject(panel((sha(x), 1, BASE)), src, src+x)
        self.reject(panel((sha(x), 2, BASE[::-1])), src, src+x)
        for bad in (src, image({65: 1}), image({66: float("nan")}),
                    image({2378: float("-inf")}), b"X"+y[1:]):
            self.reject(panel((sha(bad), 1, BASE)), src, src+bad)


if __name__ == "__main__":
    unittest.main(verbosity=2)
