"""Independent arithmetic fixtures and old B49 compatibility; no native/models."""
from pathlib import Path
from fractions import Fraction as Q
import hashlib
import json
import struct
import time
from independent_reference import decode, encode_exact64 as enc, project, round_word, MAX32

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(path, expected):
    raw = path.read_bytes()
    assert sha(raw) == expected, str(path)
    return raw


def cases():
    rows = []

    def add(name, p, eta, x, expected=None, reject=False):
        rows.append(dict(name=name, parent_word=p, eta_word=eta, query_word=x,
                         expected_word=expected, reject=reject))

    for p in (0, 0x80000000):
        for eta in (0, 1 << 63):
            for x in (0, 1 << 63):
                add(f"zeros-{p:x}-{eta:x}-{x:x}", p, eta, x, 0)
    for negative in (False, True):
        sign32, sign64 = (1 << 31, 1 << 63) if negative else (0, 0)
        tiny = -Q(1, 1 << 150) if negative else Q(1, 1 << 150)
        add(f"underflow-tie-{negative}", 0, enc(1), enc(tiny), sign32)
        add(f"min64-query-{negative}", 0, enc(1), sign64 | 1, sign32)
        add(f"min64-eta-{negative}", 0, 1, enc(decode(sign32 | 1, 32)), sign32)
    add("negative-underflow-zero-box", 0, 0, 0x8000000000000001, 0x80000000)
    for lo in (0, 1, 2, 0x007FFFFF, 0x00800000, 0x3F7FFFFF, 0x3F800000, 0x3FFFFFFF, MAX32-1):
        midpoint = (decode(lo, 32) + decode(lo+1, 32)) / 2
        even = lo if not lo & 1 else lo+1
        for negative in (False, True):
            add(f"tie-{lo:x}-{negative}", 0, 0x7FEFFFFFFFFFFFFF,
                enc(-midpoint if negative else midpoint), even | (0x80000000 if negative else 0))
    add("original-counterexample", round_word(Q(3, 1 << 25)), enc(Q(1, 2)),
        enc(Q(1, 2) + Q(3, 1 << 25)), 0x3F000001)
    for sign in (0, 0x80000000):
        p, opposite = MAX32 | sign, MAX32 | (sign ^ 0x80000000)
        add(f"max-zero-eta-{sign}", p, 0, enc(decode(p, 32)), p)
        add(f"max-F64-eta-{sign}", p, 0x7FEFFFFFFFFFFFFF, enc(decode(opposite, 32)), opposite)
    for x in (0x7FEFFFFFFFFFFFFF, 0xFFEFFFFFFFFFFFFF, 0x7FF0000000000000,
              0xFFF0000000000000, 0x7FF8000000000001, 0x7FF0000000000001):
        add(f"bad-query-{x:x}", 0, enc(1), x, reject=True)
    for eta in (0x8000000000000001, 0xBFF0000000000000, 0xFFEFFFFFFFFFFFFF,
                0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000001, 0x7FF0000000000001):
        add(f"bad-eta-{eta:x}", 0, eta, 0, reject=True)
    for p in (0x7F800000, 0xFF800000, 0x7FC00001, 0x7F800001, 1 << 32):
        add(f"bad-parent-{p:x}", p, enc(1), 0, reject=True)
    return rows


def head_words(raw):
    n = int.from_bytes(raw[:8], "little")
    h, payload = json.loads(raw[8:8+n]), raw[8+n:]
    arrays = {}
    for name, shape in (("network.w2", [4, 48]), ("network.b2", [4])):
        item = h[name]
        assert item["dtype"] == "F32" and item["shape"] == shape
        a, b = item["data_offsets"]
        arrays[name] = [v[0] for v in struct.iter_unpack("<I", payload[a:b])]
    return [arrays["network.w2"][48*i:48*(i+1)] + [arrays["network.b2"][i]] for i in range(4)]


def norm2(a, b):
    return sum(((decode(x, 32)-decode(y, 32))**2 for ar, br in zip(a, b) for x, y in zip(ar, br)), Q())


def rat(x):
    return {"numerator": str(x.numerator), "denominator": str(x.denominator)}


def main():
    start = time.perf_counter()
    source = pin(ROOT / "b49_training/storage_repair_v1/f32_box_projection.py", "377ad1672e4fc7ad73601771e98c8fd8b8b2664a44c0043b33d92df06d2fab3b")
    old = {"__name__": "frozen_scalar_reference"}
    exec(compile(source, "frozen_scalar_reference.py", "exec"), old)
    rows, valid, invalid = cases(), 0, 0
    for row in rows:
        try:
            found = project(row["parent_word"], row["eta_word"], row["query_word"])
        except ValueError:
            assert row["reject"], row["name"]
            invalid += 1
            continue
        assert not row["reject"] and found["stored_word"] == row["expected_word"], row["name"]
        prior = old["project_coordinate"](row["parent_word"], decode(row["eta_word"], 64), decode(row["query_word"], 64))
        assert all(found[k] == prior[k] for k in found), row["name"]
        row["expected_fields"] = found
        valid += 1
    inp = ROOT / "b49_training/private_preparation/inputs16"
    p = pin(inp / "BP4.safetensors", "1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134")
    r = pin(inp / "R.safetensors", "4fb6dc02dfd1ed5f6c7622efbe61d0d7650dd195fa3d0a356a12c482eb14e429")
    c = pin(ROOT / "b49_training/storage_repair_v1/execution/scientific/B49_ADAM_F32BOX_REPAIRED.safetensors", "c2b9eb4de47accedccb686b28ba2935c372b5b16d5de96f9f0ab384db328d6f0")
    t = pin(ROOT / "b49_training/execution_local/scientific/FINAL_UNROUNDED_B49.f64le", "27c0bf7ad266ccaa3a0ee6b1d48186b3c062558b9a2a27f7b8b77904971443b7")
    parent, reference, repaired = map(head_words, (p, r, c))
    theta = [x[0] for x in struct.iter_unpack("<Q", t)]
    assert len(theta) == 49 and parent[:3] == repaired[:3]
    stored = [project(pw, enc(Q(1, 2)), x)["stored_word"] for pw, x in zip(parent[3], theta)]
    assert stored == repaired[3]
    full_r4, parent_l2, fixed_r4 = norm2(repaired, reference), norm2(repaired, parent), norm2(parent[:3], reference[:3])
    assert full_r4 == Q(3058636715047836780533, 295147905179352825856)
    assert full_r4 != parent_l2 and fixed_r4 > 0
    result = {"status": "PASS_REFERENCE_ONLY_NOT_NATIVE_QUALIFICATION", "reference_sha256": sha((HERE / "independent_reference.py").read_bytes()),
              "driver_sha256": sha(Path(__file__).read_bytes()), "synthetic_valid": valid, "synthetic_reject": invalid,
              "old_scalar_field_agreements": valid, "saved_B49_words_checked": 49, "saved_B49_words_byte_identical": True,
              "saved_B49_words_sha256": sha(b"".join(x.to_bytes(4, "little") for x in stored)),
              "full196_independent_R_norm2": rat(full_r4), "full196_parent_L2_norm2": rat(parent_l2),
              "fixed_first147_R_norm2": rat(fixed_r4), "new_model_calls": 0, "new_native_calls": 0,
              "new_training_calls": 0, "new_checkpoint_artifacts": 0, "new_unexposed_samples": 0,
              "wall_seconds": time.perf_counter() - start}
    (HERE / "INDEPENDENT_REFERENCE_CASES.json").write_text(json.dumps(rows, indent=2) + "\n")
    (HERE / "INDEPENDENT_REFERENCE_RESULT.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
