"""Run the real Rust/HIA binary with synthetic tensors and panel data only."""
from copy import deepcopy
import json
import struct
import subprocess
from pathlib import Path

from prepare import prepare, add_arm

EXE = Path(__file__).resolve().parent / "target" / "debug" / "wsp17"


def example():
    header = {}
    data = bytearray()
    for name, shapes in [
        ("act_head.2", [(1, 64), (2, 1)]),
        ("scorer.1", [(2, 768), (4, 2)]),
        ("scorer.3", [(1, 768), (1, 1)]),
    ]:
        for suffix, (r, c) in zip("AB", shapes, strict=True):
            start = len(data)
            data.extend(bytes(r*c*4))
            header["model."+name+"."+suffix] = dict(
                dtype="F32", shape=[r, c], data_offsets=[start, len(data)])
    packed = json.dumps(header, separators=(",", ":")).encode().ljust(464, b' ')
    raw = struct.pack("<Q", len(packed)) + packed + data

    def candidate(k):
        changed = bytearray(raw)
        struct.pack_into("<f", changed, 472+6440, k)
        return bytes(changed)

    def arm(k):
        return [[k if c == label else 0 for c in range(7)] for label in [0, 1]*3]

    q = prepare(raw, candidate(1), arm(0), arm(1), [0, 1]*3, [1, 1, 2, 2, 3, 3])
    add_arm(q, candidate(2), arm(2))
    add_arm(q, candidate(3), arm(0))
    return q


def invoke(q, valid=True):
    result = subprocess.run([EXE], input=json.dumps(q).encode(),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if valid:
        result.check_returncode()
        return json.loads(result.stdout)
    if not result.returncode or result.stdout:
        raise ValueError("bad request produced a receipt")


if __name__ == '__main__':
    q = example()
    report = invoke(q)
    if (report['offline_pick'] != q['arms'][1]['candidate_sha256'] or
            [r['reject_mask'] for r in report['reports']] != [0, 0, 63] or
            any(r['restored'] != q['source_sha256'] for r in report['reports'])):
        raise ValueError('selection or inverse mismatch')
    for key, value in [("live", True), ("max_words", 0), ("source_sha256", "invalid")]:
        invoke({**q, key: value}, valid=False)
    for item, key, value in [('arms', 'new_field', 1), ('rows', 'y', 2),
                             ('rows', 'key', 9), ('arms', 'replay_sha256', 'bad')]:
        broken = deepcopy(q)
        broken[item][0][key] = value
        invoke(broken, valid=False)
    q['arms'].reverse()
    if invoke(q)['offline_pick'] != report['offline_pick']:
        raise ValueError("arm permutation changed the result")
    print("Selection, inverse, order invariance, seven malformed requests OK")
