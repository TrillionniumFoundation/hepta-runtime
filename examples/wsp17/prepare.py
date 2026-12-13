"""Make a request from paired seven-class outputs. Only the CLI needs NumPy."""
from hashlib import sha256
import json
import math
import struct


def _integer(v):
    if isinstance(v, bool) or int(v) != v:
        raise ValueError('integer column expected')
    return int(v)


def _vector(v):
    z = list(map(float, v))
    if len(z) != 7 or not all(map(math.isfinite, z)):
        raise ValueError('expected seven finite logits')
    return z


def _image(value):
    if not isinstance(value, bytes) or len(value) != 9988:
        raise ValueError('expected the 9988 byte adapter')
    return value.hex(), sha256(value).hexdigest()


def add_arm(req, candidate, z_candidate):
    encoded, commitment = _image(candidate)
    scores = list(map(_vector, z_candidate))
    h = sha256(b"wsp17/panel/v1\0")
    h.update(bytes.fromhex(req["source"]))
    h.update(candidate)
    for r, z in zip(req['rows'], scores, strict=True):
        h.update(struct.pack('<qqq14d', r['key'], r['day'], r['y'], *r['z_base'], *z))
    req["arms"].append(dict(candidate=encoded, candidate_sha256=commitment,
                             replay_sha256=h.hexdigest(), z_candidate=scores))


def prepare(source, candidate, z_base, z_candidate, y, day, key=None, *,
            allowed_tensors=("model.scorer.3.A",), max_words=768):
    """Use y=-1 for missing labels. key is chronological and strictly increasing."""
    encoded, commitment = _image(source)
    if key is None:
        key = range(len(day))
    rows = [
        dict(key=_integer(i), day=_integer(d), y=_integer(k), z_base=_vector(z))
        for i, d, k, z in zip(key, day, y, z_base, strict=True)
    ]
    req = dict(version='wsp17.preview.v1', source=encoded, source_sha256=commitment,
               rows=rows, allowed_tensors=list(allowed_tensors),
               max_words=_integer(max_words), arms=[])
    add_arm(req, candidate, z_candidate)
    return req


if __name__ == "__main__":
    import argparse
    from pathlib import Path
    import numpy as np

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('source', type=Path)
    p.add_argument('candidate', type=Path)
    p.add_argument('panel', type=Path)
    p.add_argument('--allow', action='append', default=[])
    p.add_argument('--budget', type=int, default=768)
    a = p.parse_args()
    with np.load(a.panel, allow_pickle=False) as f:
        req = prepare(a.source.read_bytes(), a.candidate.read_bytes(),
                      f['z_base'], f['z_candidate'], f['y'], f['day'],
                      f['key'] if 'key' in f.files else None,
                      allowed_tensors=a.allow or ['model.scorer.3.A'], max_words=a.budget)
    print(json.dumps(req, allow_nan=False, separators=(',', ':')))
