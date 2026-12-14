"""Exercise the actual MCP stdio route with public, deterministic source files.

This synthetic ABI and transport fixture contains no checkpoint or market data.
The private protocol check uses the same driver on the frozen archive bundle.
"""
from pathlib import Path
import argparse
import hashlib
import json
import struct
import subprocess
import sys


def digest(value):
    return hashlib.sha256(value).hexdigest()


def create(root):
    source = root / 'source'
    source.mkdir(parents=True, exist_ok=False)
    adapter_meta = {}
    offset = 0
    for name, shape, count in [
        ('model.act_head.2.A', [1, 64], 64),
        ('model.act_head.2.B', [2, 1], 2),
        ('model.scorer.1.A', [2, 768], 1536),
        ('model.scorer.1.B', [4, 2], 8),
        ('model.scorer.3.A', [1, 768], 768),
        ('model.scorer.3.B', [1, 1], 1),
    ]:
        adapter_meta[name] = dict(dtype='F32', shape=shape,
                                  data_offsets=[offset, offset + count * 4])
        offset += count * 4
    header = json.dumps(adapter_meta, separators=(',', ':')).encode() + b'     '
    assert len(header) == 464 and offset == 9516
    adapter = struct.pack('<Q', len(header)) + header + bytes(offset - 4) + struct.pack('<f', 1)
    assert len(adapter) == 9988
    (source / 'adapter.safetensors').write_bytes(adapter)
    base_meta = {}
    pieces = []
    offset = 0
    for name, shape, values in [
        ('scorer.1.weight', [768, 768], [float(j == k) for j in range(768) for k in range(768)]),
        ('scorer.1.bias', [768], [0.] * 768),
        ('scorer.3.weight', [1, 768], [0.] * 768),
        ('scorer.3.bias', [1], [0.]),
    ]:
        raw = struct.pack('<' + 'f' * len(values), *values)
        base_meta[name] = dict(dtype='F32', shape=shape,
                               data_offsets=[offset, offset + len(raw)])
        offset += len(raw)
        pieces.append(raw)
    header = json.dumps(base_meta, separators=(',', ':')).encode()
    base = struct.pack('<Q', len(header)) + header + b''.join(pieces)
    (source / 'base.safetensors').write_bytes(base)
    hours, records, vectors = [], [], []
    for h, phase in enumerate(['B', 'C', 'F', 'F']):
        start = 1_700_006_400_000 + h * 86_400_000
        hours.append(dict(day=h, phase=phase, start_ms=start))
        for t in range(4):
            records.append(dict(slot=h * 4 + t, anchor=start + t * 900_000 + 450_000,
                                y=3, quotes=[[(q - 23) * 10_000, 100000, 100001] for q in range(24)],
                                pay=[[0.2, 0.1]] * 3))
            for k in range(7):
                vectors += [k - 3., 3. - k] + [0.] * 766
    x = struct.pack('<' + 'f' * len(vectors), *vectors)
    meta = dict(schema='hepta.wsp.ndu.panel.v1', quote_clock='relative_to_anchor_ms',
                base_sha256=digest(base), adapter_sha256=digest(adapter),
                settled_sha256='1' * 64, manifest_sha256='2' * 64,
                cache_sha256=['3' * 64], x_sha256=digest(x), hours=hours, records=records)
    header = json.dumps(meta, separators=(',', ':')).encode()
    (root / 'panel02.bin').write_bytes(b'W18NDU01' + struct.pack('<Q', len(header)) + header + x)
    return dict(base=str(source / 'base.safetensors'), adapter=str(source / 'adapter.safetensors'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    root = args.work.resolve()
    cfg = create(root)
    subprocess.run([sys.executable, '-B', str(Path(__file__).with_name('protocol_test.py')),
                    str(root), str(binary)], input=json.dumps(cfg), text=True, check=True)
