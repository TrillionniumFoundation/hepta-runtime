"""Read-only analysis of retained adapter factors, not a quality evaluation."""
import argparse
import hashlib
import json
import struct
from pathlib import Path
import numpy as np

PINS = ['52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73',
        '94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0']

def read(path, digest):
    raw = Path(path).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == digest
    n = struct.unpack_from('<Q', raw)[0]
    h = json.loads(raw[8:8+n]); payload = memoryview(raw)[8+n:]
    arrays, spans = {}, []
    for key, value in h.items():
        if key == '__metadata__': continue
        lo, hi = value['data_offsets']; shape = value['shape']
        assert value['dtype'] == 'F32' and 0 <= lo <= hi <= len(payload)
        assert all(type(v) is int and v > 0 for v in shape)
        assert hi-lo == 4*int(np.prod(shape))
        arrays[key] = np.frombuffer(payload[lo:hi], '<f4').reshape(shape).copy()
        assert np.isfinite(arrays[key]).all()
        spans.append((lo, hi))
    spans.sort()
    assert spans[0][0] == 0 and spans[-1][1] == len(payload)
    assert all(a[1] == b[0] for a,b in zip(spans, spans[1:]))
    return arrays, {'sha256':digest, 'bytes':len(raw), 'tensor_count':len(arrays),
                    'stored_f32_parameters':sum(a.size for a in arrays.values())}

def stats(a):
    singular = np.linalg.svd(a, compute_uv=False)
    threshold = max(float(singular[0])*1e-10, np.finfo(np.float64).tiny)
    return {'shape':list(a.shape), 'frobenius_norm':float(np.linalg.norm(a)),
            'max_absolute':float(np.max(np.abs(a))), 'singular_values':singular.tolist(),
            'numerical_rank':int(np.sum(singular > threshold)), 'relative_rank_cutoff':1e-10,
            'nonzero_coordinates':int(np.count_nonzero(a))}

def run(args):
    parent, pmeta = read(args.parent, PINS[0]); child, cmeta = read(args.candidate, PINS[1])
    assert set(parent) <= set(child)
    shared = sorted(parent); added = sorted(set(child)-set(parent)); modules = []
    for prefix in sorted({k[:-2] for k in child if k.endswith('.A')}):
        a, b = child[prefix+'.A'], child[prefix+'.B']
        assert a.shape[0] == b.shape[1]
        candidate = b.astype(np.float64) @ a.astype(np.float64)
        present = prefix+'.A' in parent
        original = (parent[prefix+'.B'].astype(np.float64) @ parent[prefix+'.A'].astype(np.float64)
                    if present else np.zeros_like(candidate))
        modules.append({'module':prefix, 'factor_rank':a.shape[0], 'present_in_parent':present,
                        'parent_unscaled_BA':stats(original), 'candidate_unscaled_BA':stats(candidate),
                        'difference_unscaled_BA':stats(candidate-original)})
    report = {'scope':'stored factors only; no forward pass or deployment', 'parent':pmeta,
        'candidate':cmeta, 'shared_tensor_count':len(shared), 'added_tensor_names':added,
        'shared_f32_bits_changed':sum(int(np.count_nonzero(parent[k].view('u4') != child[k].view('u4'))) for k in shared),
        'shared_numerical_values_changed':sum(int(np.count_nonzero(parent[k] != child[k])) for k in shared),
        'added_f32_parameters':sum(child[k].size for k in added), 'modules':modules,
        'convention':'B@A in F64 after exact F32 widening. Runtime scale is not assumed.',
        'limitations':['No base tensor norms, activations or prediction quality inferred.',
                       'Added ACT module compared to zero effective contribution, not fictitious stored parent factors.',
                       'Numerical matrix rank is not a claim of circuit understanding.']}
    with Path(args.output).open('x') as f:
        json.dump(report,f,indent=2,allow_nan=False); f.write('\n')
    print(json.dumps(report,indent=2))

if __name__ == '__main__':
    p=argparse.ArgumentParser()
    for field in ['parent','candidate','output']: p.add_argument('--'+field,required=True)
    run(p.parse_args())
