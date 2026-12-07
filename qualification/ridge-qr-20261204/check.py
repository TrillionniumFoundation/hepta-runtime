#!/usr/bin/env python3
"""Compare the native plan with independent NumPy augmented least squares.

The fixture uses public training rows only. This is numerical qualification,
not a held-out task-quality, financial-return or whole-model evaluation.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

import numpy as np


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    fixture = json.loads((here / 'public_pen_fixture.json').read_text())
    params = fixture['parameters']
    result = subprocess.run([str(args.binary.resolve())], input=json.dumps(params),
                            text=True, capture_output=True, timeout=45, check=True)
    report = json.loads(result.stdout)
    x = np.array(params['features'], dtype=np.float64)
    y = np.array(params['targets'], dtype=np.float64)
    base = np.array(params['base_weights'], dtype=np.float64)
    sample_weights = np.array(params['sample_weights'], dtype=np.float64)
    expected = []
    for output in range(len(base)):
        scale = np.sqrt(sample_weights[:, output])
        augmented = np.vstack([scale[:, None] * x, np.sqrt(params['lambda']) * np.eye(x.shape[1])])
        target = np.r_[scale * (y[:, output] - x @ base[output]), np.zeros(x.shape[1])]
        delta = np.linalg.lstsq(augmented, target, rcond=None)[0]
        expected.append(base[output] + delta)
    expected = np.array(expected)
    found = np.array(report['weights_f64'])
    error = np.abs(found - expected)
    relative = np.linalg.norm(found - expected) / np.linalg.norm(expected)
    assert error.max() < 1e-5 and relative < 1e-8, (error.max(), relative)
    assert report['augmented_qr_fallback_outputs'] == len(base)
    assert report['operation_budget_units'] <= report['maximum_operation_budget_units'] == 80_000_000
    assert report['production_eligible'] is False and report['gradient_steps'] == 0
    before = bytearray(base.astype('<f4').tobytes())
    for edit in report['f32_element_edits']:
        offset = 4 * edit['index']
        assert before[offset:offset + 4].hex() == edit['expected_hex']
        before[offset:offset + 4] = bytes.fromhex(edit['replacement_hex'])
    stored = np.array(report['weights_f32'], dtype='<f4').tobytes()
    assert bytes(before) == stored
    print(json.dumps({'schema': 'hepta.public-pen-ridge-qr-parity.v1',
                      'source_model_sha256': fixture['source_model_sha256'],
                      'parameter_request_sha256': report['request_sha256'],
                      'native_binary_sha256': hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                      'numpy_version': np.__version__, 'max_absolute_weight_error': float(error.max()),
                      'relative_l2_weight_error': float(relative), 'exact_f32_patch_verified': True,
                      'operation_wall_seconds': report['native_operation_wall_seconds'],
                      'heldout_task_quality_measured': False, 'production_eligible': False}, indent=2))


if __name__ == '__main__':
    main()
