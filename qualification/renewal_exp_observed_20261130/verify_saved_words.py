#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent byte readback only: never call exp, native binary, or a network."""
import hashlib
import json
from pathlib import Path
import resource
import struct
import time
import numpy as np

ROOT = Path(__file__).resolve().parent
START = time.monotonic()
USAGE = resource.getrusage(resource.RUSAGE_SELF)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    if digest(data) != expected:
        raise ValueError('saved bytes changed: ' + str(path))
    return data


def main():
    protocol_bytes = checked(ROOT / 'PROTOCOL.json',
        '0c303dc754be97e88d5229b984b0915c050e6fc21f406e93bccded8bacf33c11')
    protocol = json.loads(protocol_bytes)
    result = json.loads((ROOT / 'actual_once/RESULT.json').read_bytes())
    if not result['complete'] or not result['actual_score_word_gate_passed']:
        raise ValueError('complete qualified execution required')
    manifest = json.loads(checked(ROOT / 'frozen_inputs/INPUTS.json', protocol['input_manifest_sha256']))
    for spec in manifest['files'].values():
        data = checked(ROOT / 'frozen_inputs' / spec['path'], spec['sha256'])
        if len(data) != spec['bytes']:
            raise ValueError('full frozen file extent')
    stages = {}
    for stage, count in [('public', 99126), ('actual', 72374)]:
        folder = ROOT / 'actual_once' / stage
        receipt = result[stage]
        response = checked(folder / 'NATIVE_RESPONSE.bin', receipt['native_response']['sha256'])
        checked(folder / 'REFERENCE.npz', receipt['reference_npz']['sha256'])
        if len(response) != 20 + 56 * count or response[:12] != b'HXPCMR1\0' + struct.pack('<I', count):
            raise ValueError('exact response extent/header')
        before, after = struct.unpack('<II', response[12:20])
        if (before | after) & 0xe040:
            raise ValueError('RN/gradual control')
        words = np.frombuffer(response[20:], dtype='<u8').reshape(count, 7)
        with np.load(folder / 'REFERENCE.npz', allow_pickle=False) as ref:
            mapping = {'logits': words[:, 0], 'argument': words[:, 1],
                'exp': words[:, 2], 'belief': words[:, 3], 'scores2': words[:, 4:6]}
            counts = {}
            for key, observed in mapping.items():
                expected = np.ascontiguousarray(ref[key], dtype='<f8').view('<u8')
                if expected.shape != observed.shape or not np.array_equal(expected, observed):
                    raise ValueError('all-word readback failed: ' + stage + ':' + key)
                counts[key] = expected.size
            q = ref['q'].astype('<i8', copy=False)
            if not np.array_equal(q.view('<u8'), words[:, 6]):
                raise ValueError('exact grid index bytes')
            if stage == 'actual':
                sealed = (ROOT / 'frozen_inputs/ACTUAL_REFERENCE_SCORE2.f64le').read_bytes()
                if np.ascontiguousarray(words[:, 4:6]).tobytes() != sealed:
                    raise ValueError('original sealed score words')
                prior = np.frombuffer((ROOT / 'frozen_inputs/ACTUAL_FAILED_NATIVE_SCORE2.f64le').read_bytes(), dtype='<u8')
                old_difference = int(np.count_nonzero(prior != np.frombuffer(sealed, dtype='<u8')))
                if old_difference != 2710:
                    raise ValueError('original failed baseline')
            stages[stage] = dict(count=count, compared_f64_words=counts,
                exact_integer_words=count, mismatch_count=0,
                response_sha256=digest(response))
    now = resource.getrusage(resource.RUSAGE_SELF)
    out = dict(schema='hepta.renewal.clipped-exp-independent-readback.v1',
        passed=True, protocol_sha256=digest(protocol_bytes), stages=stages,
        retained_prior_failed_score_words=2710, new_model_forwards=0,
        native_calls=0, exp_calls=0, gradients=0, weights_changed=0,
        wall_seconds=time.monotonic()-START,
        cpu_seconds=now.ru_utime+now.ru_stime-USAGE.ru_utime-USAGE.ru_stime,
        prior_unknown_attempt_cost='UNKNOWN', exact_total_session_cost_known=False)
    with (ROOT / 'INDEPENDENT_READBACK.json').open('x') as stream:
        json.dump(out, stream, indent=2, sort_keys=True)
        stream.write('\n')
    print(json.dumps(out, sort_keys=True))


if __name__ == '__main__':
    main()
