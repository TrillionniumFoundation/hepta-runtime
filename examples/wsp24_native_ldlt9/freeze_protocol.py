"""Create-only recovery binding before requalifying the restored9D image."""
from __future__ import annotations

import argparse
import datetime
import json
from pathlib import Path

import numpy as np

from api import packet, sha
from contract import CONSTANTS
from qualify import problems, refusal_cases, SEED, BACKWARD_LIMIT, FORWARD_FLOOR, FORWARD_CONDITION_MULTIPLIER

HERE = Path(__file__).resolve().parent
SOURCES = ['api.py', 'build.py', 'contract.py', 'freeze_protocol.py', 'qualify.py', 'solver.pseudo', 'solver.hepta']


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--target', required=True, type=Path)
    ap.add_argument('--output', type=Path, default=HERE / 'PROTOCOL_FROZEN.json')
    args = ap.parse_args()
    build_bytes = (args.target / 'build.json').read_bytes()
    build = json.loads(build_bytes)
    image_sha = sha((args.target / 'solver.so').read_bytes())
    if image_sha != build['build']['artifact_sha256']:
        raise ValueError('native image differs from receipt')
    if build['source_sha256'] != sha((HERE / 'solver.hepta').read_bytes()):
        raise ValueError('native source differs from receipt')
    recovery = json.loads((HERE / 'RECOVERY_RECORD.json').read_bytes())
    original = recovery['original_identities_observed_in_tool_outputs']
    if image_sha != original['image_sha256'] or build['source_sha256'] != original['source_sha256']:
        raise ValueError('recovered native source or image differs from original observation')
    if sha(build_bytes) != original['build_receipt_sha256']:
        raise ValueError('recovered complete build receipt differs from original observation')
    cases = problems()
    protocol = dict(schema='wsp24-native-9d-engineering-protocol-v1',
        created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        registration='Recovery freeze of restored fixed9D program. The original timed protocol and full qualification JSON were lost in the environment reset; this is a new recovery run, not fabricated original evidence.',
        recovery_record_sha256=sha((HERE/'RECOVERY_RECORD.json').read_bytes()),
        original_protocol_sha256=original['numeric_protocol_sha256'],
        original_qualification_sha256=original['qualification_sha256'],
        source_sha256={name:sha((HERE/name).read_bytes()) for name in SOURCES},
        build_receipt_sha256=sha(build_bytes), native_image_sha256=image_sha,
        prior_scalar_qualification=build['scalar_qualification_reuse'],
        constants=CONSTANTS, numpy=np.__version__, fixture_seed=SEED,
        qualification_packet_sha256=[sha(packet(a,b)) for _,a,b in cases],
        matrices=len(cases), right_hand_sides_per_matrix=10, refusal_cases=len(refusal_cases()),
        numeric_gates=dict(exact_fraction_normalized_backward_error_at_most=BACKWARD_LIMIT,
            hia_vs_numpy_lu_relative_inf_bound=f'max({FORWARD_FLOOR},cond(A)*eps*{FORWARD_CONDITION_MULTIPLIER})',
            ordered_hardware_ldlt_output='bitwise equal', scratch_initialization='independent'),
        extent=dict(input_bytes=1368, output_bytes=720, scratch_bytes=1512,
                    matrix='9x9 row-major little-endian binary64, already includes any host regularizer',
                    rhs='10 contiguous vectors of9 binary64, equals B.T in row-major',
                    output='10 contiguous solution vectors of9 binary64, all written only after all succeed'),
        no_implicit_ridge=True,
        error_contract='Reject nonfinite input, numeric asymmetry, nonpositive pivot and nonfinite intermediate; output unchanged, scratch may be partial',
        source_support='Imported software binary64 function ASTs reused unchanged under invertible namespace; no75,080-scalar rerun',
        boundaries=['Host constructs and authenticates normal equations', 'Host folds delta back to original head while preserving gauge',
                    'Host validates serialized actual model and downstream decisions',
                    'Finite positive pivots alone do not prove stability', 'Not a global NDU optimizer or production artifact transaction'],
        actual_qvi_integration='Separate bound packet/metadata identity required; no official-test solver tuning')
    with args.output.open('x') as f:
        json.dump(protocol,f,indent=2,sort_keys=True,allow_nan=False);f.write('\n')
    print(json.dumps(dict(protocol_sha256=sha(args.output.read_bytes()),matrices=len(cases),refusals=len(refusal_cases()))))


if __name__ == '__main__':
    main()
