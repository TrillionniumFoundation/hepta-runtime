"""One read-only source/metadata review; no author imports or model reads."""
from pathlib import Path
from fractions import Fraction
import ast, hashlib, json, os, time

ROOT = Path('/workspace/scratch/4f65de059a71')
HERE = Path(__file__).resolve().parent
BASE = ROOT / 'native_projection_r4_owner_preparation'
KEY = 'wsp4f65-actual4-source-math-aux-review-20261221-v2'

def pin(path):
    b = path.read_bytes()
    return {'path': str(path), 'bytes': len(b), 'sha256': hashlib.sha256(b).hexdigest()}

def main():
    start = time.process_time(); wall = time.monotonic()
    with (HERE / 'CLAIM_V2.json').open('x') as f:
        json.dump({'key': KEY, 'scope': 'source and metadata only'}, f)
        f.flush(); os.fsync(f.fileno())
    protocol = BASE / 'frozen/PROTOCOL_FROZEN.json'
    pp = pin(protocol)
    assert pp['sha256'] == 'e1c52821ac3b34e58d77057ccecda09379746d14bb660493fbf44a18db1d5d3f'
    p = json.loads(protocol.read_bytes())
    expected = {x['path']: x for x in p['files']}
    sources = ['source/actual_binding.py', 'source/owner_binding.py', 'source/actual_wire.py',
               'source/check_cached_e6.py', 'source/io_support.py', 'actual_worker.py']
    pins = []
    for name in sources:
        path = BASE / 'frozen' / name
        q = pin(path)
        assert q['bytes'] == expected[name]['bytes'] and q['sha256'] == expected[name]['sha256']
        assert path.read_bytes() == (BASE / name).read_bytes()
        ast.parse(path.read_bytes())
        pins.append(q)
    for name in ['weight_artifact_f64_gzip.rs', 'weight_artifact_f64_gzip_codec.rs',
                 'weight_artifact_f64_gzip_kernel.rs']:
        pins.append(pin(BASE / 'support/runtime_source' / name))
    eta = Fraction(112263146002103006206191890674319089359, 2**128)
    encoded = p['transport_squared_budget']
    budget = Fraction(int(encoded['numerator_hex'], 16), int(encoded['denominator_hex'], 16))
    assert budget == 588 * eta * eta
    assert p['original_radius_squared'] == 16 and p['R4_and_transport_are_distinct'] is True
    assert p['scope']['historical_R3_is_restoration_identity_only'] is True
    assert p['scope']['new_quality_evaluations'] == p['scope']['new_parameter_candidates'] == 0
    prior = HERE.parent / 'cached_e6_quality_binding_aux/execution_v1/RESULT.json'
    result = {
        'key': KEY, 'status': 'PASS_SOURCE_MATH_AND_BINDING_SCOPE', 'protocol': pp,
        'reviewed_source_pins': pins, 'prior_cached_metadata_check_not_replayed': pin(prior),
        'mathematical_findings': {
            'original_parent': 'R196 is the literal source[490:686]; candidate B49 is source[441:490], explicitly unequal to R_B49',
            'projection': 'wire retains original F64 centre and numerator/2^128 radius; all 147 returned F32 words must equal existing e6 before exact lift',
            'R4': 'native bound wire contains original complete R196 and projected Q147 plus original B49; no substitution of candidate B into reference',
            'transport': '147*(2*eta)^2 = 588*eta^2; valid for two points in the same coordinate box, and distinct from full196 R4',
            'header': '384-byte header and ordered 32-byte records match pinned Rust codec offsets, generations and digest roles',
            'owner_identity': 'canonical owner/request/manifest identities and all seven journal records match pinned Rust source construction',
            'quality': 'cached rejection used only after complete owner subject and entire e6 gzip readback equality',
            'restore': 'inverse source/target roles, generation 1->2, original R3 identity and unchanged non-Q commitment are retained',
        },
        'scope_limits': [
            'Source and metadata review, not actual native execution admission or independent recomputation of real inputs.',
            'The whole-gzip and norm predicates must still execute under the frozen controller; this report does not make them observed results.',
            'Non-Q semantic parsing is enforced by the pinned owner; controller checks its commitment and whole gzip, and does not reparse model JSON.',
            'Cached old quality is all exposed, provider_attestation=false, not candidate-own-law and not a new quality measurement.',
            'Historical R3 two active failures remain; restored bytes are not newly quality qualified.',
            'Parent process, resource, cleanup and unknown-cost control review belongs to the independent main reviewer.'
        ],
        'blocking_source_math_findings': [],
        'retained_initial_failure': {'receipt': pin(HERE / 'FAILED_SOURCE_REVIEW_TOOL_RECEIPT.json'), 'reason': 'incorrect prior metadata result path; original script and claim preserved', 'v1_completed_before_error': 'six source AST and pin checks, one exact budget identity; no scientific work', 'v1_CPU_seconds': None, 'v1_CPU_status': 'unmeasured rather than zero', 'v2_scope': 'repeat only read-only metadata and pure constant budget checks'},
        'counts': {'metadata_protocols_parsed': 1, 'Python_source_AST_parses': len(sources),
                   'transport_budget_identity_checks': 1, 'actual_parameter_words_decoded': 0,
                   'new_norms': 0, 'new_native_calls': 0, 'new_Actor_calls': 0, 'new_DP_calls': 0,
                   'model_JSON_parses': 0, 'cached_quality_checker_replays': 0},
        'review_CPU_seconds_before_final_write': time.process_time()-start,
        'review_wall_seconds_before_final_write': time.monotonic()-wall,
    }
    with (HERE / 'INDEPENDENT_SOURCE_MATH_REVIEW.json').open('x') as f:
        json.dump(result, f, indent=2, sort_keys=True); f.write('\n'); f.flush(); os.fsync(f.fileno())
    print(json.dumps({'report': pin(HERE / 'INDEPENDENT_SOURCE_MATH_REVIEW.json'),
                      'status': result['status'], 'CPU_seconds': result['review_CPU_seconds_before_final_write']}))

if __name__ == '__main__':
    main()
