"""Portable read-only verification of the frozen all-C scientific archive.

No Rust executable is launched. --replay-fractions additionally replays the
already qualified independent Fraction checker over the preserved graph words;
it does not call a model, compute a new environment, draw data, or fit parameters.
"""
from pathlib import Path, PurePosixPath
from fractions import Fraction
import argparse
import hashlib
import json
import resource
import sys
import tarfile
import time
import types

ARCHIVE_SHA = 'ed69b3b1ee1fc9711d469ec0ca6dc3dc9951c92779c763f01013b67c2fbcca4b'
PROFILE = 'hepta.joint-renewal.fit53-fixed-reference-all-cost-ndu-guard.v1'
CHECKER_SHA = '5179d11dc5341d3e1c0b23de41d3c3cd6d389facc73c624378bd683eb17592d4'
PRIMITIVES_SHA = '19cc4348ec76466f1ceb364d64d3dcf4081f8b946357789671fb4b621fbde49c'
checks = 0


def check(value):
    global checks
    checks += 1
    assert value, checks


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fraction(v):
    exponent = v['binary_exponent']
    return Fraction(int(v['numerator_hex'], 16), v['denominator_u64']) * Fraction(2)**exponent


def band(v):
    return fraction(v['lo']), fraction(v['hi'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--replay-fractions', action='store_true')
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CPU, (180, 190))
    resource.setrlimit(resource.RLIMIT_AS, (1024**3, 1024**3))
    started = time.monotonic()
    raw = args.archive.read_bytes()
    check(len(raw) == 4415620 and sha(raw) == ARCHIVE_SHA)
    files = {}
    with tarfile.open(args.archive, 'r:xz') as archive:
        members = archive.getmembers()
        check(len(members) == 118 and len({m.name for m in members}) == 118)
        check(sum(m.size for m in members) == 96414580)
        for member in members:
            path = PurePosixPath(member.name)
            check(member.isfile() and not path.is_absolute() and '..' not in path.parts)
            check(0 <= member.size <= 4*1024**2)
            stream = archive.extractfile(member)
            content = stream.read(member.size + 1)
            check(len(content) == member.size)
            files[member.name] = content
    manifest = json.loads(files['ARCHIVE_MANIFEST.json'])['entries']
    check(set(files) == set(manifest) | {'ARCHIVE_MANIFEST.json'})
    for name, pin in manifest.items():
        check(len(files[name]) == pin['bytes'] and sha(files[name]) == pin['sha256'])
    compiler_manifest = json.loads(files['build/COMPILED_SOURCE_MANIFEST.json'])
    check(len(compiler_manifest) == 29)
    for name, pin in compiler_manifest.items():
        content = files['compiled-source/' + name]
        check(len(content) == pin['bytes'] and sha(content) == pin['sha256'])
    execution = json.loads(files['execution/RESULT.json'])
    request = json.loads(files['execution/all64.request.json'])
    response = json.loads(files['execution/all64.response.json'])
    quality = response['quality']
    protocol = json.loads(files['protocol/SCIENCE_PROTOCOL.json'])
    prior = json.loads(files['protocol/PRIOR_RESULT.json'])
    check(execution['status'] == 'COMPARISON_COMPLETED' and execution['all_cost_qualified'] is False)
    check(execution['final_identity_errors'] == [] and execution['all_inputs_and_sources_unchanged'])
    check(quality['profile'] == request['profile'] == protocol['profile'] == PROFILE)
    check(quality['accepted'] is False and quality['complete_requested_cohort_evaluated'])
    check(quality['worlds_requested'] == quality['worlds_checked'] == len(quality['worlds']) == 64)
    check((quality['states_enumerated'], quality['comparison_knots_checked'], quality['evaluation_queries_checked'])
          == (29215, 70908, 104513))
    check(sum(w['all_comparison_knots']['strict_negative'] for w in quality['worlds']) == 229)
    check(sum(w['all_comparison_knots']['unresolved'] for w in quality['worlds']) == 0)
    check(sum(w['all_comparison_knots']['strict_negative'] > 0 for w in quality['worlds']) == 35)
    check(all(w['zero_cost_states']['all_nonnegative'] for w in quality['worlds']))
    mean = band(quality['uniform_cohort_mean_cost_only_ndu_gain'])
    check(mean[0] > 0 and mean == tuple(Fraction(s) for s in execution['mean_gain_exact']))
    check(mean == band(quality['uniform_cohort_mean_net_gain']))
    check(request['expected_original_sha256'] == sha(request['original_json'].encode())
          == '608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937')
    check(request['expected_candidate_sha256'] == sha(request['candidate_json'].encode())
          == '1baf14262fae5adb2bfdbfe4e8dca6332492b644612ac4f97cf29fd1b6ed1ead')
    check(request['expected_environment_reference_sha256'] == sha(request['environment_reference_json'].encode())
          == '776d8403bf00e8ed36c9b9d64a4826818e8f37c455b6f364b40ecdc87edcb6b7')
    check(response['request_sha256'] == sha(files['execution/all64.request.json']))
    check(sha(files['execution/qualified-reader']) == '538e8e0c0bfdc49dc43c18a390a3b7b478616006d2baf3248725843c718297ea')
    check(json.loads(files['failure-v1/RESULT.json'])['checkpoint_quality_call_attempts'] == 0)
    check(files['execution/bad_profile.response.json'] == files['execution/bad_reference.response.json'] == b'')
    check(b'reference reader profile or compiled source identity' in files['execution/bad_profile.stderr'])
    check(b'fixed reference packet differs from the source-pinned historical asset' in files['execution/bad_reference.stderr'])
    checker = None
    if args.replay_fractions:
        check(sha(files['execution/source/independent_finite_primitives.py']) == PRIMITIVES_SHA)
        check(sha(files['execution/source/independent_all_cost.py']) == CHECKER_SHA)
        primitive = types.ModuleType('independent_finite_primitives')
        exec(compile(files['execution/source/independent_finite_primitives.py'], 'frozen-primitives.py', 'exec'), primitive.__dict__)
        sys.modules['independent_finite_primitives'] = primitive
        checker = types.ModuleType('independent_all_cost')
        exec(compile(files['execution/source/independent_all_cost.py'], 'frozen-independent-all-cost.py', 'exec'), checker.__dict__)
    remaining = 131072
    reconstructed_mean = [Fraction(0), Fraction(0)]
    count = 0
    for pair, call in enumerate(protocol['old_graph_calls']):
        before_raw = files[f'prior-graphs/{pair:02d}.request.json']
        after_raw = files[f'prior-graphs/{pair:02d}.response.json']
        check(sha(before_raw) == call['request']['sha256'] and sha(after_raw) == call['response']['sha256'])
        before, after = json.loads(before_raw), json.loads(after_raw)
        check(after['request_sha256'] == sha(before_raw) and len(after['worlds']) == 2)
        check([before[k] for k in ('original_json', 'candidate_json', 'environment_reference_json')]
              == [request[k] for k in ('original_json', 'candidate_json', 'environment_reference_json')])
        for ordinal, public, audit in zip(call['ordinals'], before['worlds'], after['worlds']):
            check(ordinal == count and public == request['worlds'][ordinal])
            row = quality['worlds'][ordinal]
            check(row['public_sha256'] == sha(public['public_json'].encode()) == audit['public_sha256'])
            check(row['maximum_evaluation_queries'] == min(65536, remaining))
            for field in ('root_baseline_value', 'root_candidate_value', 'root_cost_only_ndu_gain'):
                check(band(row[field]) == band(prior['worlds'][ordinal]['ndu_native_quality'][field]))
            if checker is not None:
                independent, gain = checker.evaluate(audit, row, started + 170, remaining=remaining)
                check(independent['comparison_knots'] == protocol['worlds'][ordinal]['expected_all_cost_knots'])
                check(independent['evaluation_queries'] == protocol['worlds'][ordinal]['expected_all_cost_queries'])
            else:
                gain = band(row['root_cost_only_ndu_gain'])
            reconstructed_mean = [a+b for a, b in zip(reconstructed_mean, gain)]
            remaining -= row['evaluation_queries']
            count += 1
    check(count == 64 and remaining == 131072-104513)
    check(tuple(x / 64 for x in reconstructed_mean) == mean)
    print(json.dumps({'status': 'PASS', 'checks': checks, 'archive_entries': len(files),
        'artifact_identity_and_receipt_ledger_verified': True,
        'fraction_replay_performed': args.replay_fractions, 'scientific_result': 'ALL_COST_NDU_NOT_QUALIFIED',
        'all_cost_full_runtime_owner_verified_by_this_script': False,
        'new_model_calls': 0, 'wall_seconds': time.monotonic()-started}, sort_keys=True))


if __name__ == '__main__':
    main()
