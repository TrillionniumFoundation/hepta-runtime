"""Read-only verification of the actual all64 negative Rust-owner transcript.

No archived executable or source is imported or launched. This checks retained
bytes and receipt relationships; historical before/after store observations and
process ownership remain claims of the separately pinned executing harness.
"""
from pathlib import Path, PurePosixPath
import argparse
import gzip
import hashlib
import json
import struct
import tarfile
import time

ARCHIVE = 'bcb7bb41256b4bdf88527d2587b87d16ae34bf753645b568f964078c151a17bc'
RESULT = '146d49b30c21707b0c11c41482c6046ac4ec45d329133b517de50376ebd43be4'
PLAN = '421857f18cfe842fb2fd2369ceddb4af555818ba1ab9b45c907c8c1f18093bad'
OWNER = '3e9105a2d6ecd7995c7d57dc8e8ed3da2912366b9a5360122b5e20842d2bfcee'
PROFILE = 'hepta.joint-renewal.fit53-fixed-reference-all-cost-ndu-guard.v1'
CHECKS = 0


def check(ok, name):
    global CHECKS
    CHECKS += 1
    if not ok:
        raise AssertionError(name)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def words(raw):
    network = json.loads(raw)['network']
    values = [x for row in network['w1'] for x in row] + network['b1']
    values += [x for row in network['w2'] for x in row] + network['b2']
    check(len(values) == 4324, 'network shape')
    return struct.pack('<4324d', *values)


def overlay(raw):
    payload = words(raw)
    header = encoded({'__metadata__': {
        'schema': 'hepta.fit53.lossless-network-overlay.v1',
        'original_checkpoint_json': raw.decode(), 'original_checkpoint_sha256': sha(raw)},
        'network.f64': {'dtype': 'F64', 'shape': [4324], 'data_offsets': [0, len(payload)]}})
    header += b' ' * (-len(header) % 8)
    return struct.pack('<Q', len(header)) + header + payload


def semantic_bytes(raw):
    text, pos, decoder, found, seen = raw.decode(), 1, json.JSONDecoder(), None, set()
    check(text.startswith('{'), 'completion object')
    while True:
        while text[pos].isspace():
            pos += 1
        if text[pos] == '}':
            break
        key, pos = decoder.raw_decode(text, pos)
        check(isinstance(key, str) and key not in seen, 'unique completion key')
        seen.add(key)
        while text[pos].isspace():
            pos += 1
        check(text[pos] == ':', 'completion delimiter')
        pos += 1
        while text[pos].isspace():
            pos += 1
        start = pos
        _, pos = decoder.raw_decode(text, pos)
        if key == 'semantic_result':
            found = text[start:pos].encode()
        while text[pos].isspace():
            pos += 1
        if text[pos] == '}':
            break
        check(text[pos] == ',', 'completion comma')
        pos += 1
    check(found is not None, 'semantic payload present')
    return found


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('archive', type=Path)
    parser.add_argument('--repository', type=Path, help='also compare all 759 compiled source inputs')
    args = parser.parse_args()
    started = time.monotonic()
    raw = args.archive.read_bytes()
    check(len(raw) == 2632716 and sha(raw) == ARCHIVE, 'archive exact bytes')
    files = {}
    with tarfile.open(args.archive, 'r:xz') as archive:
        members = archive.getmembers()
        check(len(members) == 54, 'complete archive membership')
        for member in members:
            path = PurePosixPath(member.name)
            check(member.isfile() and not path.is_absolute() and '..' not in path.parts
                  and member.name not in files and member.size <= 16*1024**2, 'regular unique member')
            files[member.name] = archive.extractfile(member).read(member.size + 1)
            check(len(files[member.name]) == member.size, 'member length')
    manifest = json.loads(files['EVIDENCE_MANIFEST.json'])
    check(len(manifest) == 52 and set(manifest) == set(files) - {
        'EVIDENCE_MANIFEST.json', 'EVIDENCE_SUMMARY.json'}, 'manifest coverage')
    for name, pin in manifest.items():
        check(pin == {'bytes': len(files[name]), 'sha256': sha(files[name])}, name)
    result = json.loads(files['output/RESULT.json'])
    plan = json.loads(files['STDIO_PLAN.json'])
    check(sha(files['output/RESULT.json']) == RESULT and sha(files['STDIO_PLAN.json']) == PLAN, 'frozen receipts')
    check(result['status'] == 'PASS' and len(result['checks']) == 143
          and all(x['passed'] for x in result['checks']), 'actual harness checks')
    check(result['rpc_count'] == 7 and result['cleanup']['reaped']
          and result['cleanup']['returncode'] == 0, 'actual owned process completion')
    build = json.loads(files['build/RESULT.json'])
    check(sha(files['build/RESULT.json']) == plan['build_result_sha256']
          and build['status'] == 'PASS' and not build['final_identity_errors'], 'actual full build')
    check(build['binary']['sha256'] == plan['binary_sha256']
          and build['source_file_count'] == 759 and build['owner_implementation_sha256'] == OWNER, 'binary and source identity')
    check([c.get('verified_pass_count') for c in build['commands']
           if c['label'].startswith('nextest')] == [88, 2], 'full lib and external regressions')
    check(sha(files['build/SOURCE_MANIFEST.json']) == plan['source_manifest_sha256'], 'source manifest')
    if args.repository:
        for name, pin in json.loads(files['build/SOURCE_MANIFEST.json']).items():
            actual = (args.repository / name).read_bytes()
            check(pin == {'bytes': len(actual), 'sha256': sha(actual)}, 'compiled source ' + name)
    for name, pin in plan['execution_sources'].items():
        check(pin == {'bytes': len(files[name]), 'sha256': sha(files[name])}, 'executing source ' + name)
    prior = json.loads(files['inputs/all64.request.json'])
    expected = json.loads(files['inputs/all64.response.json'])['quality']
    for name, pin in plan['inputs'].items():
        check(pin == {'bytes': len(files['inputs/' + name]), 'sha256': sha(files['inputs/' + name])}, 'frozen input ' + name)
    base, candidate = prior['original_json'].encode(), prior['candidate_json'].encode()
    original = overlay(base)
    patched = original[:-34592] + words(candidate)
    check(files['output/fixtures/true-trained.safetensors'] == original, 'entire original overlay')
    caller = json.loads(files['output/CALLER_REQUEST.json'])
    check(sha(files['output/CALLER_REQUEST.json']) == plan['caller_request_sha256'], 'caller JSON hash')
    check(len(caller['worlds']) == 64 and caller['worlds'] == prior['worlds'], 'complete same cohort')
    check(expected['accepted'] is False and expected['comparison_knots_checked'] == 70908
          and expected['evaluation_queries_checked'] == 104513, 'fixed all-C rejection')
    previous = None
    for label in ('negative_all64', 'same_request_replay'):
        response = json.loads(files['output/' + label + '.response.json'])
        check(response['profile'] == PROFILE and response['implementation_sha256'] == OWNER, label + ' identity')
        check(encoded(response['quality']) == encoded(expected), label + ' full native quality')
        check(response['accepted'] is False and response['restored_original_bytes']
              and response['current_durable_completion'] and response['outcome'] == 'rejected_and_restored', label + ' compensation')
        for field, wanted in [('candidate', patched), ('restoration', original)]:
            path = str(PurePosixPath(response[field]['artifact_path']).relative_to(plan['remote']))
            check(files[path] == wanted and sha(wanted) == response[field]['sha256'], label + ' entire ' + field)
        jid = response['journal_id']
        records = {}
        for name in ('intent', 'completion', 'first_failure'):
            row = files['output/' + label + '.' + name + '.json']
            check(sha(row) == response[name + '_sha256'], label + ' ' + name + ' SHA')
            actual = files['output/state/weight-guard-journal-v1/' + jid + '/' + name + '.json']
            check(row == actual, label + ' actual journal ' + name)
            records[name] = json.loads(row)
        check(jid == 'wgj1_' + response['intent_sha256'], label + ' content address')
        intent, completion = records['intent'], records['completion']
        check(intent['request_sha256'] == response['request_sha256'], label + ' typed canonical request domain')
        check(intent['profile'] == PROFILE and intent['implementation_sha256'] == OWNER
              and intent['original_complete_checkpoint_sha256'] == sha(base)
              and intent['candidate_complete_checkpoint_sha256'] == sha(candidate)
              and intent['environment_reference_sha256'] == prior['expected_environment_reference_sha256'], label + ' intent bindings')
        semantic = semantic_bytes(files['output/' + label + '.completion.json'])
        check(sha(semantic) == response['semantic_sha256'] == completion['semantic_sha256'], label + ' exact semantic substring')
        for key, value in completion['semantic_result'].items():
            if key in response:
                check(value == response[key], label + ' semantic ' + key)
        check(records['first_failure']['report']['accepted'] is False
              and records['first_failure']['report']['restored_original_bytes'], label + ' first failure retained')
        check(response['completed_request_revalidated'] == (previous is not None), label + ' replay state')
        if previous is not None:
            for key in ('journal_id', 'intent_sha256', 'completion_sha256', 'semantic_sha256', 'first_failure_sha256'):
                check(response[key] == previous[key], 'identical durable replay ' + key)
        previous = response
    trace_raw = gzip.decompress(files['output/RPC_TRANSCRIPT.json.gz'])
    check(sha(trace_raw) == result['transcript_sha256'], 'complete RPC transcript')
    calls = [row['request'] for row in json.loads(trace_raw) if 'request' in row]
    check(len(calls) == 7 and [c['method'] for c in calls[:2]] == ['initialize', 'tools/list'], 'actual protocol')
    check(all(c['params']['name'] == 'weight_policy_semantic_roundtrip' for c in calls[2:]), 'no separate patch or inverse RPC')
    check(calls[2]['params']['arguments'] == caller == calls[3]['params']['arguments'], 'identical requested transaction')
    for label in ('wrong_reference_self_rebound', 'wrong_full_baseline_word', 'wrong_implementation_identity'):
        refusal = json.loads(files['output/' + label + '.json'])
        check('error' in refusal or refusal.get('result', {}).get('isError') is True, label + ' actual refusal')
    print(json.dumps({'status': 'PASS', 'checks': CHECKS, 'archive_files': len(files),
        'worlds': 64, 'rpc_count': 7, 'native_effects_by_verifier': 0, 'new_forward_calls': 0,
        'scientific_fraction_recomputation': False, 'repository_sources_checked': bool(args.repository),
        'wall_seconds': time.monotonic() - started}, sort_keys=True))


if __name__ == '__main__':
    main()
