from pathlib import Path, PurePosixPath
import base64
import hashlib
import json
import zipfile

R = Path('/home/agent/wsp601614-hia-reconcile-20261221-v1')
D = R / 'functional_actual_v3'
SIZE = 6699726
SHA = '574c10711e45ceb3ca310ae29b4b37b3383b9eb70bd579a6d0a144bf34d676ef'
VERSION = '2050:52724885:6699726:1797839234606364730:1797839234606364730'

def sha(b):
    return hashlib.sha256(b).hexdigest()

def unique(pairs):
    out = {}
    for k, v in pairs:
        assert k not in out
        out[k] = v
    return out

def parse(b):
    return json.loads(b, object_pairs_hook=unique)

def tool(a):
    assert a['status'] == 'fulfilled' and not a['value']['isError']
    return parse(next(c['text'] for c in a['value']['content'] if c['type'] == 'text'))

early = parse((D / 'EARLY_TOOL_ORIGINALS.json').read_bytes())
chunks = {}
errors = []

def accept(a, source):
    if a['status'] != 'fulfilled' or a['value']['isError']:
        errors.append({'source': source, 'original': a})
        return
    v = tool(a)
    b = base64.b64decode(v['data_base64'], validate=True)
    assert v['size'] == SIZE and v['version'] == VERSION
    assert len(b) == v['next_offset'] - v['offset'] and sha(b) == v['chunk_sha256']
    assert v['offset'] % 65536 == 0 and v['next_offset'] == min(v['offset'] + 65536, SIZE)
    assert v['eof'] is (v['next_offset'] == SIZE)
    if v['offset'] in chunks:
        assert chunks[v['offset']] == b
    chunks[v['offset']] = b

accept(early['early'][3], 'EARLY_TOOL_ORIGINALS.json')
for p in sorted((D / 'transport_chunks').glob('*.json')):
    v = parse(p.read_bytes())
    assert v['archive_version'] == VERSION and len(v['offsets']) == len(v['results'])
    for off, result in zip(v['offsets'], v['results']):
        if result['status'] == 'fulfilled' and not result['value']['isError']:
            assert tool(result)['offset'] == off
        accept(result, p.name + ':' + str(off))
assert sorted(chunks) == list(range(0, SIZE, 65536))
raw = b''.join(chunks[i] for i in sorted(chunks))
assert len(raw) == SIZE and sha(raw) == SHA
Z = D / 'OUTPUTS.zip'
with Z.open('xb') as f:
    f.write(raw)

out = D / 'complete_original_snapshot'
out.mkdir(mode=0o700)
with zipfile.ZipFile(Z) as z:
    names = z.namelist()
    assert len(names) == len(set(names)) == 98 and z.testzip() is None
    manifest = parse(z.read('MANIFEST.json'))
    entries = manifest['files']
    assert len(entries) == 97 and set(names) == {e['path'] for e in entries} | {'MANIFEST.json'}
    for e in entries:
        name = e['path']; rel = PurePosixPath(name)
        assert not rel.is_absolute() and '..' not in rel.parts and str(rel) == name
        b = z.read(name)
        assert len(b) == e['bytes'] <= 1048576 and sha(b) == e['sha256']
        p = out / name
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with p.open('xb') as f:
            f.write(b)
    with (out / 'MANIFEST.json').open('xb') as f:
        f.write(z.read('MANIFEST.json'))

assert (out / 'control/LAUNCH_RESULT.json').read_bytes() == (D / 'LAUNCH_RESULT.json').read_bytes()
assert (out / 'artifacts/RESULT.json').read_bytes() == (D / 'RESULT.json').read_bytes()
launch = parse((D / 'LAUNCH_RESULT.json').read_bytes())
completion = parse((D / 'COMPLETION.json').read_bytes())
result = parse((D / 'RESULT.json').read_bytes())
saved = parse((out / 'control/INDEPENDENT_SAVED_OUTPUT_CHECK.json').read_bytes())
assert launch['passed'] is True and completion['passed'] is True and result['passed'] is True and saved['passed'] is True
assert completion['collection_complete'] is True and completion['archive']['sha256'] == SHA
assert launch['test_process']['exit_code'] == 0 and launch['errors'] == []

head_root = R / 'functional_preparation_v2/inputs'
heads = {}
for n in ['R3_HEAD196.f64le', 'R1_HEAD196.f64le']:
    b = (head_root / n).read_bytes(); assert len(b) == 1568
    heads[sha(b)] = b
r3h = '1470ad6ed720942cf0b86b33cedbd85d17a73fb561ff21eaf82143e8b24fac5d'
r1h = 'e095b773dd0b3487c5d0b87dc9074b04cba38f6dd8dc33e7e0a4415ac96fcff2'
assert set(heads) == {r3h, r1h} and heads[r3h][1176:] == heads[r1h][1176:]
intents = sorted(out.glob('artifacts/**/native.intent.json'))
returns = sorted(out.glob('artifacts/**/native.returned.json'))
assert len(intents) == 6 and len(returns) == 5
actual = []
for p in returns:
    a = parse(p.read_bytes()); i = parse(p.with_name('native.intent.json').read_bytes()); r = a['receipt']
    assert a['schema'] == 'hepta.weight.gzip-f64-native-return.v1'
    assert a['request_digest'] == i['request_digest']
    assert type(r['status']) is int and r['status'] == 0 and type(r['actual_patch_calls']) is int and r['actual_patch_calls'] == 1
    assert r['passed'] is True and r['input_unchanged'] is True and r['canaries_unchanged'] is True
    assert r['request_sha256'] == i['request_sha256'] and r['expected_header_sha256'] == i['expected_header_sha256']
    assert r['snapshot_sha256'] == i['source_head_sha256'] and r['output_sha256'] == i['expected_complete_output_sha256']
    assert i['kernel']['kernel_sha256'] == 'a9198b3b9a10478897af5bdf5d51de48dab1a6f176da563efef495fd65d0e49d'
    b = bytes.fromhex(a['output_hex'])
    assert len(b) == 1568 and sha(b) == r['output_sha256'] and b == heads[r['output_sha256']]
    assert b[1176:] == heads[r3h][1176:]
    assert (r['snapshot_sha256'], r['output_sha256']) in [(r3h, r1h), (r1h, r3h)]
    actual.append({'path': str(p.relative_to(out)), 'request_digest': a['request_digest'], 'source_head': r['snapshot_sha256'], 'output_head': r['output_sha256'], 'full_output_equal': True})
assert sum(a['output_head'] == r1h for a in actual) == 3 and sum(a['output_head'] == r3h for a in actual) == 2
unreturned = [str(p.relative_to(out)) for p in intents if not p.with_name('native.returned.json').exists()]
assert len(unreturned) == 1 and result['synthetic_unknown_inverse_prefixes'] == 1
assert result['directional_count_cases'] == 22 and result['directional_count_accepted'] == 6 and result['directional_count_rejected'] == 16
direction = (out / 'artifacts/00_DIRECTIONAL_COUNT_GATE.json').read_bytes()
assert sha(direction) == result['directional_count_report_sha256'] == 'b571d011b1594a9258d294df7a40c1b57cf04ef8f189eed87a14bdd716ab403e'
cases = parse(direction)['cases']
assert len(cases) == 22 and all(c['actual_accept'] is c['expected_accept'] for c in cases)
assert sum(c['actual_accept'] is True for c in cases) == 6
for k in ['MCP_transport_exercised', 'active_incumbent_pointer_modified', 'actual_crash_recovery_claimed', 'production_eligible']:
    assert result[k] is False
assert result['value_consumer_completed_known_loss'] == 2 and result['value_consumer_unknown_evidence'] == 1
assert result['prior_original46686_failure_preserved'] is True
gzip_members = []
for e in entries:
    if e['path'].endswith('.gz'):
        gzip_members.append(e)
report = {'schema': 'hepta.real24-owner.functional-v3-local-complete-byte-review.v1', 'passed': True,
    'archive': {'bytes': SIZE, 'sha256': SHA, 'version': VERSION, 'members': 98},
    'complete_manifest_members': len(entries), 'complete_member_bytes': sum(e['bytes'] for e in entries),
    'transport_unique_chunks': len(chunks), 'preserved_failed_read_requests': len(errors),
    'actual_native_intents': len(intents), 'actual_native_returns': len(returns), 'genuine_forward': 3, 'genuine_inverse': 2,
    'full_native_outputs': actual, 'synthetic_unreturned': unreturned, 'gzip_members': gzip_members,
    'directional_metadata': {'cases': 22, 'accept': 6, 'refuse': 16, 'complete_raw_sha256': sha(direction)},
    'independent_original_check_summary': {k: v for k, v in saved.items() if k != 'files'},
    'original_V2_actual_native_calls': 2, 'new_actual_native_calls': 5, 'cumulative_actual_native_calls': 7,
    'new_calls_from_this_byte_review': {'native': 0, 'model': 0, 'Actor': 0, 'DP': 0, 'reference': 0},
    'MCP_transport_exercised': False, 'production_eligible': False,
    'large_test_binary_remains_remote_not_in_actual_archive': True}
with (D / 'COMPLETE_ACTUAL_BYTE_REVIEW.json').open('x') as f:
    json.dump(report, f, ensure_ascii=False, sort_keys=True, indent=2); f.write('\n')
print(json.dumps({k: v for k, v in report.items() if k not in ['independent_original_check_summary', 'full_native_outputs']}, ensure_ascii=False))
print(json.dumps({k: v for k, v in saved.items() if k not in ['files', 'independent_journal_accounting']}, ensure_ascii=False))
