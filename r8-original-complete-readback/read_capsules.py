"""Independently decode complete data capsules from the original Actions log."""
import base64
import gzip
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).parent
RAW = (ROOT / 'observer-original-job.log').read_bytes()

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def exact_object(pairs):
    out = {}
    for k, v in pairs:
        assert k not in out, ('duplicate JSON key', k)
        out[k] = v
    return out

def parse(raw):
    return json.loads(raw, object_pairs_hook=exact_object)

complete = []
chunks = {}
for line in RAW.decode().splitlines():
    tag = 'HEPTA_ORIGINAL_READBACK_COMPLETE '
    if tag in line and line.index(tag) < 40:
        complete.append(parse(line.split(tag, 1)[1]))
    tag = 'HEPTA_ORIGINAL_READBACK_CHUNK '
    if tag in line and line.index(tag) < 40:
        item = parse(line.split(tag, 1)[1])
        chunks.setdefault(item['label'], []).append(item)
assert len(complete) == 1
report = complete[0]
assert report['passed'] and not report['artifact_code_executed']
assert report['source_head'] == '6f91f697f1025281f428267b1a871d46bc71fdec'
expected = {
    'r8-common-push-cold': (15790650762, 321628213, '0be88f3c8909c0a5fbab96811651feea9da8419a987754c9f68e287fe0510c1a'),
    'r8-current-source-admission': (15790383387, 21654, '9117f3cdc61ccf8e82a8fbb569d1f505d03615610f75c8268930ebcdb8e5fcec'),
}
assert set(chunks) == set(expected) == set(report['capsules'])
rows = []
for label, pieces in chunks.items():
    compressed = bytearray()
    for piece in pieces:
        assert piece['offset'] == len(compressed)
        compressed.extend(base64.b64decode(piece['base64'], validate=True))
    assert pin(compressed) == report['capsules'][label]['gzip']
    decoded = gzip.decompress(compressed)
    assert pin(decoded) == report['capsules'][label]['decoded']
    data = parse(decoded)
    original = data['report']['original']
    assert (original['artifact'], original['bytes'], original['sha256']) == expected[label]
    assert data['report'] in report['cases']
    by_name = {e['name']: e for e in data['inventory']}
    assert len(by_name) == len(data['inventory']) == data['report']['members']
    assert sum(e['bytes'] for e in data['inventory']) == data['report']['decoded_bytes']
    selected = {e['name']: e for e in data['selected']}
    assert len(selected) == len(data['selected']) == data['report']['selected_complete_members']
    assert set(selected) == set(data['original_complete_selected_members'])
    root = ROOT / label
    root.mkdir(exist_ok=True)
    (root / 'complete-capsule.json.gz').write_bytes(compressed)
    (root / 'complete-capsule.json').write_bytes(decoded)
    total = 0
    facts = []
    for name, item in data['original_complete_selected_members'].items():
        parts = Path(name).parts
        assert not name.startswith('/') and '..' not in parts
        raw = base64.b64decode(item['base64'], validate=True)
        assert pin(raw) == item['pin']
        assert all(item['pin'][k] == selected[name][k] == by_name[name][k] for k in ('bytes', 'sha256'))
        path = root / 'selected' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        total += len(raw)
        if name.endswith('.json'):
            try:
                value = parse(raw)
            except (ValueError, UnicodeError):
                continue
            if isinstance(value, dict):
                wanted = ('schema','passed','returncode','status','timed_out','wall_elapsed_ns','nested_wall_elapsed_ns',
                          'cleanup_wall_elapsed_ns','native_nested_ns','native_cleanup_ns','qualification_wall_limit_seconds',
                          'native_qualification_limit_seconds','cleanup_wall_limit_seconds','native_cleanup_limit_seconds',
                          'source_head','source_count','file_count','source_bytes','canonical_sha256','head','tree')
                fact = {k: value[k] for k in wanted if k in value and not isinstance(value[k], (dict,list))}
                if fact:
                    facts.append({'name':name,'pin':pin(raw),'fields':fact})
    assert total == data['report']['selected_complete_bytes']
    (root / 'outcome-fields.json').write_text(json.dumps(facts, indent=2, sort_keys=True)+'\n')
    rows.append({'label':label,'original':original,'inventory_count':len(by_name),
                 'decoded_bytes':data['report']['decoded_bytes'],'selected_files':len(selected),
                 'selected_bytes':total,'capsule':report['capsules'][label]})
    print(json.dumps({'label':label,'facts':facts}))
root_report = {'schema':'hepta.r8.original-capsule.root-readback.v1','passed':True,
               'complete_original_job_log':pin(RAW),'observer_run':47242454993,'observer_job':144736391420,
               'observer_head':'738e30b3b6a7ce1f9922fb328bbfab9baaa3a5f9',
               'cases':rows,'native_program_executed':False,'new_native_qualification_claimed':False}
(ROOT / 'root-readback.json').write_text(json.dumps(root_report, indent=2, sort_keys=True)+'\n')
print(json.dumps(root_report))
