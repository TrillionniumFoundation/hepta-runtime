import base64
import gzip
import hashlib
import json
import zlib
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent
def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
def save(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        assert path.read_bytes() == raw, ('existing file differs', str(path))
    else:
        with path.open('xb') as stream:
            stream.write(raw)
def safe(name):
    p = PurePosixPath(name)
    assert name and not p.is_absolute() and all(x not in ('', '.', '..') for x in p.parts)
    return p
def read_log(name, expected_git=None):
    path = ROOT / name
    raw = path.read_bytes()
    def git(value):
        return hashlib.sha1(b'blob ' + str(len(value)).encode() + b'\0' + value).hexdigest()
    if expected_git and git(raw) != expected_git:
        assert raw.endswith(b'\n') and git(raw[:-1]) == expected_git
        raw = raw[:-1]
        path.write_bytes(raw)
    if expected_git:
        assert git(raw) == expected_git
    return raw, raw.decode().splitlines()

raw_log, lines = read_log('collector-readback-full.log', '7ce0032bb81da6081a8b0e8f78242ff30cea4b16')
parts = {}
for line in lines:
    marker = 'R8_CONTINUATION_COLLECTOR_FILE '
    if marker not in line:
        continue
    row = json.loads(line.split(marker, 1)[1])
    name = str(safe(row['path']))
    old = parts.setdefault(name, {'metadata': {k: row[k] for k in ('path', 'bytes', 'sha256', 'base64_bytes')}, 'parts': {}})
    assert old['metadata'] == {k: row[k] for k in old['metadata']}
    assert row['base64_offset'] not in old['parts']
    old['parts'][row['base64_offset']] = row['data_base64']
files = {}
for name, item in parts.items():
    encoded = ''
    for offset, fragment in sorted(item['parts'].items()):
        assert offset == len(encoded)
        encoded += fragment
    assert len(encoded) == item['metadata']['base64_bytes']
    raw = base64.b64decode(encoded, validate=True)
    assert pin(raw) == {k: item['metadata'][k] for k in ('bytes', 'sha256')}
    save(ROOT / 'collector-originals' / name, raw)
    files[name] = pin(raw)
receipt = json.loads((ROOT / 'collector-originals/collector-readback.json').read_bytes())
assert receipt['status'] == 'COMPLETE_CANCELLED_COLLECTOR_CUSTODY'
assert receipt['original_collector_status'] == 'cancelled'
assert receipt['original_gate_reexecuted'] is False

raw_transport, transport_lines = read_log('transport-readback-full.log', '2dc706b99197b14534a470787aa16fe75588a57b')
fragments = {}
reports = []
completion = []
for line in transport_lines:
    if 'HEPTA_ORIGINAL_READBACK_CHUNK ' in line:
        row = json.loads(line.split('HEPTA_ORIGINAL_READBACK_CHUNK ', 1)[1])
        label = str(safe(row['label']))
        target = fragments.setdefault(label, {})
        assert row['offset'] not in target
        target[row['offset']] = base64.b64decode(row['base64'], validate=True)
    elif 'HEPTA_ORIGINAL_READBACK_REPORT ' in line:
        reports.append(json.loads(line.split('HEPTA_ORIGINAL_READBACK_REPORT ', 1)[1]))
    elif 'HEPTA_ORIGINAL_READBACK_COMPLETE ' in line:
        completion.append(json.loads(line.split('HEPTA_ORIGINAL_READBACK_COMPLETE ', 1)[1]))
assert len(completion) == 1
whole = completion[0]
assert whole['passed'] is True and whole['artifact_code_executed'] is False
assert len(reports) == len(fragments) == len(whole['capsules']) == 19
transport = {}
member_count = member_bytes = 0
for label, chunks in sorted(fragments.items()):
    compressed = b''
    for offset, fragment in sorted(chunks.items()):
        assert offset == len(compressed)
        compressed += fragment
    assert pin(compressed) == whole['capsules'][label]['gzip']
    raw = gzip.decompress(compressed)
    assert pin(raw) == whole['capsules'][label]['decoded']
    assert len(raw) <= 128 * 1024 * 1024
    capsule = json.loads(raw)
    inventory = {row['name']: row for row in capsule['inventory']}
    assert len(inventory) == len(capsule['inventory']) == capsule['report']['members']
    originals = capsule['original_complete_selected_members']
    assert set(originals) == {name for name, row in inventory.items() if not row['directory']}
    for name, row in originals.items():
        str(safe(name))
        content = base64.b64decode(row['base64'], validate=True)
        assert pin(content) == row['pin'] == {k: inventory[name][k] for k in ('bytes', 'sha256')}
        assert f'{zlib.crc32(content) & 0xffffffff:08x}' == inventory[name]['crc32']
        member_count += 1
        member_bytes += len(content)
    save(ROOT / 'transport-originals' / label / 'complete-capsule.json.gz', compressed)
    save(ROOT / 'transport-originals' / label / 'complete-capsule.json', raw)
    transport[label] = {'capsule': pin(raw), 'gzip': pin(compressed), 'report': capsule['report']}
save(ROOT / 'transport-originals/report.json', json.dumps(whole, sort_keys=True, indent=2).encode() + b'\n')
summary = {'schema': 'hia.r8.cancelled-collector.readback-log-independent-check.v1',
           'status': 'PASS', 'collector_log': pin(raw_log), 'collector_files': files,
           'collector_receipt': receipt, 'transport_log': pin(raw_transport),
           'transport': transport, 'complete_original_transport_members': member_count,
           'complete_original_transport_member_bytes': member_bytes,
           'original_collector_remains_cancelled': True,
           'original_native_gate_reexecuted': False}
save(ROOT / 'independent-readback-log-check-v2.json', json.dumps(summary, sort_keys=True, indent=2).encode() + b'\n')
save(ROOT / 'transport-log-v2.gz', gzip.compress(raw_transport, mtime=0))
print(json.dumps({'status': 'PASS', 'collector_files': len(files), 'collector_receipt': files['collector-readback.json'],
                  'collector_status': receipt['status'], 'seal_presence': receipt['seal_presence'],
                  'zip_readback': receipt['zip_readback'], 'unix_readback': receipt['unix_readback'],
                  'transport_cases': len(transport), 'transport_elapsed_ns': whole['elapsed_ns'],
                  'transport_log': pin(raw_transport)}, sort_keys=True))
