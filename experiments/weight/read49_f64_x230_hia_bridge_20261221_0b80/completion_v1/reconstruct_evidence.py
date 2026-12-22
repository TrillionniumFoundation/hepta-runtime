"""Reconstruct and verify the published evidence ZIP. No experimental execution."""
from pathlib import Path
import base64
import hashlib
import json
import zipfile

root = Path(__file__).resolve().parent
manifest = json.loads((root / 'ARCHIVE_PARTS.json').read_text())
parts = []
for row in manifest['parts']:
    raw_text = (root / row['path']).read_bytes()
    assert len(raw_text) == row['encoded_bytes']
    assert hashlib.sha256(raw_text).hexdigest() == row['encoded_sha256']
    raw = base64.b64decode(b''.join(raw_text.splitlines()), validate=True)
    assert len(raw) == row['raw_bytes'] and hashlib.sha256(raw).hexdigest() == row['raw_sha256']
    parts.append(raw)
archive = b''.join(parts)
assert len(archive) == manifest['bytes'] and hashlib.sha256(archive).hexdigest() == manifest['sha256']
dest = root / manifest['archive']
with open(dest, 'xb') as f:
    f.write(archive)
with zipfile.ZipFile(dest) as z:
    assert z.testzip() is None
    index = json.loads(z.read('ARCHIVE_CONTENT_MANIFEST.json'))
    assert len(z.infolist()) == index['members_excluding_this_manifest'] + 1
    for row in index['records']:
        raw = z.read(row['path'])
        assert len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256']
print(json.dumps({'archive': str(dest), 'sha256': manifest['sha256'],
                  'members': index['members_excluding_this_manifest'] + 1,
                  'CRC_and_all_member_SHA256_passed': True}))
