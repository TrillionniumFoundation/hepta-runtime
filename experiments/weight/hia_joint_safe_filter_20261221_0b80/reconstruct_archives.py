"""Reconstruct fixed evidence ZIPs; no model, native, or reference execution."""
import base64, hashlib, json, os, sys, zipfile
from pathlib import Path
root = Path(__file__).resolve().parent
index = json.loads((root / 'archives/ARCHIVE_INDEX.json').read_text())
target = Path(sys.argv[1]) if len(sys.argv) > 1 else root / 'reconstructed'
target.mkdir(parents=True, exist_ok=True)
for archive in index['archives']:
    out = bytearray()
    for part in archive['parts']:
        encoded = (root / part['path']).read_bytes()
        assert len(encoded) == part['encoded_bytes']
        assert hashlib.sha256(encoded).hexdigest() == part['encoded_sha256']
        raw = base64.b64decode(encoded.strip(), validate=True)
        assert len(raw) == part['decoded_bytes'] and len(out) == part['offset']
        assert hashlib.sha256(raw).hexdigest() == part['decoded_sha256']
        out.extend(raw)
    assert len(out) == archive['bytes']
    assert hashlib.sha256(out).hexdigest() == archive['sha256']
    dst = target / archive['filename']
    with dst.open('xb') as f:
        f.write(out); f.flush(); os.fsync(f.fileno())
    with zipfile.ZipFile(dst) as zf:
        assert zf.testzip() is None
    print(json.dumps({'file': str(dst), 'bytes': len(out), 'sha256': archive['sha256'],
                      'CRC_pass': True, 'new_scientific_calls': 0}))
