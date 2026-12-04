#!/usr/bin/env python3
"""Persist each original file tool reply before accepting its decoded range."""
import base64
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path('/tmp/runtime-r9-original-195-outcomes-a0c846c577cc-v1')
EXPECTED = {
    'failure-v1': (5253572, 'd89dd5a77e89d18ec172ada992bb3e4fde1c5d3ba127791676bf8e307cc771fb', '8d86f8402988caa53763094f3515266f520f65c1'),
    'success-v2': (8795767, 'bd940184c8153fa7d73fc3a4d781ba988200aff84a0e9b764ffd73a64d45bf2e', 'dc7e1d2ffca1d9fc22481fc1eb820cda77f0c808'),
}


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def main(label, ordinal, tool_text, attempt=0):
    assert label in EXPECTED
    directory = ROOT / label
    directory.mkdir(exist_ok=True)
    ranges = directory / 'ranges'
    ranges.mkdir(exist_ok=True)
    assert type(attempt) is int and 0 <= attempt <= 1
    target = ranges / (f'{ordinal:04d}.tool.json' if attempt == 0 else f'{ordinal:04d}.attempt-{attempt}.tool.json')
    with target.open('xb') as stream:
        stream.write(tool_text.encode()); stream.flush(); os.fsync(stream.fileno())
    response = json.loads(tool_text)
    assert not response.get('isError'), 'original tool reported an error; complete reply retained'
    value = response.get('structuredContent')
    if value is None:
        value = json.loads(next(c['text'] for c in response['content'] if c['type'] == 'text'))
    state_path = directory / 'state.json'
    if state_path.exists():
        state = json.loads(state_path.read_bytes())
        assert ordinal == state['range_count'] and value['offset'] == state['next_offset']
        assert value['version'] == state['version'], 'original file version changed'
    else:
        assert ordinal == value['offset'] == 0
        state = {'range_count': 0, 'next_offset': 0, 'version': value['version'], 'ranges': []}
    decoded = base64.b64decode(value['data_base64'], validate=True)
    assert value['size'] == EXPECTED[label][0]
    assert value['next_offset'] == value['offset'] + len(decoded)
    assert hashlib.sha256(decoded).hexdigest() == value['chunk_sha256']
    assert len(decoded) <= 65536 and value['eof'] == (value['next_offset'] == value['size'])
    archive = directory / 'original.zip'
    assert (archive.stat().st_size if archive.exists() else 0) == value['offset']
    with archive.open('ab') as stream:
        stream.write(decoded); stream.flush(); os.fsync(stream.fileno())
    state['ranges'].append({'ordinal': ordinal, 'attempt': attempt, 'tool_response_path': target.name, 'tool_response': pin(tool_text.encode()),
                            'offset': value['offset'], 'next_offset': value['next_offset'],
                            'version': value['version'], 'decoded': pin(decoded), 'eof': value['eof']})
    state.update(range_count=ordinal + 1, next_offset=value['next_offset'], eof=value['eof'], size=value['size'])
    if value['eof']:
        actual = pin(archive.read_bytes())
        assert actual == dict(zip(('bytes', 'sha256', 'git_blob'), EXPECTED[label])), 'whole original ZIP mismatch'
        state['whole_original'] = actual
    temporary = directory / 'state.next.json'
    with temporary.open('wb') as stream:
        stream.write((json.dumps(state, indent=2) + '\n').encode()); stream.flush(); os.fsync(stream.fileno())
    temporary.replace(state_path)
    print(json.dumps({k: state[k] for k in ('range_count', 'next_offset', 'version', 'eof', 'size')}))


if __name__ == '__main__':
    main(sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]) if len(sys.argv) == 5 else 0)
