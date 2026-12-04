#!/usr/bin/env python3
"""Losslessly pack completed original readbacks without duplicating ZIP ranges."""
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path

RAW = Path('/tmp/runtime-r9-original-195-outcomes-a0c846c577cc-v1')
WORK = Path('/workspace/scratch/a0c846c577cc/runtime-r9-original-195-outcomes-v1')
OUT = RAW / 'custody'
FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def held_read(path):
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    assert all(getattr(before, key) == getattr(after, key) for key in FIELDS)
    assert len(raw) == before.st_size
    return raw, {key: str(getattr(before, key)) for key in FIELDS}


def main():
    OUT.mkdir(exist_ok=False)
    literals, range_frames, outcomes, source_stamps = [], [], {}, {}

    def literal(name, path):
        raw, stamp = held_read(path)
        literals.append({'path': name, 'pin': pin(raw), 'base64': base64.b64encode(raw).decode()})
        source_stamps[name] = {'source_path': str(path), 'read_before_after_nine_fields': stamp}

    for label in ('failure-v1', 'success-v2'):
        directory = RAW / label
        archive = (directory / 'original.zip').read_bytes()
        index = json.loads((directory / 'carrier-index.json').read_bytes())
        assert pin(archive) == index['original']
        outcomes[label] = {**index, 'members': json.loads((directory / 'member-inventory.json').read_bytes())}
        literal(label + '/state.json', directory / 'state.json')
        for path in sorted((directory / 'ranges').iterdir()):
            raw, stamp = held_read(path)
            response = json.loads(raw)
            name = label + '/ranges/' + path.name
            if response.get('isError'):
                literal(name, path)
                continue
            assert response.get('structuredContent') is None
            data = json.loads(response['content'][0]['text'])
            encoded = data['data_base64'].encode('ascii')
            chunk = base64.b64decode(encoded, validate=True)
            assert chunk == archive[data['offset']:data['next_offset']]
            assert raw.count(encoded) == 1
            prefix, suffix = raw.split(encoded)
            assert prefix + base64.b64encode(chunk) + suffix == raw
            range_frames.append({'path': name, 'pin': pin(raw), 'archive_label': label,
                                 'offset': data['offset'], 'length': len(chunk), 'chunk': pin(chunk),
                                 'prefix_base64': base64.b64encode(prefix).decode(),
                                 'suffix_base64': base64.b64encode(suffix).decode()})
            source_stamps[name] = {'source_path': str(path), 'read_before_after_nine_fields': stamp}

    for name in ('save_range.py', 'save_range_v2.py', 'read_original_outcomes.py', 'build_custody.py',
                 'read_custody.py', 'independent-report.json', 'independent-reader.stdout', 'independent-reader.stderr'):
        literal('independent/' + name, WORK / name)
    literal('git/full-fresh-original-zip-carriers.jsonl', RAW / 'fresh-git-carriers.jsonl')
    root_sources = {}
    for label, directory in (('v1', Path('/tmp/runtime-r9-final-current-195-v1')),
                             ('v2', Path('/tmp/runtime-r9-final-current-195-v2'))):
        root_sources[label] = []
        for path in sorted(directory.iterdir()):
            if path.is_file() and (path.suffix in ('.json', '.py', '.yml') or path.name.endswith('.py.initial-v1')):
                literal('root-capture/' + label + '/' + path.name, path)
                root_sources[label].append(path.name)
    metadata = {'schema': 'hepta.runtime.original-195-complete-lossless-metadata.v1',
                'literal_files': literals, 'original_binary_read_frames': range_frames,
                'source_read_stamps': source_stamps, 'root_capture_selected_top_level_files': root_sources,
                'scope': 'No original data payload is sampled. Successful binary_read envelopes are stored as exact prefix/suffix plus their exact original ZIP byte range; full reconstruction must match each original whole response pin.',
                'native_or_test_rerun': False}
    metadata_raw = (json.dumps(metadata, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()
    packed = gzip.compress(metadata_raw, compresslevel=9, mtime=0)
    (OUT / 'metadata.json.gz').write_bytes(packed)
    metadata_carriers = []
    for ordinal, offset in enumerate(range(0, len(packed), 524288)):
        chunk = packed[offset:offset + 524288]
        encoded = base64.b64encode(chunk) + b'\n'
        name = f'metadata/part-{ordinal:04d}.base64'
        path = RAW / 'carrier-files' / name
        path.parent.mkdir(exist_ok=True)
        with path.open('xb') as stream:
            stream.write(encoded)
        metadata_carriers.append({'path': name, 'offset': offset, 'raw': pin(chunk), 'encoded': pin(encoded)})
    index = {'schema': 'hepta.runtime.original-195-complete-custody-index.v1',
             'outcomes': outcomes, 'metadata': {'compressed': pin(packed), 'decoded': pin(metadata_raw),
                                               'carriers': metadata_carriers},
             'complete_literal_metadata_files': len(literals), 'complete_binary_read_successes': len(range_frames),
             'original_failure_preserved': True, 'second_original_195_passed': True,
             'source_F': 'ab64d469e4ea90e8196cc8e2c95c499dd3e90dd9',
             'distribution_D': 'e8a5be5ee8da35f89abd7205ca7da2af1e03c105',
             'qualification_scope': 'Original nine groups / 195 source-control executions only',
             'native_or_rust_or_installation_qualification': False}
    index_raw = (json.dumps(index, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()
    with (OUT / 'INDEX.json').open('xb') as stream:
        stream.write(index_raw)
    print(json.dumps({'metadata_compressed': pin(packed), 'metadata_decoded': pin(metadata_raw),
                      'metadata_carriers': len(metadata_carriers), 'literal_files': len(literals),
                      'range_frames': len(range_frames), 'index': pin(index_raw)}, sort_keys=True))


if __name__ == '__main__':
    main()
