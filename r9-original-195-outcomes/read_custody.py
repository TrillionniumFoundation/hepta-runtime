#!/usr/bin/env python3
"""Restore every original ZIP, selected metadata file and binary_read response."""
import argparse
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import time
import zipfile


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def name_ok(name):
    path = PurePosixPath(name)
    assert not path.is_absolute() and str(path) == name
    assert all(piece not in ('', '.', '..') for piece in path.parts)


def write(root, name, raw):
    name_ok(name)
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    assert path.read_bytes() == raw


def join_carriers(rows, root, expected, admitted):
    pieces, offset = [], 0
    for row in rows:
        name_ok(row['path'])
        assert admitted[row['path']]['encoded'] == row['encoded']
        assert admitted[row['path']]['full_fresh_equal'] is True and admitted[row['path']]['created'] is True
        encoded = (root / row['path']).read_bytes()
        assert pin(encoded) == row['encoded'] and encoded.endswith(b'\n')
        raw = base64.b64decode(encoded[:-1], validate=True)
        assert base64.b64encode(raw) + b'\n' == encoded
        assert pin(raw) == row['raw'] and row['offset'] == offset and len(raw) <= 524288
        pieces.append(raw)
        offset += len(raw)
    whole = b''.join(pieces)
    assert pin(whole) == expected
    return whole


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('index', type=Path)
    parser.add_argument('carriers', type=Path)
    parser.add_argument('fresh_git_records', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    started = time.monotonic_ns()
    index_raw = args.index.read_bytes()
    index = json.loads(index_raw)
    fresh = [json.loads(line) for line in args.fresh_git_records.read_text().splitlines()]
    admitted = {row['path']: row for row in fresh}
    assert len(admitted) == len(fresh)
    args.output.mkdir(exist_ok=False)
    originals, members = {}, {}
    for label, row in index['outcomes'].items():
        raw = join_carriers(row['carriers'], args.carriers, row['original'], admitted)
        originals[label] = raw
        write(args.output, label + '/original.zip', raw)
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            assert len(entries) == len({entry.filename for entry in entries}) == len(row['members'])
            actual = []
            for entry, expected in zip(entries, row['members']):
                name_ok(entry.filename)
                assert entry.filename == expected['path'] and not entry.is_dir()
                content = archive.read(entry)
                assert pin(content) == {key: expected[key] for key in ('bytes', 'sha256', 'git_blob')}
                assert entry.CRC == expected['crc32'] and len(content) == entry.file_size
                actual.append({'path': entry.filename, **pin(content), 'crc32': entry.CRC})
            members[label] = actual
    meta = index['metadata']
    compressed = join_carriers(meta['carriers'], args.carriers, meta['compressed'], admitted)
    metadata_raw = gzip.decompress(compressed)
    assert pin(metadata_raw) == meta['decoded']
    metadata = json.loads(metadata_raw)
    seen, reconstructed = set(), []
    for row in metadata['literal_files']:
        assert row['path'] not in seen
        raw = base64.b64decode(row['base64'], validate=True)
        assert pin(raw) == row['pin']
        write(args.output, row['path'], raw)
        seen.add(row['path'])
        reconstructed.append({'path': row['path'], **pin(raw), 'kind': 'literal'})
    for row in metadata['original_binary_read_frames']:
        assert row['path'] not in seen
        original = originals[row['archive_label']]
        start, end = row['offset'], row['offset'] + row['length']
        assert 0 <= start < end <= len(original) and row['length'] <= 65536
        chunk = original[start:end]
        assert pin(chunk) == row['chunk']
        raw = (base64.b64decode(row['prefix_base64'], validate=True) + base64.b64encode(chunk) +
               base64.b64decode(row['suffix_base64'], validate=True))
        assert pin(raw) == row['pin']
        response = json.loads(raw)
        assert response.get('isError') is False and response['structuredContent'] is None
        payload = json.loads(response['content'][0]['text'])
        assert base64.b64decode(payload['data_base64'], validate=True) == chunk
        assert payload['offset'] == start and payload['next_offset'] == end and payload['size'] == len(original)
        write(args.output, row['path'], raw)
        seen.add(row['path'])
        reconstructed.append({'path': row['path'], **pin(raw), 'kind': 'exact-original-range-envelope'})
    assert len(metadata['literal_files']) == index['complete_literal_metadata_files']
    assert len(metadata['original_binary_read_frames']) == index['complete_binary_read_successes']
    result = {'schema': 'hepta.runtime.original-195-lossless-carrier-readback.v1',
              'status': 'PASS_COMPLETE_LOSSLESS_READBACK', 'elapsed_ns': str(time.monotonic_ns() - started),
              'index': pin(index_raw), 'original_zip_pins': {key: pin(value) for key, value in originals.items()},
              'all_original_members': members, 'all_metadata_and_tool_replies': reconstructed,
              'git_full_fresh_carriers': len(fresh), 'native_or_test_executed': False}
    raw = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
    write(args.output, 'carrier-readback.json', raw)
    print(json.dumps({'status': result['status'], 'elapsed_ns': result['elapsed_ns'],
                      'whole_original_members': sum(map(len, members.values())), 'report': pin(raw)}, sort_keys=True))


if __name__ == '__main__':
    main()
