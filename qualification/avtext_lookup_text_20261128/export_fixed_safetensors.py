#!/usr/bin/env python3
"""Exact-word AVTEXTP1 to safetensors view; no model, fitting or checkpoint edit.

The fixed packet remains unchanged. This creates a separate private parent view
for the closed runtime profile, plus the separately bound original token bytes.
"""
from pathlib import Path
import argparse
import hashlib
import json
import math
import os
import stat
import struct
import time

PACKET_SHA = '27be4840a1386218f4b4f182976220210df357feb2e99269453306ec02b33097'
PARENT_WORD_SHA = 'b59040ed5105b9c3e74c8d16a8ca1e1f1d0fd645ed15cb912ac5a25cc2205eab'
PARENT_ARCHIVE_MEMBER_SHA = 'cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4'
REFERENCE_SOURCE_SHA = 'd5a046e04c1cbbcde539250c49c1a5ab83e7d4a325cd18e0c2448c98330d7c0e'
TOKEN_I64_SHA = '21571f8119c7b86f61a5d737a76da4fb18c6a9fc011dcb2be477fbf85cc5668e'


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    require(len(raw) == 3257862 and sha(raw) == PACKET_SHA, 'fixed original packet identity differs')
    cursor = 0
    def take(size):
        nonlocal cursor
        require(type(size) is int and 0 <= size <= len(raw) - cursor, 'bounded packet extent')
        value = raw[cursor:cursor + size]
        cursor += size
        return value
    require(take(8) == b'AVTEXTP1' and struct.unpack('<5I', take(20)) == (1, 72, 12, 126, 813139),
            'fixed packet schema differs')
    require(take(32).hex() == PARENT_ARCHIVE_MEMBER_SHA and take(32).hex() == REFERENCE_SOURCE_SHA,
            'original checkpoint/reference identity differs')
    rows = []
    words_hash = hashlib.sha256(b'hepta.actual-tensor-words.v1\0')
    for _ in range(126):
        name_length, = struct.unpack('<H', take(2))
        require(1 <= name_length <= 256, 'fixed ASCII tensor name extent')
        name = take(name_length).decode('ascii')
        rank = take(1)[0]
        require(0 <= rank <= 4 and (not rows or name > rows[-1]['name']), 'sorted unique tensor or rank differs')
        shape = list(struct.unpack('<' + 'I' * rank, take(rank * 4)))
        count, = struct.unpack('<I', take(4))
        require(count == math.prod(shape) and 0 < count <= 813139, 'tensor word extent differs')
        body = take(count * 4)
        require(all(word[0] & 0x7f800000 != 0x7f800000 for word in struct.iter_unpack('<I', body)),
                'finite original F32 tensor required')
        frame = json.dumps({'dtype': '<f4', 'name': name, 'shape': shape},
                           separators=(',', ':'), sort_keys=True).encode()
        words_hash.update(struct.pack('<Q', len(frame)))
        words_hash.update(frame)
        words_hash.update(struct.pack('<Q', len(body)))
        words_hash.update(body)
        rows.append({'name': name, 'shape': shape, 'body': body})
    tokens = take(72 * 12 * 2)
    expanded = b''.join(struct.pack('<q', word[0]) for word in struct.iter_unpack('<H', tokens))
    require(cursor == len(raw) and all(word[0] < 60 for word in struct.iter_unpack('<H', tokens))
            and sha(expanded) == TOKEN_I64_SHA, 'fixed complete token sequence differs')
    require(sum(len(row['body']) for row in rows) == 813139 * 4
            and words_hash.hexdigest() == PARENT_WORD_SHA, 'complete126 actual tensor word identity differs')
    return rows, tokens


def encode(rows):
    header = {}
    parts = []
    offset = 0
    for row in rows:
        end = offset + len(row['body'])
        header[row['name']] = {'dtype': 'F32', 'shape': row['shape'], 'data_offsets': [offset, end]}
        parts.append(row['body'])
        offset = end
    raw_header = json.dumps(header, separators=(',', ':'), sort_keys=True).encode()
    raw_header += b' ' * ((-len(raw_header)) % 8)
    require(len(raw_header) <= 65536, 'fixed safetensors header cap')
    raw = struct.pack('<Q', len(raw_header)) + raw_header + b''.join(parts)
    require(len(raw) <= 3400000, 'fixed safetensors byte cap')
    # Independently reopen every declared slice. No floating point conversion or
    # serialization of the learned values takes place in either direction.
    parsed = json.loads(raw[8:8 + len(raw_header)])
    for row in rows:
        entry = parsed[row['name']]
        lo, hi = entry['data_offsets']
        require(raw[8 + len(raw_header) + lo:8 + len(raw_header) + hi] == row['body'],
                'safetensors view changed an original tensor word')
    return raw, len(raw_header), header


def write_once(directory, name, raw):
    path = directory / name
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    readback = path.read_bytes()
    require(readback == raw, 'complete export readback differs')
    return {'path': str(path), 'bytes': len(raw), 'sha256': sha(raw)}


def main():
    require(not __import__('sys').flags.optimize, 'unoptimized exact export required')
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--packet', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    start = time.monotonic()
    os.umask(0o077)
    packet = Path(args.packet).resolve(strict=True)
    before = packet.stat()
    raw = packet.read_bytes()
    after = packet.stat()
    require(before.st_ino == after.st_ino and before.st_size == after.st_size
            and before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns,
            'original packet changed during read')
    rows, tokens = decode(raw)
    artifact, header_bytes, header = encode(rows)
    output = Path(args.output).absolute()
    require(output.parent.resolve(strict=True) == output.parent, 'canonical parent directory required')
    output.mkdir(mode=0o700, exist_ok=False)
    require(output.resolve(strict=True) == output and stat.S_IMODE(output.stat().st_mode) == 0o700,
            'new private output directory required')
    receipts = [write_once(output, 'parent.safetensors', artifact), write_once(output, 'tokens.u16le.bin', tokens)]
    result = {'schema': 'hepta.avtext.fixed-safetensors-export.v1', 'status': 'PASS_EXACT_WORD_VIEW_ONLY',
              'source_sha256': sha(Path(__file__).read_bytes()), 'input_packet_sha256': sha(raw),
              'original_parent_archive_member_sha256': PARENT_ARCHIVE_MEMBER_SHA,
              'actual126_tensor_words_sha256': PARENT_WORD_SHA, 'tokens_i64_sha256': TOKEN_I64_SHA,
              'outputs': receipts, 'safetensors_header_bytes': header_bytes,
              'tensor_directory': header, 'tensor_count': 126, 'tensor_words': 813139,
              'every_tensor_payload_reopened_byte_equal': True, 'original_packet_modified': False,
              'model_forwards': 0, 'numpy_or_torch_imports': 0, 'gradient_steps': 0,
              'scope': 'Distinct format view only. AVTEXTP1 is not safetensors. No evaluator or native lifecycle qualification is inherited.',
              'wall_seconds': time.monotonic() - start}
    written = write_once(output, 'EXPORT_RECEIPT.json', (json.dumps(result, indent=2, sort_keys=True) + '\n').encode())
    fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    print(json.dumps(written))


if __name__ == '__main__':
    main()
