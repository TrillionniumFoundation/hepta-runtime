#!/usr/bin/env python3
"""Verify the exact retained fixture packet and unpack only to a new directory."""
import argparse
import base64
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tarfile


def unpack(packet_path, output):
    packet = json.loads(packet_path.read_text())
    archive = base64.b64decode(packet['archive_base64'], validate=True)
    assert hashlib.sha256(archive).hexdigest() == packet['archive_sha256']
    assert packet['archive_sha256'] == 'c5547bffd716a2c689b311812e6974f542b93bbe79e5bba34c681534d788f2a9'
    expected = packet['members']
    assert len(expected) == 9
    content = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:xz') as source:
        for member in source.getmembers():
            name = PurePosixPath(member.name)
            assert member.isfile() and not name.is_absolute() and '..' not in name.parts
            assert member.name in expected and member.name not in content
            assert member.size == expected[member.name]['bytes'] <= 512 * 1024
            raw = source.extractfile(member).read()
            assert len(raw) == member.size
            assert hashlib.sha256(raw).hexdigest() == expected[member.name]['sha256']
            content[member.name] = raw
    assert set(content) == set(expected)
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    for name, raw in content.items():
        path = output / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(raw)
    print(json.dumps({'files': len(content), 'archive_sha256': packet['archive_sha256'],
                      'executed': False, 'output': str(output)}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--packet', type=Path, default=Path(__file__).with_name('launcher_canary_packet.json'))
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    unpack(args.packet, args.output)
