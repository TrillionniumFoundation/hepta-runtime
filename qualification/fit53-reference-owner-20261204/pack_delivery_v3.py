"""Repack verified evidence locally; do not rerun a model or a remote operation.

Only the gzip representation of the transcript is replaced by its exact raw
bytes. Native artifacts, model inputs, records and all other members retain
their original bytes. The original remote archive remains independently pinned.
"""
from pathlib import Path, PurePosixPath
import argparse
import gzip
import hashlib
import io
import json
import lzma
import tarfile
import time

ORIGINAL_SHA = 'cab31535eb4476edf592d9a42561320fd7d0f6d4762da35c0c733fde5a46a618'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('original', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    started = time.monotonic()
    original = args.original.read_bytes()
    assert sha(original) == ORIGINAL_SHA
    entries = {}
    with tarfile.open(fileobj=io.BytesIO(original), mode='r:gz') as tar:
        for member in tar.getmembers():
            name = PurePosixPath(member.name)
            assert member.isfile() and not name.is_absolute() and '..' not in name.parts
            assert member.name not in entries and member.size <= 4 * 1024**2
            entries[member.name] = tar.extractfile(member).read()
    assert len(entries) == 92
    manifest_raw = entries.pop('MANIFEST.json')
    manifest = json.loads(manifest_raw)
    assert set(entries) == {row['path'] for row in manifest['files']}
    for row in manifest['files']:
        assert len(entries[row['path']]) == row['bytes']
        assert sha(entries[row['path']]) == row['sha256']
    compressed = entries.pop('stdio-v1/RPC_TRANSCRIPT.json.gz')
    wire = gzip.decompress(compressed)
    result = json.loads(entries['stdio-v1/RESULT.json'])
    assert sha(compressed) == result['compressed_transcript_sha256']
    assert sha(wire) == result['transcript_sha256']
    entries['stdio-v1/RPC_TRANSCRIPT.json'] = wire
    entries['ORIGINAL_PACKAGE_MANIFEST.json'] = manifest_raw
    binding = {'schema':'hepta.fit53-reference-owner-transport-representation.v3',
        'original_package_sha256':ORIGINAL_SHA,
        'original_gzip_sha256':sha(compressed),
        'delivered_raw_transcript_sha256':sha(wire),
        'original_remote_package':'/home/qian-qi/work/wsp-fit53-reference-owner-20261204-v1/owner-evidence-v1.tar.gz',
        'representation_change':'Exact gzip decompression only; all other original files retain their bytes.',
        'remote_repack_job_1a2436e2307_e37d_c1b9':'launch_unknown; not retried or claimed retired; this is separate local delivery packaging',
        'model_or_native_runtime_executed':False}
    entries['TRANSPORT_BINDING.json'] = (json.dumps(binding,sort_keys=True,indent=2)+'\n').encode()
    new_manifest = {'schema':'hepta.fit53-reference-owner-evidence-files.v3',
        'files':[{'path':n,'bytes':len(b),'sha256':sha(b)} for n,b in sorted(entries.items())]}
    new_raw = (json.dumps(new_manifest,sort_keys=True,indent=2)+'\n').encode()
    entries['MANIFEST.json'] = new_raw
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer,mode='w') as tar:
        for name, raw in sorted(entries.items()):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), 0o600, 0
            tar.addfile(info,io.BytesIO(raw))
    packed = lzma.compress(buffer.getvalue(),format=lzma.FORMAT_XZ,preset=6)
    with args.output.open('xb') as output:
        output.write(packed)
    receipt = {'schema':'hepta.fit53-reference-owner-delivery-package.v3',
        'package_sha256':sha(packed),'package_bytes':len(packed),
        'manifest_sha256':sha(new_raw),'member_count':len(entries),
        'uncompressed_member_bytes':sum(len(v) for v in entries.values()),
        'raw_transcript_sha256':sha(wire),'original_archive_sha256':sha(original),
        'all_original_artifact_and_model_bytes_preserved':True,
        'wall_seconds':time.monotonic()-started}
    args.output.with_suffix('.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))


if __name__ == '__main__':
    main()
