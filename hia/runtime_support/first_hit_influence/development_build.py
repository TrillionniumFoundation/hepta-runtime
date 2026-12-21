"""Use the unchanged pinned HIA seed and native compiler route for development."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import stat
import sys

SOURCE_MANIFEST_SHA256 = '7c97c1aeddc9bf52ca3ba1c4098747fc6d0c82a281821400d675b7dd5f13163b'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def verify_sources(hepta):
    manifest_raw = Path(__file__).with_name('SOURCE_DEPENDENCIES.json').read_bytes()
    if digest(manifest_raw) != SOURCE_MANIFEST_SHA256:
        raise ValueError('fixed development source manifest changed')
    manifest = json.loads(manifest_raw)
    for row in manifest['files']:
        path = hepta / row['path']
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or path.resolve() != path:
            raise ValueError('source is not an ordinary unsymlinked file: ' + row['path'])
        raw = path.read_bytes()
        oid = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
        if len(raw) != row['bytes'] or digest(raw) != row['sha256'] or oid != row['git_blob']:
            raise ValueError('fixed development source bytes changed: ' + row['path'])
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hepta', required=True, type=Path)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    hepta, source, output = args.hepta.resolve(), args.source.resolve(), args.output.resolve()
    source_manifest = verify_sources(hepta)
    output.mkdir()
    sys.path.insert(0, str(hepta))
    from tools.qualify_hia_selfhost import build_seed, compile_stage
    raw_compiler = (hepta / 'examples/hia_bootstrap/selfhost.hepta').read_bytes()
    seed, seed_receipt = build_seed(output)
    print(json.dumps({'phase': 'seed', 'image': str(seed), 'seed_only': True}), flush=True)
    previous = seed
    generations = []
    receipts = []
    for label in ('B1', 'B2', 'B3'):
        previous, row = compile_stage(output, label, previous, raw_compiler,
            image_format='seed-shared' if label == 'B1' else 'flat-x86-64')
        generations.append(previous.read_bytes())
        receipts.append(row)
        print(json.dumps({'phase': label, 'produced_sha256': digest(generations[-1]),
                          'produced_bytes': len(generations[-1])}), flush=True)
    if not generations[0] == generations[1] == generations[2]:
        raise AssertionError('development native compiler fixed point differs')
    image, compiled = compile_stage(output, 'first_hit', previous, source.read_bytes())
    if verify_sources(hepta) != source_manifest:
        raise AssertionError('source manifest changed during compilation')
    report = {'schema': 'hepta.runtime.first-hit-influence.development-build.v1',
              'status': 'NATIVE_COMPILED_NOT_EXECUTED', 'seed_receipt': seed_receipt,
              'generation_receipts': receipts, 'kernel_compile_receipt': compiled,
              'hepta_commit': '2d69147fba56a459417a461ac4fb9e2bdcd40bf3',
              'compiler_source_sha256': digest(raw_compiler),
              'source_manifest_sha256': SOURCE_MANIFEST_SHA256,
              'source_files_verified_before_after': len(source_manifest['files']),
              'full_cold_source_closure': False,
              'kernel_source_sha256': digest(source.read_bytes()),
              'kernel_image': str(image), 'kernel_sha256': digest(image.read_bytes()),
              'development_fixed_point': True, 'cold_qualified': False,
              'compiler_limits_modified': False, 'native_kernel_executed': False,
              'whole_native_delivery_qualified': False, 'trading_qualified': False}
    with (output / 'BUILD.json').open('x') as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write('\n')
    print(json.dumps({'phase': 'kernel', 'status': report['status'], 'image': str(image),
                      'sha256': report['kernel_sha256'], 'cold_qualified': False}), flush=True)


if __name__ == '__main__':
    main()
