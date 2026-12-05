"""Finish a terminated pre-build stage after its quoted-regex check failed.

All source files were already staged. Revalidate every byte, use a literal
quoted-token parser, and retain v2 binaries before reusing the target cache.
No source, model, test or compilation is executed here.
"""
from pathlib import Path
import hashlib
import json
import os
import re
import shutil
import struct

ROOT = Path('/home/alex/.local/state/wsp-fit53-reference-ndu-owner-20261205-v1')
OUT = ROOT / 'edition-v3'


def sha_file(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for raw in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(raw)
    return digest.hexdigest()


def quoted_names(text):
    return [word for word in re.findall('"([^"]+)"', text)
            if word.startswith(('src/', 'qualification/')) or word == 'Cargo.lock']


def main():
    os.umask(0o077)
    assert sha_file(OUT / 'BUILD_PLAN.json') == '29fe2c6ca6c21b04fe0db994dc620d781fbfc1bfce47feb9f1baa15f6233b013'
    assert sha_file(OUT / 'SOURCE_MANIFEST.json') == 'f1baa72c053f75c2ef252edcf2e004c3ffa46739a4680566b6ce8e86b60568d1'
    assert sha_file(OUT / 'build_successor.py') == '69bbb509739d571d0b5955db5da0ff51e1abb923d522eb6d93ea3305ff52f892'
    manifest = json.loads((OUT / 'SOURCE_MANIFEST.json').read_bytes())
    for name, pin in manifest.items():
        path = OUT / 'source' / name
        assert not path.is_symlink() and path.stat().st_size == pin['bytes']
        assert sha_file(path) == pin['sha256'], name
    production = (OUT / 'source/src/mcp/weight_policy.rs').read_text().split('const SOURCES:', 1)[1].split('\n];', 1)[0]
    fixture = (OUT / 'source/tests/weight_forward_external.rs').read_text().split('fn full_policy_guard_fixture', 1)[1].split('let sources:', 1)[1].split('\n\t];', 1)[0]
    names = quoted_names(production)
    assert names == quoted_names(fixture) and len(names) == len(set(names)) == 27
    digest = hashlib.sha256(b'hepta.policy-delta-guard-source.v1' + bytes([0]))
    for name in names:
        raw = (OUT / 'source' / name).read_bytes()
        label = name.encode()
        digest.update(struct.pack('<Q', len(label)) + label + struct.pack('<Q', len(raw)) + raw)
    assert digest.hexdigest() == '85ad412d355ebed5767683da66705bfb1789a807145e5cef4a506ae0c07fe977'
    keep = OUT / 'prior-v2-binaries'
    keep.mkdir(mode=0o700, exist_ok=False)
    paths = [ROOT / 'target/debug/hepta-runtime'] + [
        p for p in (ROOT / 'target/debug/deps').glob('*') if p.is_file() and '.' not in p.name
        and p.name.startswith(('hepta_runtime-', 'weight_forward_external-')) and os.access(p, os.X_OK)]
    records = []
    for path in paths:
        target = keep / path.name
        before = sha_file(path)
        shutil.copy2(path, target)
        assert sha_file(target) == before and sha_file(path) == before
        records.append({'source_path': str(path), 'preserved_path': str(target),
                        'bytes': path.stat().st_size, 'sha256': before,
                        'prior_overall_build_qualified': False})
    report = {'status': 'STAGED_COMPLETE', 'source_manifest_sha256': sha_file(OUT / 'SOURCE_MANIFEST.json'),
              'ordered_identity_paths_equal': len(names), 'prior_stage_failure_preserved': True,
              'source_files': len(manifest), 'prior_binaries': records,
              'completed_by_source_sha256': sha_file(Path(__file__)),
              'model_calls': 0, 'compile_calls': 0, 'test_calls': 0}
    with (OUT / 'STAGE_COMPLETION.json').open('x') as stream:
        json.dump(report, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    main()
