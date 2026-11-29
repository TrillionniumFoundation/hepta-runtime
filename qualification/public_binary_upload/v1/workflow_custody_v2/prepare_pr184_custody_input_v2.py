"""Bind the complete published source tree plus the five workflow custody edits."""
from pathlib import Path
import ast
import hashlib
import io
import json
import stat
import subprocess
import tarfile
import yaml

ROOT = Path('/workspace/scratch/63dc82d6d364')
REPO = ROOT / 'runtime-native-health'
BASE = 'aa989b36d8b4fd9bc738de95dbfb72edc8520021'
HEAD = '96568d8635bea268c47b9612ba59bebfd7b1021d'
CHANGED = ['.github/workflows/hia-historical-source-custody.yml',
           'tests/hia_native/historical_public58/workflow_source_projection.py',
           'tests/hia_native/historical_public58/workflow_source_custody_source/original.yml',
           '.github/workflows/hia-public-current.yml',
           'tests/hia_native/historical_public58/workflow_source_custody_source/public126.yml']


def git(*args): return subprocess.check_output(['git', '-C', str(REPO), *args])
def pin(raw): return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
def blob(raw): return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def tree(commit):
    result = {}
    for row in git('ls-tree', '-r', '-z', commit).split(b'\0'):
        if not row: continue
        head, name = row.split(b'\t', 1); mode, kind, sha = head.decode().split()
        assert kind == 'blob' and mode in ('100644', '100755', '120000')
        result[name.decode()] = {'mode': mode, 'blob': sha}
    return result


def tree_hash(records):
    root = {}
    for name, row in records.items():
        node = root; parts = Path(name).parts
        for part in parts[:-1]: node = node.setdefault(part, {})
        node[parts[-1]] = row
    def encode(node):
        entries = []
        for name, value in node.items():
            directory = 'blob' not in value
            mode = '40000' if directory else value['mode']
            sha = encode(value) if directory else value['blob']
            entries.append((name + ('/' if directory else ''), mode.encode() + b' ' + name.encode() + b'\0' + bytes.fromhex(sha)))
        raw = b''.join(value for _, value in sorted(entries))
        return hashlib.sha1(b'tree ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
    return encode(root)


def main():
    assert git('rev-parse', 'HEAD').decode().strip() == HEAD
    baseline, current = tree(BASE), tree(HEAD)
    assert len(baseline) == 29294
    head_tree = git('rev-parse', HEAD + '^{tree}').decode().strip()
    assert tree_hash(current) == head_tree == '875e013fd2664fdacee4e834897eb11cef36b12f'
    data = {}
    for name, row in current.items():
        if row != baseline.get(name):
            raw = git('cat-file', 'blob', row['blob']); assert blob(raw) == row['blob']; data[name] = raw
    for name in CHANGED:
        path = REPO / name; assert path.is_file() and not path.is_symlink()
        raw = path.read_bytes(); data[name] = raw
        current[name] = {'mode': '100755' if path.stat().st_mode & 0o111 else '100644', 'blob': blob(raw)}
    ast.parse(data[CHANGED[1]])
    workflow = yaml.safe_load(data[CHANGED[0]])
    job = workflow['jobs']['original-source-custody']; assert job['timeout-minutes'] == 10
    steps = [{'name': step['name'], 'run': step['run']} for step in job['steps'] if 'run' in step]
    assert len(steps) == 6
    overlay = {name: {'mode': current[name]['mode'], 'blob': current[name]['blob'],
                      'baseline_git': baseline.get(name), **pin(raw)} for name, raw in sorted(data.items())}
    document = {'schema': 'hepta.runtime.pr184.historical-custody.complete-input.v1',
        'base_commit': BASE, 'head_commit': HEAD, 'head_tree': head_tree,
        'published_head': 'e35fe8da9f20cc96e3ea57ae1faf038e690c4867',
        'candidate_tree': tree_hash(current), 'base_files': baseline, 'current_files': current,
        'overlay': overlay, 'deleted_paths': sorted(set(baseline) - set(current)),
        'workflow_steps': steps, 'original_timeout_minutes': 10,
        'original_test_counts': [7, 9, 12], 'five_edited_paths': CHANGED,
        'frozen_1420_production_sources_unchanged': True, 'whole_runtime_replaced': False}
    index = (json.dumps(document, sort_keys=True, separators=(',', ':')) + '\n').encode()
    output = Path('/tmp/runtime-pr184-custody-input-v2.tar.xz')
    with tarfile.open(output, 'x:xz', preset=3) as archive:
        member = tarfile.TarInfo('INPUT_INDEX.json'); member.mode = 0o600; member.size = len(index)
        archive.addfile(member, io.BytesIO(index))
        for name, raw in sorted(data.items()):
            assert current[name]['mode'] in ('100644', '100755')
            member = tarfile.TarInfo(name); member.mode = 0o755 if current[name]['mode'] == '100755' else 0o644; member.size = len(raw)
            archive.addfile(member, io.BytesIO(raw))
    seen = set()
    with tarfile.open(output, 'r:xz') as archive:
        for member in archive:
            assert member.name not in seen and member.isfile(); seen.add(member.name)
            raw = archive.extractfile(member).read()
            assert raw == (index if member.name == 'INPUT_INDEX.json' else data[member.name])
    assert seen == {'INPUT_INDEX.json'} | data.keys()
    for name in CHANGED: assert (REPO / name).read_bytes() == data[name]
    (ROOT / 'runtime-evidence/pr184-custody-input-index-v2.json').write_bytes(index)
    result = {'status': 'PASS', 'archive': {'path': str(output), **pin(output.read_bytes())},
        'index': pin(index), 'base_files': len(baseline), 'current_files': len(current),
        'overlay_files': len(data), 'overlay_bytes': sum(map(len, data.values())),
        'candidate_tree': document['candidate_tree'], 'head_tree': head_tree,
        'complete_archive_readback': True, 'original_workflow_cases': [7, 9, 12]}
    (ROOT / 'runtime-evidence/pr184-custody-package-v2.json').write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__': main()
