"""Prepare the exact writer175 source for the unchanged source-custody controls.

The current workflow adds this outer preparation. Its complete original bytes
are restored in an independent public207 source tree before the already pinned
207-to-190 and 190-to-175 readers run. No old reader or test is redefined.
"""
from pathlib import Path
import argparse
import hashlib
import json
import sys
import types

PREFIX = Path('tests/hia_native/historical_public58')
WORKFLOW = '.github/workflows/hia-historical-source-custody.yml'
FIXTURE = PREFIX / 'workflow_source_custody_source/original.yml'
CURRENT = {'bytes': 3107, 'sha256': '4ceee84312de1de811b0772b4638514064d69da692ee197492fd4e84f3580913'}
ORIGINAL = {'bytes': 2734, 'sha256': '1db5052b69d284a30df7fabd589fccbf85a2384d6dbea7af41d270d3133d9a28'}
PUBLIC_WORKFLOW = '.github/workflows/hia-public-current.yml'
PUBLIC_FIXTURE = PREFIX / 'workflow_source_custody_source/public126.yml'
PUBLIC_CURRENT = {'bytes': 7968, 'sha256': 'dde7e6a58454673523d6cbfd3bc19c7b81009ee2d70aed93cf38aacec05f768b'}
PUBLIC_ORIGINAL = {'bytes': 7606, 'sha256': '45b7e75eb0e14f23179c53c8e5447687d3e6b73b9013f4257f668cbf2521f4fd'}
UPLOAD_SHA256 = '7659c2644f8601a3d72da08fc34095196fcd73343e09b34a5fe4ac910bc3d526'


def require(value, reason):
    if not value: raise ValueError(reason)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def workflow_inverse(current):
    addition = '''      - name: Restore exact public207, public190 and writer175 source boundaries
        run: |
          python3 -I -B tests/hia_native/historical_public58/workflow_source_projection.py \\
            --source "$GITHUB_WORKSPACE" \\
            --output "$RUNNER_TEMP/hia-retained-writer"
'''
    changes = [
        ('run: python3 -I -B tests/hia_native/test_historical_writer_projection.py -v',
         'run: python3 -I -B "$RUNNER_TEMP/hia-retained-writer/tests/hia_native/test_historical_writer_projection.py" -v'),
        ('          python3 -I -B tests/hia_native/historical_public58/writer_projection.py \\',
         '          python3 -I -B "$RUNNER_TEMP/hia-retained-writer/tests/hia_native/historical_public58/writer_projection.py" \\'),
        ('            --source "$GITHUB_WORKSPACE" \\\n            --output "$RUNNER_TEMP/hia-retained-read"',
         '            --source "$RUNNER_TEMP/hia-retained-writer" \\\n            --output "$RUNNER_TEMP/hia-retained-read"'),
    ]
    text = current.decode()
    for original, changed in reversed(changes):
        require(text.count(changed) == 1, 'workflow command inverse changed')
        text = text.replace(changed, original)
    require(text.count(addition) == 1, 'workflow preparation inverse changed')
    return text.replace(addition, '').encode()


def public_workflow_inverse(current):
    text = current.decode()
    addition = '      - name: Restore exact public207, public190 and writer175 source boundaries\n        run: |\n          python3 -I -B candidate/tests/hia_native/historical_public58/workflow_source_projection.py \\\n            --source "$GITHUB_WORKSPACE/candidate" \\\n            --output "$RUNNER_TEMP/publication-retained-writer"\n'
    require(text.count(addition) == 1, 'retained public126 workflow preparation inverse changed')
    text = text.replace(addition, '')
    for original, changed in reversed([('          python3 -I -B candidate/tests/hia_native/historical_public58/writer_projection.py \\', '          python3 -I -B "$RUNNER_TEMP/publication-retained-writer/tests/hia_native/historical_public58/writer_projection.py" \\'), ('            --source "$GITHUB_WORKSPACE/candidate" \\\n            --output "$RUNNER_TEMP/publication-retained126"', '            --source "$RUNNER_TEMP/publication-retained-writer" \\\n            --output "$RUNNER_TEMP/publication-retained126"')]):
        require(text.count(changed) == 1, 'retained public126 workflow command inverse changed')
        text = text.replace(changed, original)
    return text.encode()


def prepare(source, output):
    source, output = source.absolute(), output.absolute()
    require(source.resolve(strict=True) == source, 'ordinary current workflow source required')
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(source)
            and not source.is_relative_to(output), 'fresh independent workflow output required')
    path = source / PREFIX / 'upload_projection.py'
    require(path.resolve(strict=True) == path, 'ordinary original upload reader required')
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == UPLOAD_SHA256, 'complete original upload reader changed')
    upload = types.ModuleType('unchanged_workflow_upload_projection'); upload.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), upload.__dict__)
    routes, writer, reader, profile = upload.admit(source)
    current, mode = reader.regular(source, WORKFLOW)
    original = reader.read(source, FIXTURE)
    require(pin(current) == CURRENT and pin(original) == ORIGINAL, 'complete current or original workflow changed')
    require(workflow_inverse(current) == original, 'complete original workflow inverse changed')
    public, public_mode = reader.regular(source, PUBLIC_WORKFLOW)
    public_original = reader.read(source, PUBLIC_FIXTURE)
    require(pin(public) == PUBLIC_CURRENT and pin(public_original) == PUBLIC_ORIGINAL, 'complete retained public126 workflow changed')
    require(public_workflow_inverse(public) == public_original, 'complete retained public126 workflow inverse changed')
    replacements = {WORKFLOW: original, PUBLIC_WORKFLOW: public_original}
    fixture = source / FIXTURE.parent
    require({p.name for p in fixture.iterdir()} == {'original.yml', 'public126.yml'}, 'workflow fixture domain changed')
    before = writer.snapshot(source, reader)
    expected = dict(before)
    expected[WORKFLOW] = {**reader.pin(original), 'mode': mode}
    expected[PUBLIC_WORKFLOW] = {**reader.pin(public_original), 'mode': public_mode}
    normalized = output.with_name(output.name + '.workflow207')
    public190 = output.with_name(output.name + '.public190')
    receipt_path = output.with_name(output.name + '.workflow-custody.json')
    inventory_path = output.with_name(output.name + '.workflow-files.json')
    require(all(not p.exists() and not p.is_symlink() for p in (normalized, public190, receipt_path, inventory_path)),
            'workflow preparation destinations already exist')
    normalized.mkdir(mode=0o700)
    for name, identity in before.items():
        data, file_mode = reader.regular(source, name)
        require({**reader.pin(data), 'mode': file_mode} == identity, 'current workflow source drifted before copy: ' + name)
        target = normalized / name; target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as stream: stream.write(replacements.get(name, data))
        target.chmod(file_mode)
    require(writer.snapshot(normalized, reader) == expected, 'complete normalized workflow source differs')
    require(writer.snapshot(source, reader) == before, 'current source changed during workflow normalization')
    first = upload.project(normalized, public190)
    upload.verify(normalized, public190)
    second = routes.project(public190, output)
    routes.verify(public190, output)
    writer.admit(output)
    require(writer.snapshot(normalized, reader) == expected and writer.snapshot(source, reader) == before,
            'complete source changed at final workflow readback')
    inventory = (json.dumps({'input_files': before, 'normalized_files': expected}, sort_keys=True,
                            separators=(',', ':')) + '\n').encode()
    with inventory_path.open('xb') as stream: stream.write(inventory)
    result = {'schema': 'hepta.historical-public58.workflow-source-projection.v2', 'status': 'PASS',
              'current_source': str(source), 'normalized_public207_source': str(normalized),
              'retained_public190_source': str(public190), 'retained_writer175_source': str(output),
              'current_workflow': CURRENT, 'original_workflow': ORIGINAL,
              'current_public126_workflow': PUBLIC_CURRENT, 'original_public126_workflow': PUBLIC_ORIGINAL,
              'complete_original_workflow_inverse_exact': True,
              'complete_input_and_output_bytes_and_modes_checked': True,
              'source_files': len(before), 'source_inventory': {'path': str(inventory_path), **pin(inventory)},
              'upload_projection': {'status': first['status'], 'current_runtime_hia_images': 207,
                                    'retained_runtime_hia_images': 190},
              'public_routes_projection': {'status': second['status'], 'current_runtime_hia_images': 190,
                                           'retained_runtime_hia_images': 175},
              'original_reader_and_test_bodies_unchanged': True,
              'current_production_sources_unchanged': True, 'native_or_rust_executed': False,
              'historical_pass_relabelled': False, 'whole_runtime_replaced': False}
    with receipt_path.open('x') as stream: json.dump(result, stream, sort_keys=True, indent=2); stream.write('\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            'workflow source preparation requires -I -B and enabled assertions')
    print(json.dumps(prepare(args.source, args.output), sort_keys=True))


if __name__ == '__main__': main()
