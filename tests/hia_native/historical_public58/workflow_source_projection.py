"""Restore the complete qualified public207 source before every old entry.

Both workflow callers, the current materializer and direct public controls use
this single boundary. Complete original workflow and entry-point bytes are
restored before the unchanged 207-to-190-to-175-to-162-to-126-to-58 chain runs.
"""
from pathlib import Path
import argparse
import hashlib
import json
import subprocess
import tempfile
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


MATERIALIZER = PREFIX / 'materialize.py'
MATERIALIZER_FIXTURE = FIXTURE.parent / 'materialize.py'
MATERIALIZER_ORIGINAL = {'bytes': 27148, 'sha256': '590b91b1ba4dfd85a9ebbc716c0a6b4746ea893394880b30fda42c8dc53422a9'}
PUBLIC_TEST = Path('tests/hia_native/test_public_routes_projection.py')
PUBLIC_TEST_FIXTURE = FIXTURE.parent / 'test_public_routes_projection.py'
PUBLIC_TEST_ORIGINAL = {'bytes': 11523, 'sha256': '0c07397604f0e4e4ad145e5e87468b91c5f41ffb83ca48aec73d568c2618dae9'}
SELF = PREFIX / 'workflow_source_projection.py'
CURRENT_BINDING = '4de38951a2a0f70766ac8c65f147b26415db2e59744329031ce33ece01e1010c'


def materializer_bytes(original, normalizer_sha256):
    ending = b'if __name__=="__main__":main()\n'
    require(pin(original) == MATERIALIZER_ORIGINAL and original.endswith(ending),
            'complete original public207 materializer changed')
    addition = '# Restore the complete qualified public207 input before all retained readers.\nmaterializer_before_workflow_source = main\nWORKFLOW_SOURCE_PROJECTION_SHA256 = %r\n\ndef materializer_with_workflow_source():\n    parser = argparse.ArgumentParser(description=__doc__)\n    parser.add_argument("--source", type=Path, required=True)\n    parser.add_argument("--output", type=Path)\n    parser.add_argument("--check-only", action="store_true")\n    args = parser.parse_args()\n    source = args.source.resolve(strict=True)\n    if SHA(read(source, "native/runtime_mcp_sources.json")) == "4de38951a2a0f70766ac8c65f147b26415db2e59744329031ce33ece01e1010c":\n        import types\n        path = PREFIX / "workflow_source_projection.py"\n        raw = read(source, path)\n        if SHA(raw) != WORKFLOW_SOURCE_PROJECTION_SHA256:\n            raise ValueError("complete workflow source boundary changed")\n        module = types.ModuleType("current_workflow_source_boundary")\n        module.__file__ = str(source / path)\n        exec(compile(raw, module.__file__, "exec"), module.__dict__)\n        return module.materialize_current(source, args.output, args.check_only)\n    return materializer_before_workflow_source()\n\nmain = materializer_with_workflow_source\n\nif __name__=="__main__":main()\n' % normalizer_sha256
    return original[:-len(ending)] + addition.encode()


def public_test_bytes(original, normalizer_sha256):
    require(pin(original) == PUBLIC_TEST_ORIGINAL, 'complete original public207 controls changed')
    anchor = b'PREFIX = Path("tests/hia_native/historical_public58")\n'
    require(original.count(anchor) == 1, 'complete original public controls entry changed')
    addition = '\n# Preserve every original test and provide its exact public207 source first.\nif hashlib.sha256((ROOT / "native/runtime_mcp_sources.json").read_bytes()).hexdigest() == "4de38951a2a0f70766ac8c65f147b26415db2e59744329031ce33ece01e1010c":\n    import atexit\n    import types\n    _workflow_path = ROOT / PREFIX / "workflow_source_projection.py"\n    _workflow_raw = _workflow_path.read_bytes()\n    if hashlib.sha256(_workflow_raw).hexdigest() != %r:\n        raise ValueError("complete workflow source boundary changed")\n    _workflow = types.ModuleType("current_public_control_source_boundary")\n    _workflow.__file__ = str(_workflow_path)\n    exec(compile(_workflow_raw, str(_workflow_path), "exec"), _workflow.__dict__)\n    _workflow_holder = tempfile.TemporaryDirectory(prefix="hia-current-public207-controls-")\n    atexit.register(_workflow_holder.cleanup)\n    _workflow_root = Path(_workflow_holder.name) / "qualified-public207"\n    _workflow.normalize(ROOT, _workflow_root)\n    _workflow.verify_normalized(ROOT, _workflow_root)\n    ROOT = _workflow_root\n' % normalizer_sha256
    return original.replace(anchor, anchor + addition.encode(), 1)


def readers(source):
    path = source / PREFIX / 'upload_projection.py'
    require(path.resolve(strict=True) == path, 'ordinary original upload reader required')
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == UPLOAD_SHA256, 'complete original upload reader changed')
    upload = types.ModuleType('unchanged_workflow_upload_projection'); upload.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), upload.__dict__)
    routes, writer, reader, profile, retained = upload.manifest(source)
    return upload, routes, writer, reader


def replacements(source, reader):
    current = reader.read(source, WORKFLOW); original = reader.read(source, FIXTURE)
    require(pin(current) == CURRENT and pin(original) == ORIGINAL, 'complete current or original workflow changed')
    require(workflow_inverse(current) == original, 'complete original workflow inverse changed')
    public = reader.read(source, PUBLIC_WORKFLOW); public_original = reader.read(source, PUBLIC_FIXTURE)
    require(pin(public) == PUBLIC_CURRENT and pin(public_original) == PUBLIC_ORIGINAL,
            'complete retained public126 workflow changed')
    require(public_workflow_inverse(public) == public_original, 'complete retained public126 workflow inverse changed')
    raw = reader.read(source, SELF)
    require(Path(__file__).resolve(strict=True) == Path(__file__) and Path(__file__).read_bytes() == raw,
            'executing complete source boundary differs from current source')
    digest = hashlib.sha256(raw).hexdigest()
    materializer = reader.read(source, MATERIALIZER_FIXTURE)
    tests = reader.read(source, PUBLIC_TEST_FIXTURE)
    require(reader.read(source, MATERIALIZER) == materializer_bytes(materializer, digest),
            'complete original materializer inverse changed')
    require(reader.read(source, PUBLIC_TEST) == public_test_bytes(tests, digest),
            'complete original public controls inverse changed')
    fixture = source / FIXTURE.parent
    require({p.name for p in fixture.iterdir()} == {'original.yml', 'public126.yml', 'materialize.py',
            'test_public_routes_projection.py'}, 'workflow fixture domain changed')
    return {WORKFLOW: original, PUBLIC_WORKFLOW: public_original,
            MATERIALIZER.as_posix(): materializer, PUBLIC_TEST.as_posix(): tests}


def normalize(source, output):
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            'workflow source preparation requires -I -B and enabled assertions')
    source, output = source.absolute(), output.absolute()
    require(source.resolve(strict=True) == source, 'ordinary current workflow source required')
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(source)
            and not source.is_relative_to(output), 'fresh independent workflow output required')
    upload, routes, writer, reader = readers(source)
    restore = replacements(source, reader)
    before = writer.snapshot(source, reader)
    expected = dict(before)
    for name, raw in restore.items(): expected[name] = {**reader.pin(raw), 'mode': before[name]['mode']}
    receipt_path = output.with_name(output.name + '.source-custody.json')
    inventory_path = output.with_name(output.name + '.source-files.json')
    require(all(not p.exists() and not p.is_symlink() for p in (receipt_path, inventory_path)),
            'source boundary receipts already exist')
    output.mkdir(mode=0o700)
    for name, identity in before.items():
        data, mode = reader.regular(source, name)
        require({**reader.pin(data), 'mode': mode} == identity, 'current source drifted before copy: ' + name)
        target = output / name; target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as stream: stream.write(restore.get(name, data))
        target.chmod(mode)
    require(writer.snapshot(output, reader) == expected, 'complete normalized source differs')
    require(writer.snapshot(source, reader) == before, 'current source changed during normalization')
    upload.admit(output)
    require(replacements(source, reader) == restore, 'source boundary inputs changed at terminal readback')
    inventory = (json.dumps({'input_files': before, 'normalized_files': expected}, sort_keys=True,
                            separators=(',', ':')) + '\n').encode()
    with inventory_path.open('xb') as stream: stream.write(inventory)
    result = {'schema': 'hepta.historical-public58.current-source-boundary.v1',
              'status': 'CURRENT_SOURCE_NORMALIZED', 'current_source': str(source),
              'qualified_public207_source': str(output), 'restored_paths': sorted(restore),
              'complete_original_workflow_and_entry_inverses_exact': True,
              'complete_input_and_output_bytes_and_modes_checked': True,
              'source_files': len(before), 'source_inventory': {'path': str(inventory_path), **pin(inventory)},
              'original_reader_and_test_bodies_unchanged': True,
              'current_production_sources_unchanged': True, 'native_or_rust_executed': False,
              'historical_pass_relabelled': False, 'whole_runtime_replaced': False}
    with receipt_path.open('x') as stream: json.dump(result, stream, sort_keys=True, indent=2); stream.write('\n')
    return result


def verify_normalized(source, output):
    source, output = source.absolute(), output.absolute()
    upload, routes, writer, reader = readers(source)
    restore = replacements(source, reader)
    receipt = json.loads(reader.read(output.parent, output.name + '.source-custody.json'))
    require(receipt['schema'] == 'hepta.historical-public58.current-source-boundary.v1'
            and receipt['status'] == 'CURRENT_SOURCE_NORMALIZED'
            and receipt['current_source'] == str(source) and receipt['qualified_public207_source'] == str(output)
            and receipt['restored_paths'] == sorted(restore), 'current source boundary receipt differs')
    require(all(receipt[name] is False for name in ('native_or_rust_executed', 'historical_pass_relabelled',
            'whole_runtime_replaced')), 'source boundary receipt falsely qualifies execution')
    inventory_path = output.with_name(output.name + '.source-files.json')
    raw = reader.read(output.parent, inventory_path.name)
    require(receipt['source_inventory'] == {'path': str(inventory_path), **pin(raw)}, 'source inventory changed')
    inventory = json.loads(raw)
    current = writer.snapshot(source, reader); expected = dict(current)
    for name, data in restore.items(): expected[name] = {**reader.pin(data), 'mode': current[name]['mode']}
    require(inventory == {'input_files': current, 'normalized_files': expected}
            and writer.snapshot(output, reader) == expected and receipt['source_files'] == len(current),
            'complete source boundary bytes or modes changed')
    upload.admit(output)
    return receipt


def prepare(source, output):
    source, output = source.absolute(), output.absolute()
    normalized = output.with_name(output.name + '.workflow207')
    public190 = output.with_name(output.name + '.public190')
    receipt_path = output.with_name(output.name + '.workflow-custody.json')
    require(all(not p.exists() and not p.is_symlink() for p in (output, public190, receipt_path)),
            'workflow preparation destinations already exist')
    boundary = normalize(source, normalized)
    upload, routes, writer, reader = readers(normalized)
    first = upload.project(normalized, public190); upload.verify(normalized, public190)
    second = routes.project(public190, output); routes.verify(public190, output); writer.admit(output)
    verify_normalized(source, normalized)
    result = {'schema': 'hepta.historical-public58.workflow-source-projection.v3', 'status': 'PASS',
              'source_boundary': boundary, 'retained_public190_source': str(public190),
              'retained_writer175_source': str(output), 'upload_projection': first['status'],
              'public_routes_projection': second['status'], 'original_reader_and_test_bodies_unchanged': True,
              'current_production_sources_unchanged': True, 'native_or_rust_executed': False,
              'historical_pass_relabelled': False, 'whole_runtime_replaced': False}
    with receipt_path.open('x') as stream: json.dump(result, stream, sort_keys=True, indent=2); stream.write('\n')
    return result


def materialize_current(source, output, check_only):
    source = source.absolute()
    def compose(destination):
        normalized = destination.with_name(destination.name + '.workflow207')
        boundary = normalize(source, normalized)
        command = [sys.executable, '-I', '-B', str(normalized / MATERIALIZER), '--source', str(normalized)]
        command += ['--check-only'] if check_only else ['--output', str(destination)]
        completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for suffix, raw in [('stdout', completed.stdout), ('stderr', completed.stderr)]:
            with normalized.with_name(normalized.name + '.retained.' + suffix).open('xb') as stream: stream.write(raw)
        require(completed.returncode == 0, 'unchanged original public207 materializer failed: '
                + completed.stderr.decode(errors='replace'))
        verify_normalized(source, normalized)
        result = json.loads(completed.stdout); result['workflow_source_boundary'] = boundary
        return result
    if check_only:
        with tempfile.TemporaryDirectory(prefix='hia-current-source-profile-') as directory:
            result = compose(Path(directory) / 'profile')
    else:
        require(output is not None, 'current materializer output is required')
        result = compose(output.absolute())
    print(json.dumps(result, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(args.source, args.output), sort_keys=True))


# Preserve the original entry and add only the current inode source boundary.
_inode_previous_main = main

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = args.source.absolute()
    binding = source / "native/runtime_mcp_sources.json"
    if hashlib.sha256(binding.read_bytes()).hexdigest() != 'a890e50040e5101278cae6323cff43bb76f8a1d297459c5d3affb0efaa54745b':
        return _inode_previous_main()
    import types
    path = source / "tests/hia_native/historical_public58/inode_source_projection.py"
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != 'ab9bcb80d18a9d6a9eba4da46ca26ecdd130ef451dfef2fbfd4a8d68de6c0bfc':
        raise ValueError("complete inode source projection changed")
    module = types.ModuleType("current_inode_source_boundary")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    print(json.dumps(module.prepare(source, args.output), sort_keys=True))

if __name__ == '__main__': main()
